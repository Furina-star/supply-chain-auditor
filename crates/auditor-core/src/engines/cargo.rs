//! Zero-execution Cargo audit engine for lockfile deltas, crate tarballs, and AST inspection.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use cargo_metadata::{Metadata, Package, PackageId, TargetKind};
use serde::Deserialize;
use thiserror::Error;

/// Errors returned while auditing Cargo dependencies.
#[derive(Debug, Error)]
pub enum CargoAuditError {
    /// Failed to read a workspace file or '.crate' archive.
    #[error("I/O error while reading {path}: {source}")]
    Io {
        /// Path that triggered the I/O failure.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse 'Cargo.lock' as TOML.
    #[error("Failed to parse Cargo.lock: {0}")]
    LockfileParse(#[from] toml::de::Error),
    /// Failed to collect workspace metadata from 'cargo metadata'.
    #[error("Failed to run cargo metadata: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    /// External 'cargo' or 'git' subcommand failed to execute cleanly.
    #[error("Command '{command}' failed: {message}")]
    CommandFailed {
        /// Subcommand invocation that failed.
        command: String,
        /// Diagnostic message or stderr output.
        message: String,
    },
}

/// Configuration options controlling a Cargo audit run.
#[derive(Debug, Clone)]
pub struct CargoAuditOptions {
    /// Path to the target 'Cargo.toml' manifest (or directory containing one).
    pub manifest_path: PathBuf,
    /// Records whether gatekeeper actions run in non-executing dry-run mode.
    pub dry_run: bool,
    /// When 'true', runs 'cargo fetch' to ensure '.crate' archives exist in local cache.
    pub run_fetch: bool,
    /// Optional previous 'Cargo.lock' content to diff against instead of reading Git 'HEAD'.
    pub previous_lockfile: Option<String>,
}

impl Default for CargoAuditOptions {
    fn default() -> Self {
        Self {
            manifest_path: PathBuf::from("Cargo.toml"),
            dry_run: false,
            run_fetch: true,
            previous_lockfile: None,
        }
    }
}

/// Minimal package record deserialized from a '[[package]]' entry in 'Cargo.locl'.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LockedPackage {
    /// Crate name,
    pub name: String,
    /// Locked semantic version string.
    pub version: String,
    /// Optional source URL ('None' for local workspace members).
    pub source: Option<String>,
}

impl LockedPackage {
    /// Returns 'true' when this package originates from a Cargo registry such as crates.io.
    pub fn is_registry(&self) -> bool {
        self.source
            .as_deref()
            .is_some_and(|src| src.starts_with("registry+"))
    }
}

/// Internal TOML envelope matching the top-level 'Cargo.lock' schema.
#[derive(Debug, Deserialize)]
struct LockfileDocument {
    /// All locked packages listed in 'Cargo.lock'.
    #[serde(default)]
    package: Vec<LockedPackage>,
}

/// A registry crate selected for auditing, with optional previous version for upgrade diffs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateDelta {
    /// Crate name.
    pub name: String,
    /// Previous version from the baseline lockfile. if this crate was upgraded.
    pub old_version: Option<String>,
    /// Target version being audited.
    pub new_version: String,
}

/// Dependency graph metadata extracted for a single '(name, version)' crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateGraphInfo {
    /// Shortest transitive chain from a workspace member to this crate (excluding the crate itself)
    pub dependency_path: Vec<String>,
    /// 'true' when the crate defines a 'build.rs' custom build script target.
    pub has_build_script: bool,
    /// 'true' when the crate compiles as a 'proc-macro'.
    pub is_proc_macro: bool,
}

/// Parses a 'Cargo.lock' file into its locked package entries.
pub fn parse_lockfile(content: &str) -> Result<Vec<LockedPackage>, CargoAuditError> {
    let doc: LockfileDocument = toml::from_str(content)?;
    Ok(doc.package)
}

/// Computes new or upgraded registry crates between an optional baseline and the current lockfile.
pub fn compute_lockfile_deltas(
    old_lock: Option<&[LockedPackage]>,
    new_lock: &[LockedPackage],
) -> Vec<CrateDelta> {
    let Some(old_lock) = old_lock else {
        // Without a baseline lockfile, audit every registry crate in the current lockfile.
        return new_lock
            .iter()
            .filter(|pkg| pkg.is_registry())
            .map(|pkg| CrateDelta {
                name: pkg.name.clone(),
                old_version: None,
                new_version: pkg.version.clone(),
            })
            .collect();
    };

    let old_exact: HashSet<(&str, &str)> = old_lock
        .iter()
        .filter(|pkg| pkg.is_registry())
        .map(|pkg| (pkg.name.as_str(), pkg.version.as_str()))
        .collect();

    let new_exact: HashSet<(&str, &str)> = new_lock
        .iter()
        .filter(|pkg| pkg.is_registry())
        .map(|pkg| (pkg.name.as_str(), pkg.version.as_str()))
        .collect();

    // Track version removed from the old lockfile so upgraded crates pair old -> new accurately.
    let mut removed_by_name: HashMap<&str, Vec<&str>> = HashMap::new();
    for pkg in old_lock.iter().filter(|pkg| pkg.is_registry()) {
        if !new_exact.contains(&(pkg.name.as_str(), pkg.version.as_str())) {
            removed_by_name
                .entry(pkg.name.as_str())
                .or_default()
                .push(pkg.version.as_str());
        }
    }

    let mut deltas = Vec::new();
    for pkg in new_lock.iter().filter(|pkg| pkg.is_registry()) {
        if old_exact.contains(&(pkg.name.as_str(), pkg.version.as_str())) {
            continue;
        }

        let old_version = removed_by_name
            .get_mut(pkg.name.as_str())
            .and_then(Vec::pop)
            .map(str::to_string);

        deltas.push(CrateDelta {
            name: pkg.name.clone(),
            old_version,
            new_version: pkg.version.clone(),
        });
    }

    deltas
}

/// Extracts transitive parent chains and build/proc-macro flags from 'cargo metadata'.
pub fn extract_graph_info(metadata: &Metadata) -> HashMap<(String, String), CrateGraphInfo> {
    let pkg_by_id: HashMap<&PackageId, &Package> =
        metadata.packages.iter().map(|pkg| (&pkg.id, pkg)).collect();

    // Build adjacency list from the resolved dependency graph.
    let mut adj: HashMap<&PackageId, &[PackageId]> = HashMap::new();
    if let Some(resolve) = &metadata.resolve {
        for node in &resolve.nodes {
            adj.insert(&node.id, node.dependencies.as_slice());
        }
    }

    // BFS from workspace members storing only parent pointers to avoid cloning paths per stop.
    let mut parent: HashMap<&PackageId, Option<&PackageId>> = HashMap::new();
    let mut queue: VecDeque<&PackageId> = VecDeque::new();
    for root in &metadata.workspace_members {
        if let Entry::Vacant(slot) = parent.entry(root) {
            slot.insert(None);
            queue.push_back(root);
        }
    }

    while let Some(current) = queue.pop_front() {
        let Some(deps) = adj.get(current) else {
            continue;
        };
        for dep_id in *deps {
            if let Entry::Vacant(slot) = parent.entry(dep_id) {
                slot.insert(Some(current));
                queue.push_back(dep_id);
            }
        }
    }

    let mut info_map = HashMap::with_capacity(metadata.packages.len());
    for pkg in &metadata.packages {
        let mut chain = Vec::new();
        let mut cursor = parent.get(&pkg.id).copied().flatten();
        while let Some(ancestor_id) = cursor {
            if let Some(ancestor_pkg) = pkg_by_id.get(ancestor_id) {
                chain.push(ancestor_pkg.name.to_string());
            }
            cursor = parent.get(ancestor_id).copied().flatten();
        }
        chain.reverse();

        let has_build_script = pkg
            .targets
            .iter()
            .any(|target| target.kind.contains(&TargetKind::CustomBuild));
        let is_proc_macro = pkg
            .targets
            .iter()
            .any(|target| target.kind.contains(&TargetKind::ProcMacro));

        info_map.insert(
            (pkg.name.to_string(), pkg.version.to_string()),
            CrateGraphInfo {
                dependency_path: chain,
                has_build_script,
                is_proc_macro,
            },
        );
    }

    info_map
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_OLD_LOCK: &str = r#"
version = 4

[[package]]
name = "my-app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.90"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    const SAMPLE_NEW_LOCK: &str = r#"
version = 4

[[package]]
name = "my-app"
version = "0.2.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.95"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "fast-serde-ext"
version = "0.4.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    #[test]
    fn parse_lockfile_reads_workspace_and_registry_entries() {
        let pkgs = parse_lockfile(SAMPLE_OLD_LOCK).expect("valid Cargo.lock should parse");
        assert_eq!(pkgs.len(), 4);
        assert!(!pkgs[0].is_registry());
        assert!(pkgs[1].is_registry());
    }

    #[test]
    fn compute_lockfile_deltas_detects_upgrades_and_new_crates_while_skipping_local() {
        let old = parse_lockfile(SAMPLE_OLD_LOCK).expect("old lock");
        let new = parse_lockfile(SAMPLE_NEW_LOCK).expect("new lock");

        let deltas = compute_lockfile_deltas(Some(&old), &new);
        assert_eq!(
            deltas,
            vec![
                CrateDelta {
                    name: "syn".to_string(),
                    old_version: Some("2.0.90".to_string()),
                    new_version: "2.0.95".to_string(),
                },
                CrateDelta {
                    name: "fast-serde-ext".to_string(),
                    old_version: None,
                    new_version: "0.4.2".to_string(),
                },
            ]
        );
    }

    #[test]
    fn compute_lockfile_deltas_without_baseline_returns_all_registry_crates() {
        let new = parse_lockfile(SAMPLE_NEW_LOCK).expect("new lock");
        let deltas = compute_lockfile_deltas(None, &new);

        // Excludes local `my-app` and returns the 4 registry entries.
        assert_eq!(deltas.len(), 4);
        assert!(deltas.iter().all(|delta| delta.old_version.is_none()));
    }
}
