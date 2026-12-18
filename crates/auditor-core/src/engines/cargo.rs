//! Zero-execution Cargo audit engine for lockfile deltas, crate tarballs, and AST inspection.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use cargo_metadata::{Metadata, Package, PackageId, TargetKind};
use flate2::read::GzDecoder;
use serde::Deserialize;
use tar::Archive;
use thiserror::Error;

/// Errors returned while auditing Cargo dependencies.
#[derive(Debug, Error)]
pub enum CargoAuditError {
    #[error("I/O error while reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to parse Cargo.lock: {0}")]
    LockfileParse(#[from] toml::de::Error),
    #[error("Failed to run cargo metadata: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("Command '{command}' failed: {message}")]
    CommandFailed { command: String, message: String },
}

/// Options controlling a Cargo audit run.
#[derive(Debug, Clone)]
pub struct CargoAuditOptions {
    pub manifest_path: PathBuf,
    pub dry_run: bool,
    pub run_fetch: bool,
    // Optional baseline Cargo.lock content to diff against instead of Git HEAD.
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

/// Minimal package entry deserialized from [[package]] in Cargo.lock.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
}

impl LockedPackage {
    /// True when this package comes from a Cargo registry such as crates.io.
    pub fn is_registry(&self) -> bool {
        self.source
            .as_deref()
            .is_some_and(|src| src.starts_with("registry+"))
    }
}

// Top-level Cargo.lock TOML envelope.
#[derive(Debug, Deserialize)]
struct LockfileDocument {
    #[serde(default)]
    package: Vec<LockedPackage>,
}

/// Registry crate selected for auditing, with an optional old version for upgrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateDelta {
    pub name: String,
    pub old_version: Option<String>,
    pub new_version: String,
}

/// Dependency graph metadata for a single (name, version) crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateGraphInfo {
    // Shortest chain from a workspace member to this crate, excluding the crate itself.
    pub dependency_path: Vec<String>,
    pub has_build_script: bool,
    pub is_proc_macro: bool,
}

/// Parses a Cargo.lock string into its locked package entries.
pub fn parse_lockfile(content: &str) -> Result<Vec<LockedPackage>, CargoAuditError> {
    let doc: LockfileDocument = toml::from_str(content)?;
    Ok(doc.package)
}

/// Finds new or upgraded registry crates between an optional baseline and the current lockfile.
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

/// Extracts transitive parent chains and build/proc-macro flags from cargo metadata.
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

    // BFS from workspace members storing only parent pointers to avoid cloning paths per step.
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

// 2 MiB safety cap per extracted source file.
const MAX_INSPECTED_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Audit-relevant files extracted in memory from a .crate archive without running code.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExtractedCrateFiles {
    pub cargo_toml: Option<String>,
    pub build_rs: Option<String>,
    // Sorted (relative_path, content) under src/, populated only for proc-macro crates.
    pub proc_macro_sources: Vec<(String, String)>,
}

/// Resolves Cargo's home dir from $CARGO_HOME or ~/.cargo.
pub fn resolve_cargo_home() -> Option<PathBuf> {
    if let Some(cargo_home) = env::var_os("CARGO_HOME")
        && !cargo_home.is_empty()
    {
        return Some(PathBuf::from(cargo_home));
    }

    let home = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))?;
    (!home.is_empty()).then(|| PathBuf::from(home).join(".cargo"))
}

/// Locates a cached <name>-<version>.crate archive inside $CARGO_HOME/registry/cache/.
pub fn find_cached_crate(cargo_home: &Path, name: &str, version: &str) -> Option<PathBuf> {
    let cache_root = cargo_home.join("registry").join("cache");
    let entries = fs::read_dir(cache_root).ok()?;
    let archive_name = format!("{name}-{version}.crate");

    for entry in entries.flatten() {
        let candidate = entry.path().join(&archive_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    None
}

/// Runs cargo fetch so registry .crate archives are cached without running build scripts.
pub fn run_cargo_fetch(manifest_path: &Path) -> Result<(), CargoAuditError> {
    let output = Command::new("cargo")
        .arg("fetch")
        .arg("--manifest-path")
        .arg(manifest_path)
        .output()
        .map_err(|source| CargoAuditError::Io {
            path: manifest_path.to_path_buf(),
            source,
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(CargoAuditError::CommandFailed {
            command: format!("cargo fetch --manifest-path {}", manifest_path.display()),
            message: if stderr.is_empty() {
                format!("exited with status {}", output.status)
            } else {
                stderr
            },
        });
    }

    Ok(())
}

/// Strips the leading <name>-<version>/ prefix and rejects unsafe traversal paths.
fn strip_archive_root(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(segment) => parts.push(segment.to_string_lossy()),
            // Reject absolute paths or '..' traversal inside untrusted archives.
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    // Valid archive entries contain at least '<root-dir>/<file>'.
    if parts.len() < 2 {
        return None;
    }

    Some(parts[1..].join("/"))
}

/// Streams only audit-relevant files from a gzipped .crate reader into memory.
pub fn extract_crate_files_from_reader<R: Read>(
    reader: R,
    include_proc_macro_sources: bool,
) -> std::io::Result<ExtractedCrateFiles> {
    let decoder = GzDecoder::new(reader);
    let mut archive = Archive::new(decoder);
    let mut extracted = ExtractedCrateFiles::default();

    for entry_result in archive.entries()? {
        let entry = entry_result?;
        if !entry.header().entry_type().is_file() {
            continue;
        }

        // Scope 'entry.path()' so the immutable borrow drops before 'entry.take(...)' moves 'entry'.
        let rel_path = {
            let path = entry.path()?;
            let Some(rel) = strip_archive_root(&path) else {
                continue;
            };
            rel
        };

        let is_cargo_toml = rel_path == "Cargo.toml";
        let is_build_rs = rel_path == "build.rs";
        let is_proc_macro_rs =
            include_proc_macro_sources && rel_path.starts_with("src/") && rel_path.ends_with(".rs");

        if !(is_cargo_toml || is_build_rs || is_proc_macro_rs) {
            continue;
        }

        // Cap reads to guard against decompression bombs inside untrusted archives.
        let mut bytes = Vec::new();
        entry
            .take(MAX_INSPECTED_FILE_BYTES)
            .read_to_end(&mut bytes)?;
        let content = String::from_utf8_lossy(&bytes).into_owned();

        if is_cargo_toml {
            extracted.cargo_toml = Some(content);
        } else if is_build_rs {
            extracted.build_rs = Some(content);
        } else {
            extracted.proc_macro_sources.push((rel_path, content));
        }
    }

    // Sort proc-macro source files so TUI ordering and tests remain deterministic.
    extracted
        .proc_macro_sources
        .sort_by(|(left, _), (right, _)| left.cmp(right));

    Ok(extracted)
}

/// Opens a cached .crate file from disk and streams audit-relevant files into memory.
pub fn extract_crate_files(
    archive_path: &Path,
    include_proc_macro_sources: bool,
) -> Result<ExtractedCrateFiles, CargoAuditError> {
    let file = File::open(archive_path).map_err(|source| CargoAuditError::Io {
        path: archive_path.to_path_buf(),
        source,
    })?;

    extract_crate_files_from_reader(file, include_proc_macro_sources).map_err(|source| {
        CargoAuditError::Io {
            path: archive_path.to_path_buf(),
            source,
        }
    })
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

    // Builds an in-memory .crate (.tar.gz) archive from (path, content) pairs.
    fn build_test_crate_archive(entries: &[(&str, &str)]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);

        for (path, content) in entries {
            let bytes = content.as_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, bytes)
                .expect("append tar entry");
        }

        let encoder = builder.into_inner().expect("finish tar");
        encoder.finish().expect("finish gzip")
    }

    #[test]
    fn strip_archive_root_normalizes_paths_and_blocks_traversal() {
        assert_eq!(
            strip_archive_root(Path::new("demo-0.1.0/build.rs")).as_deref(),
            Some("build.rs")
        );
        assert_eq!(
            strip_archive_root(Path::new("./demo-0.1.0/src/expand.rs")).as_deref(),
            Some("src/expand.rs")
        );
        assert_eq!(strip_archive_root(Path::new("demo-0.1.0")), None);
        assert_eq!(strip_archive_root(Path::new("demo-0.1.0/../evil.rs")), None);
        assert_eq!(strip_archive_root(Path::new("/etc/passwd")), None);
    }

    #[test]
    fn extract_crate_files_skips_unrelated_and_non_proc_macro_sources() {
        let archive = build_test_crate_archive(&[
            ("demo-0.1.0/Cargo.toml", "[package]\nname = \"demo\"\n"),
            ("demo-0.1.0/build.rs", "fn main() {}\n"),
            ("demo-0.1.0/src/lib.rs", "pub fn ok() {}\n"),
            ("demo-0.1.0/README.md", "ignored\n"),
        ]);

        let extracted = extract_crate_files_from_reader(archive.as_slice(), false)
            .expect("archive should extract");

        assert_eq!(
            extracted.cargo_toml.as_deref(),
            Some("[package]\nname = \"demo\"\n")
        );
        assert_eq!(extracted.build_rs.as_deref(), Some("fn main() {}\n"));
        assert!(extracted.proc_macro_sources.is_empty());
    }

    #[test]
    fn extract_crate_files_collects_sorted_proc_macro_sources_when_enabled() {
        let archive = build_test_crate_archive(&[
            ("mac-1.0.0/Cargo.toml", "[lib]\nproc-macro = true\n"),
            ("mac-1.0.0/src/z_helper.rs", "pub fn z() {}\n"),
            ("mac-1.0.0/src/lib.rs", "pub fn entry() {}\n"),
            ("mac-1.0.0/src/notes.txt", "not rust\n"),
        ]);

        let extracted = extract_crate_files_from_reader(archive.as_slice(), true)
            .expect("proc-macro archive should extract");

        assert_eq!(extracted.proc_macro_sources.len(), 2);
        assert_eq!(extracted.proc_macro_sources[0].0, "src/lib.rs");
        assert_eq!(extracted.proc_macro_sources[1].0, "src/z_helper.rs");
    }
}
