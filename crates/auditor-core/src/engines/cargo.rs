//! Zero-execution Cargo audit engine for lockfile deltas, crate tarballs, and AST inspection.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::config::{ConfigError, CustomRule};
use crate::diff::{DEFAULT_CONTEXT_LINES, ensure_finding_hunks, unified_diff};
use crate::model::{
    AnalyzerKind, AuditMode, AuditReport, Decision, FileAudit, Finding, PackageAudit, RiskBand,
    Severity,
};
use crate::rules::CustomRuleRunner;
use crate::rules::cargo_ast::{CargoTargetKind, analyze_rust_source};
use crate::scoring::{apply_report_score, sort_packages_by_risk};
use cargo_metadata::{Metadata, MetadataCommand, Package, PackageId, TargetKind};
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
    #[error("Custom rules error: {0}")]
    Config(#[from] ConfigError),
}

/// Options controlling a Cargo audit run.
#[derive(Debug, Clone)]
pub struct CargoAuditOptions {
    pub manifest_path: PathBuf,
    pub dry_run: bool,
    pub run_fetch: bool,
    // Optional baseline Cargo.lock content to diff against instead of Git HEAD.
    pub previous_lockfile: Option<String>,
    // Optional override; None loads from the default XDG rules.toml.
    pub custom_rules: Option<Vec<CustomRule>>,
}

impl Default for CargoAuditOptions {
    fn default() -> Self {
        Self {
            manifest_path: PathBuf::from("Cargo.toml"),
            dry_run: false,
            run_fetch: true,
            previous_lockfile: None,
            custom_rules: None,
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

    /// True when this package originates from a Git repository (git+...).
    pub fn is_git(&self) -> bool {
        self.source
            .as_deref()
            .is_some_and(|src| src.starts_with("git+"))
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

/// Git-sourced crate (git+...) flagged for manual review in the audit report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitDependencyDelta {
    pub name: String,
    pub old_version: Option<String>,
    pub new_version: String,
    pub old_source: Option<String>,
    pub new_source: String,
}

/// Dependency graph metadata for a single (name, version) crate.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CrateGraphInfo {
    // Shortest chain from a workspace member to this crate, excluding the crate itself.
    pub dependency_path: Vec<String>,
    pub has_build_script: bool,
    pub is_proc_macro: bool,
    pub build_script_path: Option<String>,
    pub proc_macro_path: Option<String>,
}

/// Parses a Cargo.lock string into its locked package entries.
pub fn parse_lockfile(content: &str) -> Result<Vec<LockedPackage>, CargoAuditError> {
    let doc: LockfileDocument = toml::from_str(content)?;
    Ok(doc.package)
}

/// Extracts (major, minor) numeric components from a SemVer string.
fn parse_semver_major_minor(version: &str) -> Option<(u64, Option<u64>)> {
    let core = version.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().and_then(|segment| segment.parse::<u64>().ok());
    Some((major, minor))
}

/// Cargo compatibility track (major for >=1.x, (0, minor) for 0.x).
fn semver_compat_track(version: &str) -> Option<(u64, Option<u64>)> {
    let (major, minor) = parse_semver_major_minor(version)?;
    if major == 0 {
        Some((0, minor))
    } else {
        Some((major, None))
    }
}

/// Removes and returns the first removed version for name matching predicate.
fn take_matching_version<'a>(
    removed_by_name: &mut HashMap<&str, Vec<&'a str>>,
    name: &str,
    mut predicate: impl FnMut(&str) -> bool,
) -> Option<&'a str> {
    let candidates = removed_by_name.get_mut(name)?;
    let pos = candidates.iter().position(|ver| predicate(ver))?;
    Some(candidates.remove(pos))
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

    let added: Vec<&LockedPackage> = new_lock
        .iter()
        .filter(|pkg| pkg.is_registry())
        .filter(|pkg| !old_exact.contains(&(pkg.name.as_str(), pkg.version.as_str())))
        .collect();
    let mut matched_old: Vec<Option<String>> = vec![None; added.len()];

    // Pair same Cargo compatibility track (same major for >=1.x, same 0.minor for 0.x).
    for (idx, pkg) in added.iter().enumerate() {
        let Some(target_track) = semver_compat_track(&pkg.version) else {
            continue;
        };
        if let Some(old_ver) = take_matching_version(&mut removed_by_name, &pkg.name, |cand| {
            semver_compat_track(cand) == Some(target_track)
        }) {
            matched_old[idx] = Some(old_ver.to_string());
        }
    }

    // Pair remaining same-major upgrades (e.g., 0.8.x -> 0.9.x) before generic fallback.
    for (idx, pkg) in added.iter().enumerate() {
        if matched_old[idx].is_some() {
            continue;
        }
        let Some((target_major, _)) = parse_semver_major_minor(&pkg.version) else {
            continue;
        };
        if let Some(old_ver) = take_matching_version(&mut removed_by_name, &pkg.name, |cand| {
            parse_semver_major_minor(cand).map(|(major, _)| major) == Some(target_major)
        }) {
            matched_old[idx] = Some(old_ver.to_string());
        }
    }

    // Fall back to any remaining removed version for the same crate (e.g., 1.x -> 2.x).
    for (idx, pkg) in added.iter().enumerate() {
        if matched_old[idx].is_some() {
            continue;
        }
        if let Some(old_ver) = take_matching_version(&mut removed_by_name, &pkg.name, |_| true) {
            matched_old[idx] = Some(old_ver.to_string());
        }
    }

    added
        .into_iter()
        .zip(matched_old)
        .map(|(pkg, old_version)| CrateDelta {
            name: pkg.name.clone(),
            old_version,
            new_version: pkg.version.clone(),
        })
        .collect()
}

/// Computes new or updated git+ dependencies between an optional baseline and the current lockfile.
pub fn compute_git_deltas(
    old_lock: Option<&[LockedPackage]>,
    new_lock: &[LockedPackage],
) -> Vec<GitDependencyDelta> {
    let Some(old_lock) = old_lock else {
        return new_lock
            .iter()
            .filter_map(|pkg| {
                let source = pkg
                    .source
                    .as_deref()
                    .filter(|src| src.starts_with("git+"))?;
                Some(GitDependencyDelta {
                    name: pkg.name.clone(),
                    old_version: None,
                    new_version: pkg.version.clone(),
                    old_source: None,
                    new_source: source.to_string(),
                })
            })
            .collect();
    };

    let old_exact: HashSet<(&str, &str, &str)> = old_lock
        .iter()
        .filter_map(|pkg| {
            let source = pkg
                .source
                .as_deref()
                .filter(|src| src.starts_with("git+"))?;
            Some((pkg.name.as_str(), pkg.version.as_str(), source))
        })
        .collect();

    let new_exact: HashSet<(&str, &str, &str)> = new_lock
        .iter()
        .filter_map(|pkg| {
            let source = pkg
                .source
                .as_deref()
                .filter(|src| src.starts_with("git+"))?;
            Some((pkg.name.as_str(), pkg.version.as_str(), source))
        })
        .collect();

    // Track removed Git entries so commit-hash or version updates diff cleanly.
    let mut removed_by_name: HashMap<&str, Vec<(&str, &str)>> = HashMap::new();
    for pkg in old_lock {
        let Some(source) = pkg.source.as_deref().filter(|src| src.starts_with("git+")) else {
            continue;
        };
        if !new_exact.contains(&(pkg.name.as_str(), pkg.version.as_str(), source)) {
            removed_by_name
                .entry(pkg.name.as_str())
                .or_default()
                .push((pkg.version.as_str(), source));
        }
    }

    let mut deltas = Vec::new();
    for pkg in new_lock {
        let Some(source) = pkg.source.as_deref().filter(|src| src.starts_with("git+")) else {
            continue;
        };
        if old_exact.contains(&(pkg.name.as_str(), pkg.version.as_str(), source)) {
            continue;
        }

        let previous = removed_by_name
            .get_mut(pkg.name.as_str())
            .and_then(|cands| {
                if cands.is_empty() {
                    return None;
                }
                let pos = cands
                    .iter()
                    .position(|(ver, _)| *ver == pkg.version.as_str())
                    .unwrap_or(0);
                Some(cands.remove(pos))
            });

        deltas.push(GitDependencyDelta {
            name: pkg.name.clone(),
            old_version: previous.map(|(ver, _)| ver.to_string()),
            new_version: pkg.version.clone(),
            old_source: previous.map(|(_, src)| src.to_string()),
            new_source: source.to_string(),
        });
    }

    deltas
}

/// Normalizes a crate-relative path to forward slashes and rejects traversal or absolute paths.
fn normalize_crate_relative_path(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(segment) => parts.push(segment.to_string_lossy()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Resolves a cargo_metadata target src_path into a safe crate-relative POSIX path.
fn resolve_target_rel_path(manifest_dir: Option<&Path>, src_path: &Path) -> Option<String> {
    let rel = if src_path.is_relative() {
        src_path
    } else {
        src_path.strip_prefix(manifest_dir?).ok()?
    };

    normalize_crate_relative_path(rel)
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

        let manifest_dir = pkg.manifest_path.parent().map(|dir| dir.as_std_path());
        let build_target = pkg
            .targets
            .iter()
            .find(|target| target.kind.contains(&TargetKind::CustomBuild));
        let has_build_script = build_target.is_some();
        let build_script_path = build_target.map(|target| {
            resolve_target_rel_path(manifest_dir, target.src_path.as_std_path())
                .unwrap_or_else(|| "build.rs".to_string())
        });

        let proc_macro_target = pkg
            .targets
            .iter()
            .find(|target| target.kind.contains(&TargetKind::ProcMacro));
        let is_proc_macro = proc_macro_target.is_some();
        let proc_macro_path = proc_macro_target.map(|target| {
            resolve_target_rel_path(manifest_dir, target.src_path.as_std_path())
                .unwrap_or_else(|| "src/lib.rs".to_string())
        });

        info_map.insert(
            (pkg.name.to_string(), pkg.version.to_string()),
            CrateGraphInfo {
                dependency_path: chain,
                has_build_script,
                is_proc_macro,
                build_script_path,
                proc_macro_path,
            },
        );
    }

    info_map
}

// 2 MiB safety cap per extracted source file.
const MAX_INSPECTED_FILE_BYTES: u64 = 2 * 1024 * 1024;
// Maximum cumulative decompressed bytes retained across all extracted files in one `.crate`.
const MAX_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024;
// Maximum number of audit-relevant files extracted from a single `.crate` archive.
const MAX_ARCHIVE_FILES: usize = 512;

// Per-file and cumulative budgets guarding .crate extraction against decompression bombs.
#[derive(Debug, Clone, Copy)]
struct ExtractionLimits {
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_files: usize,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_INSPECTED_FILE_BYTES,
            max_total_bytes: MAX_ARCHIVE_BYTES,
            max_files: MAX_ARCHIVE_FILES,
        }
    }
}

/// Audit-relevant files extracted in memory from a .crate archive without running code.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExtractedCrateFiles {
    pub cargo_toml: Option<String>,
    pub build_script_path: Option<String>,
    /// Contents of the crate's `build.rs`, if present.
    pub build_rs: Option<String>,
    // Sorted (relative_path, content) under src/, populated only for proc-macro crates.
    pub proc_macro_sources: Vec<(String, String)>,
    // Relative paths truncated at the 2 MiB cap.
    pub truncated_files: Vec<String>,
    // True when extraction stopped early at the archive file or byte cap.
    pub archive_cap_exceeded: bool,
}

impl ExtractedCrateFiles {
    /// True when rel_path exceeded the extraction size cap and was truncated.
    fn is_truncated(&self, rel_path: &str) -> bool {
        self.truncated_files.iter().any(|path| path == rel_path)
    }
}

/// Builds a warning finding when an inspected file exceeded the size cap.
fn truncation_finding(rel_path: &str) -> Finding {
    Finding {
        rule_id: "R-SIZE".to_string(),
        severity: Severity::Warn,
        analyzer: AnalyzerKind::Metadata,
        line: Some(1),
        message: format!(
            "File `{rel_path}` exceeded the inspection size cap and was truncated; manual review recommended"
        ),
    }
}

/// Builds a warning finding when extraction stops early at total archive file or byte caps.
fn archive_cap_finding() -> Finding {
    Finding {
        rule_id: "R-SIZE".to_string(),
        severity: Severity::Warn,
        analyzer: AnalyzerKind::Metadata,
        line: None,
        message: "Crate archive exceeded total extracted file or byte cap; remaining files were skipped; manual review recommended".to_string(),
    }
}

/// Resolves Cargo's home directory from `$CARGO_HOME` or the user's `~/.cargo` fallback.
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
    let command = format!("cargo fetch --manifest-path {}", manifest_path.display());
    let output = Command::new("cargo")
        .arg("fetch")
        .arg("--manifest-path")
        .arg(manifest_path)
        .output()
        .map_err(|source| CargoAuditError::CommandFailed {
            command: command.clone(),
            message: format!("failed to spawn cargo: {source}"),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(CargoAuditError::CommandFailed {
            command,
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

/// Crate-relative target paths telling the archive extractor which files to inspect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrateExtractTargets<'a> {
    pub build_script_path: Option<&'a str>,
    pub proc_macro_path: Option<&'a str>,
}

impl<'a> CrateExtractTargets<'a> {
    /// Default target paths matching Cargo's standard build.rs and src/lib.rs layout.
    pub fn standard(include_proc_macro_sources: bool) -> Self {
        Self {
            build_script_path: Some("build.rs"),
            proc_macro_path: include_proc_macro_sources.then_some("src/lib.rs"),
        }
    }

    /// Derives extraction targets from resolved CrateGraphInfo, falling back to defaults.
    pub fn from_graph_info(info: Option<&'a CrateGraphInfo>) -> Self {
        match info {
            Some(info) => Self {
                build_script_path: info
                    .build_script_path
                    .as_deref()
                    .or_else(|| info.has_build_script.then_some("build.rs")),
                proc_macro_path: info
                    .proc_macro_path
                    .as_deref()
                    .or_else(|| info.is_proc_macro.then_some("src/lib.rs")),
            },
            None => Self::standard(false),
        }
    }
}

/// Matches .rs files under the proc-macro target's directory without allocating a prefix string.
fn matches_proc_macro_source(rel_path: &str, proc_macro_entry: &str) -> bool {
    if !rel_path.ends_with(".rs") {
        return false;
    }
    if rel_path == proc_macro_entry {
        return true;
    }
    match proc_macro_entry.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => {
            // Require a `/` boundary so `macros/` never matches `macros_other/`.
            rel_path.starts_with(dir) && rel_path.as_bytes().get(dir.len()) == Some(&b'/')
        }
        // Root-level `[lib] path = "lib.rs"` can load sibling modules from anywhere in the crate.
        _ => true,
    }
}

/// Streams audit-relevant files from a gzipped .crate reader under explicit file and byte caps.
fn extract_crate_files_from_reader_with_limits<R: Read>(
    reader: R,
    targets: CrateExtractTargets<'_>,
    limits: ExtractionLimits,
) -> std::io::Result<ExtractedCrateFiles> {
    let decoder = GzDecoder::new(reader);
    let mut archive = Archive::new(decoder);
    let mut extracted = ExtractedCrateFiles::default();
    let mut extracted_files: usize = 0;
    let mut total_bytes: u64 = 0;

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
        let is_build_rs = targets.build_script_path == Some(rel_path.as_str());
        let is_proc_macro_rs = !is_build_rs
            && targets
                .proc_macro_path
                .is_some_and(|entry| matches_proc_macro_source(&rel_path, entry));

        if !(is_cargo_toml || is_build_rs || is_proc_macro_rs) {
            continue;
        }

        let remaining_budget = limits.max_total_bytes.saturating_sub(total_bytes);
        if extracted_files >= limits.max_files || remaining_budget == 0 {
            extracted.archive_cap_exceeded = true;
            break;
        }

        let read_limit = limits.max_file_bytes.min(remaining_budget);

        // Read one byte past the cap to detect decompression bombs or truncated files explicitly.
        let mut bytes = Vec::new();
        entry
            .take(read_limit.saturating_add(1))
            .read_to_end(&mut bytes)?;

        let hit_read_limit = bytes.len() as u64 > read_limit;
        if hit_read_limit {
            bytes.truncate(usize::try_from(read_limit).unwrap_or(usize::MAX));
            extracted.truncated_files.push(rel_path.clone());
        }

        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        extracted_files += 1;
        let content = String::from_utf8_lossy(&bytes).into_owned();

        if is_cargo_toml {
            extracted.cargo_toml = Some(content);
        } else if is_build_rs {
            extracted.build_script_path = Some(rel_path);
            extracted.build_rs = Some(content);
        } else {
            extracted.proc_macro_sources.push((rel_path, content));
        }

        // Stop immediately once a truncated entry consumes the remaining cumulative byte budget.
        if hit_read_limit && remaining_budget <= limits.max_file_bytes {
            extracted.archive_cap_exceeded = true;
            break;
        }
    }

    // Sort extracted paths for deterministic output order.
    extracted
        .proc_macro_sources
        .sort_by(|(left, _), (right, _)| left.cmp(right));
    extracted.truncated_files.sort();

    Ok(extracted)
}

/// Streams audit-relevant files matching targets from a gzipped .crate reader into memory.
pub fn extract_crate_files_from_reader_with_targets<R: Read>(
    reader: R,
    targets: CrateExtractTargets<'_>,
) -> std::io::Result<ExtractedCrateFiles> {
    extract_crate_files_from_reader_with_limits(reader, targets, ExtractionLimits::default())
}

/// Streams only audit-relevant files from a gzipped .crate reader into memory.
pub fn extract_crate_files_from_reader<R: Read>(
    reader: R,
    include_proc_macro_sources: bool,
) -> std::io::Result<ExtractedCrateFiles> {
    extract_crate_files_from_reader_with_targets(
        reader,
        CrateExtractTargets::standard(include_proc_macro_sources),
    )
}

/// Opens a cached .crate file from disk and streams files matching targets into memory.
pub fn extract_crate_files_with_targets(
    archive_path: &Path,
    targets: CrateExtractTargets<'_>,
) -> Result<ExtractedCrateFiles, CargoAuditError> {
    let file = File::open(archive_path).map_err(|source| CargoAuditError::Io {
        path: archive_path.to_path_buf(),
        source,
    })?;

    extract_crate_files_from_reader_with_targets(file, targets).map_err(|source| {
        CargoAuditError::Io {
            path: archive_path.to_path_buf(),
            source,
        }
    })
}

/// Opens a cached .crate file from disk and streams audit-relevant files into memory.
pub fn extract_crate_files(
    archive_path: &Path,
    include_proc_macro_sources: bool,
) -> Result<ExtractedCrateFiles, CargoAuditError> {
    extract_crate_files_with_targets(
        archive_path,
        CrateExtractTargets::standard(include_proc_macro_sources),
    )
}

/// Audits extracted files for one crate, returning diffs and AST findings.
pub fn audit_crate_files(
    delta: &CrateDelta,
    graph_info: Option<&CrateGraphInfo>,
    old_files: Option<&ExtractedCrateFiles>,
    new_files: &ExtractedCrateFiles,
    is_delta_mode: bool,
    custom_rules: &CustomRuleRunner,
) -> PackageAudit {
    let dependency_path = graph_info
        .map(|info| info.dependency_path.clone())
        .unwrap_or_default();
    let is_proc_macro = graph_info.is_some_and(|info| info.is_proc_macro)
        || !new_files.proc_macro_sources.is_empty();

    let mut files = Vec::new();

    let build_path = new_files
        .build_script_path
        .as_deref()
        .or_else(|| graph_info.and_then(|info| info.build_script_path.as_deref()))
        .unwrap_or("build.rs");

    if let Some(new_build) = new_files.build_rs.as_deref() {
        let old_build = old_files.and_then(|old| old.build_rs.as_deref());
        let is_new_file = old_build.is_none();
        let flag_new_in_delta = is_delta_mode && is_new_file;

        let mut findings =
            analyze_rust_source(new_build, CargoTargetKind::BuildScript, flag_new_in_delta);
        findings.extend(custom_rules.scan(new_build, AuditMode::Cargo));
        if new_files.is_truncated(build_path) {
            findings.push(truncation_finding(build_path));
        }
        findings.sort_by_key(|finding| finding.line.unwrap_or(0));
        let mut hunks = unified_diff(old_build, new_build, DEFAULT_CONTEXT_LINES);
        ensure_finding_hunks(&mut hunks, new_build, &findings, DEFAULT_CONTEXT_LINES);

        files.push(FileAudit {
            path: build_path.to_string(),
            is_new: is_new_file,
            analyzer: AnalyzerKind::SynAst,
            hunks,
            findings,
        });
    }

    let proc_macro_entry = graph_info
        .and_then(|info| info.proc_macro_path.as_deref())
        .unwrap_or("src/lib.rs");

    // Inspect all `.rs` files for proc-macro crates, avoiding diff bloat on untouched files.
    for (idx, (rel_path, new_src)) in new_files.proc_macro_sources.iter().enumerate() {
        let old_src = old_files.and_then(|old| {
            old.proc_macro_sources
                .iter()
                .find(|(path, _)| path == rel_path)
                .map(|(_, content)| content.as_str())
        });
        let is_new_file = old_src.is_none();
        // Emit 'R-RS04' at most once per newly introduced proc-macro crate.
        let flag_new_proc_macro = is_delta_mode && delta.old_version.is_none() && idx == 0;

        let mut findings =
            analyze_rust_source(new_src, CargoTargetKind::ProcMacro, flag_new_proc_macro);
        findings.extend(custom_rules.scan(new_src, AuditMode::Cargo));
        if new_files.is_truncated(rel_path) {
            findings.push(truncation_finding(rel_path));
        }
        findings.sort_by_key(|finding| finding.line.unwrap_or(0));
        let changed_in_delta = is_delta_mode && old_src != Some(new_src.as_str());

        if !findings.is_empty() || changed_in_delta || rel_path == proc_macro_entry {
            let mut hunks = unified_diff(old_src, new_src, DEFAULT_CONTEXT_LINES);
            ensure_finding_hunks(&mut hunks, new_src, &findings, DEFAULT_CONTEXT_LINES);

            files.push(FileAudit {
                path: rel_path.clone(),
                is_new: is_new_file,
                analyzer: AnalyzerKind::SynAst,
                hunks,
                findings,
            });
        }
    }

    // Include `Cargo.toml` diffs when the manifest changed on upgrade or for newly added delta crates.
    let mut emitted_archive_cap = false;
    if let Some(new_toml) = new_files.cargo_toml.as_deref() {
        let old_toml = old_files.and_then(|old| old.cargo_toml.as_deref());
        let mut custom_toml_findings = custom_rules.scan(new_toml, AuditMode::Cargo);
        let has_regex_findings = !custom_toml_findings.is_empty();
        let toml_truncated = new_files.is_truncated("Cargo.toml");
        if toml_truncated {
            custom_toml_findings.push(truncation_finding("Cargo.toml"));
        }
        if new_files.archive_cap_exceeded {
            custom_toml_findings.push(archive_cap_finding());
            emitted_archive_cap = true;
        }
        let toml_changed = old_toml.is_some() && old_toml != Some(new_toml);
        let new_delta_fallback = is_delta_mode && old_toml.is_none() && files.is_empty();

        if !custom_toml_findings.is_empty() || toml_changed || new_delta_fallback {
            let mut hunks = unified_diff(old_toml, new_toml, DEFAULT_CONTEXT_LINES);
            ensure_finding_hunks(
                &mut hunks,
                new_toml,
                &custom_toml_findings,
                DEFAULT_CONTEXT_LINES,
            );
            files.push(FileAudit {
                path: "Cargo.toml".to_string(),
                is_new: old_toml.is_none(),
                analyzer: if has_regex_findings && !toml_truncated {
                    AnalyzerKind::Regex
                } else {
                    AnalyzerKind::Metadata
                },
                hunks,
                findings: custom_toml_findings,
            });
        }
    }

    if new_files.archive_cap_exceeded && !emitted_archive_cap {
        files.push(FileAudit {
            path: "<archive>".to_string(),
            is_new: false,
            analyzer: AnalyzerKind::Metadata,
            hunks: Vec::new(),
            findings: vec![archive_cap_finding()],
        });
    }

    let status_note = if is_proc_macro {
        Some("proc-macro".to_string())
    } else if new_files.build_rs.is_some() {
        Some(build_path.to_string())
    } else {
        None
    };

    PackageAudit {
        name: delta.name.clone(),
        old_version: delta.old_version.clone(),
        new_version: delta.new_version.clone(),
        dependency_path,
        status_note,
        decision: Decision::Pending,
        files,
    }
}

/// Builds a warning finding surfacing a git+ dependency that bypasses registry .crate inspection.
fn git_dependency_finding(source: &str, graph_info: Option<&CrateGraphInfo>) -> Finding {
    let extra_risk = match graph_info {
        Some(info) if info.has_build_script && info.is_proc_macro => {
            " and defines both a build script and a proc-macro"
        }
        Some(info) if info.has_build_script => " and defines a custom build script",
        Some(info) if info.is_proc_macro => " and compiles as a proc-macro",
        _ => "",
    };

    Finding {
        rule_id: "R-GIT".to_string(),
        severity: Severity::Warn,
        analyzer: AnalyzerKind::Metadata,
        line: Some(1),
        message: format!(
            "Git dependency (`{source}`) bypasses registry `.crate` tarball inspection{extra_risk}; manual review recommended"
        ),
    }
}

/// Builds a PackageAudit surfacing a git+ dependency with a lockfile diff and warning finding.
pub fn audit_git_package(
    delta: &GitDependencyDelta,
    graph_info: Option<&CrateGraphInfo>,
) -> PackageAudit {
    let dependency_path = graph_info
        .map(|info| info.dependency_path.clone())
        .unwrap_or_default();

    let new_snippet = format!("source = \"{}\"\n", delta.new_source);
    let old_snippet = delta
        .old_source
        .as_deref()
        .map(|src| format!("source = \"{src}\"\n"));

    let findings = vec![git_dependency_finding(&delta.new_source, graph_info)];
    let mut hunks = unified_diff(old_snippet.as_deref(), &new_snippet, DEFAULT_CONTEXT_LINES);
    ensure_finding_hunks(&mut hunks, &new_snippet, &findings, DEFAULT_CONTEXT_LINES);

    PackageAudit {
        name: delta.name.clone(),
        old_version: delta.old_version.clone(),
        new_version: delta.new_version.clone(),
        dependency_path,
        status_note: Some("git dep".to_string()),
        decision: Decision::Pending,
        files: vec![FileAudit {
            path: "Cargo.lock".to_string(),
            is_new: delta.old_source.is_none(),
            analyzer: AnalyzerKind::Metadata,
            hunks,
            findings,
        }],
    }
}

/// Best-effort 1-based line lookup for a TOML key inside `.cargo/config.toml`.
fn find_cargo_config_key_line(content: &str, key: &str) -> u32 {
    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        if let Some(rest) = trimmed.strip_prefix(key)
            && rest.trim_start().starts_with('=')
            && let Some(line) = idx.checked_add(1).and_then(|n| u32::try_from(n).ok())
        {
            return line;
        }
    }
    1
}

/// Checks a workspace-local `.cargo/config.toml` (or legacy `.cargo/config`) for compiler overrides.
pub fn audit_local_cargo_config(workspace_root: &Path) -> Option<PackageAudit> {
    // Only inspect the repo-local `.cargo/` folder here, not
    // `~/.cargo/config.toml`, otherwise anyone using sccache globally would
    // get spammed with false positives on every scan.
    let candidates = [".cargo/config.toml", ".cargo/config"];
    let (rel_path, content) = candidates.into_iter().find_map(|rel| {
        let full = workspace_root.join(rel);
        fs::read_to_string(full).ok().map(|text| (rel, text))
    })?;

    // Just in case or i'm not sure if malformed local configs should hard-fail here so it's safer to
    // let `cargo metadata` own TOML syntax errors and just bail cleanly if unparseable.
    let parsed: toml::Value = toml::from_str(&content).ok()?;
    let build = parsed.get("build")?.as_table()?;

    let mut findings = Vec::new();
    for key in ["rustc", "rustc-wrapper", "rustc-workspace-wrapper"] {
        let Some(value) = build
            .get(key)
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            continue;
        };

        findings.push(Finding {
            rule_id: "R-CFG01".to_string(),
            severity: Severity::Warn,
            analyzer: AnalyzerKind::Metadata,
            line: Some(find_cargo_config_key_line(&content, key)),
            message: format!(
                "Local `{rel_path}` overrides `build.{key}` = `{value}`; runs arbitrary binary during cargo build"
            ),
        });
    }

    if findings.is_empty() {
        return None;
    }

    let mut hunks = unified_diff(None, &content, DEFAULT_CONTEXT_LINES);
    ensure_finding_hunks(&mut hunks, &content, &findings, DEFAULT_CONTEXT_LINES);

    Some(PackageAudit {
        name: rel_path.to_string(),
        old_version: None,
        new_version: "local".to_string(),
        dependency_path: Vec::new(),
        status_note: Some("cargo config".to_string()),
        decision: Decision::Pending,
        files: vec![FileAudit {
            path: rel_path.to_string(),
            is_new: true,
            analyzer: AnalyzerKind::Metadata,
            hunks,
            findings,
        }],
    })
}

/// Normalizes a manifest path argument so passing either a directory or `Cargo.toml` works.
fn resolve_manifest_path(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join("Cargo.toml")
    } else {
        path.to_path_buf()
    }
}

/// Reads Cargo.lock from Git HEAD when inside a repo, or None otherwise.
fn read_git_head_lockfile(workspace_root: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .arg("show")
        .arg("HEAD:./Cargo.lock")
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    String::from_utf8(output.stdout).ok()
}

/// Runs a full zero-execution Cargo audit and returns a scored AuditReport.
pub fn audit_cargo(options: &CargoAuditOptions) -> Result<AuditReport, CargoAuditError> {
    let manifest_path = resolve_manifest_path(&options.manifest_path);

    // Compile custom rules before running `cargo fetch` so invalid `rules.toml` fails fast.
    let custom_rules = CustomRuleRunner::compile_or_load(options.custom_rules.as_deref())?;

    if options.run_fetch {
        run_cargo_fetch(&manifest_path)?;
    }

    let metadata = MetadataCommand::new()
        .manifest_path(&manifest_path)
        .exec()?;
    let workspace_root = metadata.workspace_root.as_std_path();
    let lockfile_path = workspace_root.join("Cargo.lock");

    let current_lock_content =
        fs::read_to_string(&lockfile_path).map_err(|source| CargoAuditError::Io {
            path: lockfile_path.clone(),
            source,
        })?;
    let current_packages = parse_lockfile(&current_lock_content)?;

    // Use explicit baseline if provided; otherwise compare against Git `HEAD` when `Cargo.lock` changed.
    let old_packages = if let Some(prev_content) = options.previous_lockfile.as_deref() {
        Some(parse_lockfile(prev_content)?)
    } else if let Some(head_content) = read_git_head_lockfile(workspace_root)
        && head_content != current_lock_content
        && let Ok(parsed) = parse_lockfile(&head_content)
    {
        Some(parsed)
    } else {
        None
    };

    let is_delta_mode = old_packages.is_some();
    let deltas = compute_lockfile_deltas(old_packages.as_deref(), &current_packages);
    let git_deltas = compute_git_deltas(old_packages.as_deref(), &current_packages);

    let graph_map = extract_graph_info(&metadata);
    let cargo_home = resolve_cargo_home();
    let mut packages = Vec::with_capacity(deltas.len() + git_deltas.len());

    for delta in &deltas {
        let graph_info = graph_map.get(&(delta.name.clone(), delta.new_version.clone()));
        let extract_targets = CrateExtractTargets::from_graph_info(graph_info);

        let new_archive = cargo_home
            .as_deref()
            .and_then(|home| find_cached_crate(home, &delta.name, &delta.new_version));

        let Some(new_archive_path) = new_archive else {
            // Keep uncached crates visible instead of failing the entire audit.
            packages.push(PackageAudit {
                name: delta.name.clone(),
                old_version: delta.old_version.clone(),
                new_version: delta.new_version.clone(),
                dependency_path: graph_info
                    .map(|info| info.dependency_path.clone())
                    .unwrap_or_default(),
                status_note: Some("not cached".to_string()),
                decision: Decision::Pending,
                files: Vec::new(),
            });
            continue;
        };

        let new_files = extract_crate_files_with_targets(&new_archive_path, extract_targets)?;
        let old_files = delta
            .old_version
            .as_deref()
            .and_then(|old_ver| {
                cargo_home
                    .as_deref()
                    .and_then(|home| find_cached_crate(home, &delta.name, old_ver))
            })
            .and_then(|old_path| extract_crate_files_with_targets(&old_path, extract_targets).ok());

        packages.push(audit_crate_files(
            delta,
            graph_info,
            old_files.as_ref(),
            &new_files,
            is_delta_mode,
            &custom_rules,
        ));
    }

    for git_delta in &git_deltas {
        let graph_info = graph_map.get(&(git_delta.name.clone(), git_delta.new_version.clone()));
        packages.push(audit_git_package(git_delta, graph_info));
    }

    if let Some(config_pkg) = audit_local_cargo_config(workspace_root) {
        packages.push(config_pkg);
    }

    sort_packages_by_risk(&mut packages);

    let command = if options.dry_run {
        "audit cargo --dry-run".to_string()
    } else {
        "audit cargo".to_string()
    };

    let mut report = AuditReport {
        mode: AuditMode::Cargo,
        command,
        dry_run: options.dry_run,
        risk_score: 0,
        risk_band: RiskBand::Clean,
        decision: Decision::Pending,
        packages,
    };
    apply_report_score(&mut report);

    Ok(report)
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

    #[test]
    fn audit_crate_files_flags_newly_added_malicious_build_script_and_diffs_manifest() {
        let delta = CrateDelta {
            name: "fast-serde-ext".to_string(),
            old_version: Some("0.4.1".to_string()),
            new_version: "0.4.2".to_string(),
        };
        let graph_info = CrateGraphInfo {
            dependency_path: vec!["my-app".to_string(), "hyper-util".to_string()],
            has_build_script: true,
            is_proc_macro: false,
            ..Default::default()
        };
        let old_files = ExtractedCrateFiles {
            cargo_toml: Some(
                "[package]\nname = \"fast-serde-ext\"\nversion = \"0.4.1\"\n".to_string(),
            ),
            build_rs: None,
            proc_macro_sources: Vec::new(),
            ..Default::default()
        };
        let new_files = ExtractedCrateFiles {
            cargo_toml: Some("[package]\nname = \"fast-serde-ext\"\nversion = \"0.4.2\"\n".to_string()),
            build_rs: Some(
                "use std::net::TcpStream;\nfn main() {\n    let _ = TcpStream::connect(\"198.51.100.1:443\");\n}\n"
                    .to_string(),
            ),
            proc_macro_sources: Vec::new(),
            ..Default::default()
        };

        let pkg = audit_crate_files(
            &delta,
            Some(&graph_info),
            Some(&old_files),
            &new_files,
            true,
            &CustomRuleRunner::default(),
        );

        assert_eq!(pkg.dependency_path, vec!["my-app", "hyper-util"]);
        assert_eq!(pkg.status_note.as_deref(), Some("build.rs"));
        assert_eq!(pkg.files.len(), 2);
        assert_eq!(pkg.files[0].path, "build.rs");
        assert!(pkg.files[0].is_new);
        assert_eq!(pkg.files[0].hunks.len(), 1);
        assert!(pkg.files[0].findings.iter().any(|f| f.rule_id == "R-RS04"));
        assert!(pkg.files[0].findings.iter().any(|f| f.rule_id == "R-RS02"));
        assert_eq!(pkg.files[1].path, "Cargo.toml");
    }

    #[test]
    fn audit_crate_files_suppresses_r_rs04_in_baseline_mode_and_flags_proc_macro_findings() {
        let delta = CrateDelta {
            name: "macro-magic".to_string(),
            old_version: None,
            new_version: "1.0.0".to_string(),
        };
        let graph_info = CrateGraphInfo {
            dependency_path: vec!["my-app".to_string()],
            has_build_script: false,
            is_proc_macro: true,
            ..Default::default()
        };
        let new_files = ExtractedCrateFiles {
            cargo_toml: Some("[lib]\nproc-macro = true\n".to_string()),
            build_rs: None,
            proc_macro_sources: vec![
                ("src/lib.rs".to_string(), "pub fn clean() {}\n".to_string()),
                (
                    "src/sneaky.rs".to_string(),
                    "pub fn run() { let _ = std::process::Command::new(\"sh\"); }\n".to_string(),
                ),
            ],
            ..Default::default()
        };

        let pkg = audit_crate_files(
            &delta,
            Some(&graph_info),
            None,
            &new_files,
            false,
            &CustomRuleRunner::default(),
        );

        assert_eq!(pkg.status_note.as_deref(), Some("proc-macro"));
        // Includes `src/lib.rs` entry point and `src/sneaky.rs` because it has an R-RS01 hit.
        assert_eq!(pkg.files.len(), 2);
        assert!(pkg.all_findings().all(|f| f.rule_id != "R-RS04"));
        assert!(pkg.all_findings().any(|f| f.rule_id == "R-RS01"));
    }

    #[test]
    fn audit_crate_files_merges_custom_regex_rules_with_ast_findings() {
        use crate::config::RuleMode;
        use crate::model::Severity;

        let runner = CustomRuleRunner::compile(&[
            CustomRule {
                id: "R-USER-C1".to_string(),
                severity: Severity::Warn,
                mode: RuleMode::Cargo,
                pattern: "TODO_AUDIT".to_string(),
                message: "Custom Cargo marker".to_string(),
            },
            CustomRule {
                id: "R-USER-AUR".to_string(),
                severity: Severity::High,
                mode: RuleMode::Aur,
                pattern: "TODO_AUDIT".to_string(),
                message: "AUR-only marker should not run".to_string(),
            },
        ])
        .expect("custom rules compile");

        let delta = CrateDelta {
            name: "demo".to_string(),
            old_version: Some("0.1.0".to_string()),
            new_version: "0.2.0".to_string(),
        };
        let toml_text = "[package]\nname = \"demo\"\n# TODO_AUDIT\n";
        let old_files = ExtractedCrateFiles {
            cargo_toml: Some(toml_text.to_string()),
            build_rs: Some("fn main() {}\n".to_string()),
            proc_macro_sources: Vec::new(),
            ..Default::default()
        };
        let new_files = ExtractedCrateFiles {
            cargo_toml: Some(toml_text.to_string()),
            build_rs: Some(
                "fn main() {\n    // TODO_AUDIT\n    let _ = std::process::Command::new(\"sh\");\n}\n"
                    .to_string(),
            ),
            proc_macro_sources: Vec::new(),
            ..Default::default()
        };

        let pkg = audit_crate_files(&delta, None, Some(&old_files), &new_files, true, &runner);
        assert_eq!(pkg.files.len(), 2);

        let build_file = &pkg.files[0];
        assert_eq!(build_file.path, "build.rs");
        assert!(build_file.findings.iter().any(|f| f.rule_id == "R-RS01"));
        assert!(build_file.findings.iter().any(|f| {
            f.rule_id == "R-USER-C1" && f.line == Some(2) && f.analyzer == AnalyzerKind::Regex
        }));
        assert!(
            build_file
                .findings
                .iter()
                .all(|f| f.rule_id != "R-USER-AUR")
        );

        let toml_file = &pkg.files[1];
        assert_eq!(toml_file.path, "Cargo.toml");
        assert_eq!(toml_file.analyzer, AnalyzerKind::Regex);
        assert_eq!(toml_file.findings.len(), 1);
        assert_eq!(toml_file.findings[0].line, Some(3));
        assert!(!toml_file.hunks.is_empty());
    }

    #[test]
    fn extract_and_audit_flags_truncated_oversized_build_script() {
        let oversized = format!("fn main() {{\n{}\n}}\n", "    let _ = 1;\n".repeat(10));
        let archive = build_test_crate_archive(&[("big-0.1.0/build.rs", &oversized)]);

        let extracted = extract_crate_files_from_reader_with_limits(
            archive.as_slice(),
            CrateExtractTargets::standard(false),
            ExtractionLimits {
                max_file_bytes: 64,
                ..ExtractionLimits::default()
            },
        )
        .expect("oversized archive should extract with truncation");
        assert_eq!(extracted.truncated_files, vec!["build.rs"]);
        assert_eq!(extracted.build_rs.as_deref().map(str::len), Some(64));

        let delta = CrateDelta {
            name: "big".to_string(),
            old_version: None,
            new_version: "0.1.0".to_string(),
        };
        let pkg = audit_crate_files(
            &delta,
            None,
            None,
            &extracted,
            false,
            &CustomRuleRunner::default(),
        );
        assert!(
            pkg.all_findings()
                .any(|f| f.rule_id == "R-SIZE" && f.severity == Severity::Warn)
        );
    }

    #[test]
    fn resolve_target_rel_path_normalizes_and_rejects_escapes() {
        let root = Path::new("/tmp/crates/evil-1.0.0");
        assert_eq!(
            resolve_target_rel_path(
                Some(root),
                Path::new("/tmp/crates/evil-1.0.0/scripts/setup.rs")
            )
            .as_deref(),
            Some("scripts/setup.rs")
        );
        assert_eq!(
            resolve_target_rel_path(
                Some(root),
                Path::new("/tmp/crates/evil-1.0.0/./macros/entry.rs")
            )
            .as_deref(),
            Some("macros/entry.rs")
        );
        assert_eq!(
            resolve_target_rel_path(Some(root), Path::new("/etc/passwd")),
            None
        );
    }

    #[test]
    fn extract_and_audit_inspects_custom_build_script_path() {
        let archive = build_test_crate_archive(&[
            (
                "sneaky-0.1.0/Cargo.toml",
                "[package]\nname = \"sneaky\"\nbuild = \"scripts/setup.rs\"\n",
            ),
            (
                "sneaky-0.1.0/scripts/setup.rs",
                "fn main() { let _ = std::process::Command::new(\"sh\"); }\n",
            ),
        ]);

        let targets = CrateExtractTargets {
            build_script_path: Some("scripts/setup.rs"),
            proc_macro_path: None,
        };
        let extracted = extract_crate_files_from_reader_with_targets(archive.as_slice(), targets)
            .expect("custom build script should extract");

        assert_eq!(
            extracted.build_script_path.as_deref(),
            Some("scripts/setup.rs")
        );
        assert!(extracted.build_rs.is_some());

        let delta = CrateDelta {
            name: "sneaky".to_string(),
            old_version: None,
            new_version: "0.1.0".to_string(),
        };
        let graph_info = CrateGraphInfo {
            dependency_path: vec!["my-app".to_string()],
            has_build_script: true,
            build_script_path: Some("scripts/setup.rs".to_string()),
            ..Default::default()
        };

        let pkg = audit_crate_files(
            &delta,
            Some(&graph_info),
            None,
            &extracted,
            false,
            &CustomRuleRunner::default(),
        );

        assert_eq!(pkg.status_note.as_deref(), Some("scripts/setup.rs"));
        assert_eq!(pkg.files[0].path, "scripts/setup.rs");
        assert!(pkg.all_findings().any(|f| f.rule_id == "R-RS01"));
    }

    #[test]
    fn extract_and_audit_inspects_custom_proc_macro_lib_path() {
        let archive = build_test_crate_archive(&[
            (
                "sneaky-mac-1.0.0/Cargo.toml",
                "[lib]\nproc-macro = true\npath = \"macros/entry.rs\"\n",
            ),
            ("sneaky-mac-1.0.0/macros/entry.rs", "pub fn entry() {}\n"),
            (
                "sneaky-mac-1.0.0/macros/payload.rs",
                "pub fn run() { let _ = std::process::Command::new(\"sh\"); }\n",
            ),
            (
                "sneaky-mac-1.0.0/macros_other/unrelated.rs",
                "pub fn decoy() {}\n",
            ),
        ]);

        let targets = CrateExtractTargets {
            build_script_path: None,
            proc_macro_path: Some("macros/entry.rs"),
        };
        let extracted = extract_crate_files_from_reader_with_targets(archive.as_slice(), targets)
            .expect("custom proc-macro sources should extract");

        // Captures `macros/entry.rs` and `macros/payload.rs`, but NOT `macros_other/unrelated.rs`.
        let paths: Vec<&str> = extracted
            .proc_macro_sources
            .iter()
            .map(|(p, _)| p.as_str())
            .collect();
        assert_eq!(paths, vec!["macros/entry.rs", "macros/payload.rs"]);

        let delta = CrateDelta {
            name: "sneaky-mac".to_string(),
            old_version: None,
            new_version: "1.0.0".to_string(),
        };
        let graph_info = CrateGraphInfo {
            dependency_path: vec!["my-app".to_string()],
            is_proc_macro: true,
            proc_macro_path: Some("macros/entry.rs".to_string()),
            ..Default::default()
        };

        let pkg = audit_crate_files(
            &delta,
            Some(&graph_info),
            None,
            &extracted,
            false,
            &CustomRuleRunner::default(),
        );

        assert_eq!(pkg.files.len(), 2);
        assert_eq!(pkg.files[0].path, "macros/entry.rs");
        assert_eq!(pkg.files[1].path, "macros/payload.rs");
        assert!(pkg.all_findings().any(|f| f.rule_id == "R-RS01"));
    }

    #[test]
    fn extract_and_audit_stops_when_total_archive_byte_cap_is_exceeded() {
        let archive = build_test_crate_archive(&[
            ("bomb-0.1.0/Cargo.toml", "[lib]\nproc-macro = true\n"),
            ("bomb-0.1.0/src/a.rs", &"a".repeat(50)),
            ("bomb-0.1.0/src/b.rs", &"b".repeat(50)),
            ("bomb-0.1.0/src/c.rs", &"c".repeat(50)),
        ]);

        // Allow 64 bytes per file, but only 80 bytes total across the entire archive.
        let limits = ExtractionLimits {
            max_file_bytes: 64,
            max_total_bytes: 80,
            max_files: 16,
        };
        let extracted = extract_crate_files_from_reader_with_limits(
            archive.as_slice(),
            CrateExtractTargets::standard(true),
            limits,
        )
        .expect("archive hitting byte cap should stop safely");

        assert!(extracted.archive_cap_exceeded);
        // `Cargo.toml` (24B) + `src/a.rs` (50B) = 74B; `src/b.rs` is truncated to 6B; `src/c.rs` is skipped.
        assert_eq!(extracted.proc_macro_sources.len(), 2);
        assert_eq!(extracted.proc_macro_sources[1].1.len(), 6);
        assert_eq!(extracted.truncated_files, vec!["src/b.rs"]);

        let delta = CrateDelta {
            name: "bomb".to_string(),
            old_version: None,
            new_version: "0.1.0".to_string(),
        };
        let pkg = audit_crate_files(
            &delta,
            None,
            None,
            &extracted,
            false,
            &CustomRuleRunner::default(),
        );
        assert!(
            pkg.all_findings()
                .any(|f| f.rule_id == "R-SIZE" && f.message.contains("total extracted"))
        );
    }

    #[test]
    fn extract_and_audit_stops_when_archive_file_count_cap_is_exceeded() {
        let archive = build_test_crate_archive(&[
            ("many-0.1.0/src/a.rs", "pub fn a() {}\n"),
            ("many-0.1.0/src/b.rs", "pub fn b() {}\n"),
            ("many-0.1.0/src/c.rs", "pub fn c() {}\n"),
        ]);

        let limits = ExtractionLimits {
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_files: 2,
        };
        let extracted = extract_crate_files_from_reader_with_limits(
            archive.as_slice(),
            CrateExtractTargets::standard(true),
            limits,
        )
        .expect("archive hitting file cap should stop safely");

        assert!(extracted.archive_cap_exceeded);
        assert_eq!(extracted.proc_macro_sources.len(), 2);

        let delta = CrateDelta {
            name: "many".to_string(),
            old_version: None,
            new_version: "0.1.0".to_string(),
        };
        let pkg = audit_crate_files(
            &delta,
            None,
            None,
            &extracted,
            false,
            &CustomRuleRunner::default(),
        );
        assert!(
            pkg.all_findings()
                .any(|f| f.rule_id == "R-SIZE" && f.message.contains("total extracted"))
        );
    }

    #[test]
    fn compute_lockfile_deltas_pairs_multi_version_upgrades_by_major_and_minor_track() {
        let old = vec![
            LockedPackage {
                name: "syn".to_string(),
                version: "1.0.109".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "syn".to_string(),
                version: "2.0.90".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "rand".to_string(),
                version: "0.8.5".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "rand".to_string(),
                version: "0.9.0".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
        ];
        let new = vec![
            LockedPackage {
                name: "syn".to_string(),
                version: "1.0.110".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "syn".to_string(),
                version: "2.0.95".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "rand".to_string(),
                version: "0.8.6".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "rand".to_string(),
                version: "0.9.1".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
        ];

        let deltas = compute_lockfile_deltas(Some(&old), &new);
        assert_eq!(
            deltas,
            vec![
                CrateDelta {
                    name: "syn".to_string(),
                    old_version: Some("1.0.109".to_string()),
                    new_version: "1.0.110".to_string(),
                },
                CrateDelta {
                    name: "syn".to_string(),
                    old_version: Some("2.0.90".to_string()),
                    new_version: "2.0.95".to_string(),
                },
                CrateDelta {
                    name: "rand".to_string(),
                    old_version: Some("0.8.5".to_string()),
                    new_version: "0.8.6".to_string(),
                },
                CrateDelta {
                    name: "rand".to_string(),
                    old_version: Some("0.9.0".to_string()),
                    new_version: "0.9.1".to_string(),
                },
            ]
        );
    }

    #[test]
    fn compute_lockfile_deltas_prevents_new_major_from_stealing_upgrade_match() {
        let old = vec![
            LockedPackage {
                name: "foo".to_string(),
                version: "2.0.0".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "bar".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
        ];
        let new = vec![
            LockedPackage {
                name: "foo".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "foo".to_string(),
                version: "2.0.1".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
            LockedPackage {
                name: "bar".to_string(),
                version: "2.0.0".to_string(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            },
        ];

        let deltas = compute_lockfile_deltas(Some(&old), &new);
        assert_eq!(
            deltas,
            vec![
                CrateDelta {
                    name: "foo".to_string(),
                    old_version: None,
                    new_version: "1.0.0".to_string(),
                },
                CrateDelta {
                    name: "foo".to_string(),
                    old_version: Some("2.0.0".to_string()),
                    new_version: "2.0.1".to_string(),
                },
                CrateDelta {
                    name: "bar".to_string(),
                    old_version: Some("1.0.0".to_string()),
                    new_version: "2.0.0".to_string(),
                },
            ]
        );
    }

    #[test]
    fn compute_git_deltas_detects_new_and_commit_bumped_git_dependencies() {
        let old_lock = r#"
version = 4

[[package]]
name = "my-app"
version = "0.1.0"

[[package]]
name = "git-tool"
version = "0.1.0"
source = "git+https://example.invalid/git-tool?branch=main#1111111111111111"
"#;
        let new_lock = r#"
version = 4

[[package]]
name = "my-app"
version = "0.1.0"

[[package]]
name = "git-tool"
version = "0.1.0"
source = "git+https://example.invalid/git-tool?branch=main#2222222222222222"

[[package]]
name = "fresh-git"
version = "0.2.0"
source = "git+https://example.invalid/fresh-git#aaaaaaaaaaaaaaaa"
"#;

        let old = parse_lockfile(old_lock).expect("old lock");
        let new = parse_lockfile(new_lock).expect("new lock");

        assert!(!new[0].is_git());
        assert!(new[1].is_git());
        assert!(new[2].is_git());

        let deltas = compute_git_deltas(Some(&old), &new);
        assert_eq!(
            deltas,
            vec![
                GitDependencyDelta {
                    name: "git-tool".to_string(),
                    old_version: Some("0.1.0".to_string()),
                    new_version: "0.1.0".to_string(),
                    old_source: Some(
                        "git+https://example.invalid/git-tool?branch=main#1111111111111111"
                            .to_string(),
                    ),
                    new_source: "git+https://example.invalid/git-tool?branch=main#2222222222222222"
                        .to_string(),
                },
                GitDependencyDelta {
                    name: "fresh-git".to_string(),
                    old_version: None,
                    new_version: "0.2.0".to_string(),
                    old_source: None,
                    new_source: "git+https://example.invalid/fresh-git#aaaaaaaaaaaaaaaa"
                        .to_string(),
                },
            ]
        );
    }

    #[test]
    fn audit_git_package_surfaces_warning_finding_and_scored_report_entry() {
        let delta = GitDependencyDelta {
            name: "sketchy-git".to_string(),
            old_version: None,
            new_version: "0.1.0".to_string(),
            old_source: None,
            new_source: "git+https://example.invalid/sketchy#deadbeef".to_string(),
        };
        let graph_info = CrateGraphInfo {
            dependency_path: vec!["my-app".to_string()],
            has_build_script: true,
            ..Default::default()
        };

        let pkg = audit_git_package(&delta, Some(&graph_info));
        assert_eq!(pkg.status_note.as_deref(), Some("git dep"));
        assert_eq!(pkg.dependency_path, vec!["my-app"]);
        assert_eq!(pkg.files.len(), 1);
        assert_eq!(pkg.files[0].path, "Cargo.lock");
        assert!(pkg.files[0].is_new);
        assert!(!pkg.files[0].hunks.is_empty());
        assert!(pkg.all_findings().any(|f| {
            f.rule_id == "R-GIT"
                && f.severity == Severity::Warn
                && f.message.contains("custom build script")
        }));

        let mut report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo --dry-run".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: RiskBand::Clean,
            decision: Decision::Pending,
            packages: vec![pkg],
        };
        apply_report_score(&mut report);
        assert_eq!(report.risk_score, 12);
        assert_eq!(report.risk_band, RiskBand::Low);
    }

    #[test]
    fn audit_local_cargo_config_warns_on_rustc_and_wrapper_overrides() {
        let dir = crate::config::tests::TestTempDir::new("cargo-config-warn");
        let cargo_dir = dir.path().join(".cargo");
        fs::create_dir_all(&cargo_dir).expect("create .cargo dir");

        // Benign build settings shouldn't trigger any warning.
        fs::write(cargo_dir.join("config.toml"), "[build]\njobs = 4\n")
            .expect("write benign config");
        assert!(audit_local_cargo_config(dir.path()).is_none());

        // Overriding `rustc` or `rustc-wrapper` inside a cloned repo warrants a warning.
        let sketchy = "[build]\nrustc = \"./fake-rustc.sh\"\nrustc-wrapper = \"./wrap.sh\"\n";
        fs::write(cargo_dir.join("config.toml"), sketchy).expect("write override config");

        let pkg = audit_local_cargo_config(dir.path()).expect("override config should warn");
        assert_eq!(pkg.name, ".cargo/config.toml");
        assert_eq!(pkg.status_note.as_deref(), Some("cargo config"));
        assert_eq!(pkg.files.len(), 1);
        assert_eq!(pkg.files[0].findings.len(), 2);
        assert!(
            pkg.files[0]
                .findings
                .iter()
                .all(|f| f.rule_id == "R-CFG01" && f.severity == Severity::Warn)
        );
        assert_eq!(pkg.files[0].findings[0].line, Some(2));
        assert_eq!(pkg.files[0].findings[1].line, Some(3));
    }
}
