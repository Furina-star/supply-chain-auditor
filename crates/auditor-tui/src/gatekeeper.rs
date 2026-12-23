//! Safe gatekeeper command builders and dry-run previews for Cargo and AUR approvals.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::Path;
use std::process::{Command, Stdio};

use auditor_core::config::AurHelper;
use auditor_core::engines::aur::{
    AurError, AurFetchedFiles, AurPackageInfo, CachedAurRevision, save_cached_revision,
};
use auditor_core::model::{AuditMode, AuditReport, Decision, Finding};
use thiserror::Error;

/// Errors returned while constructing post-audit gatekeeper commands.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GatekeeperError {
    #[error("No supported AUR helper (`paru`, `yay`, or `makepkg`) found in PATH")]
    NoAurHelper,

    #[error("Refusing to pass unsafe package name '{0}' to AUR helper")]
    UnsafePackageName(String),

    #[error("Failed to launch `{program}`: {message}")]
    SpawnFailed { program: String, message: String },

    #[error("Command `{command}` failed with {status}")]
    CommandFailed { command: String, status: String },
}

/// Cargo subcommand executed when approving a Cargo audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoAction {
    Build,
    #[cfg_attr(not(test), allow(dead_code))]
    Update,
}

impl CargoAction {
    /// Cargo subcommand token for this action.
    const fn subcommand(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Update => "update",
        }
    }
}

/// External command spec constructed without shell interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatekeeperCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl GatekeeperCommand {
    /// Shell-safe human-readable preview of this command.
    pub fn preview(&self) -> String {
        let mut out = String::from(shell_quote_arg(&self.program).as_ref());
        for arg in &self.args {
            out.push(' ');
            out.push_str(shell_quote_arg(arg).as_ref());
        }
        out
    }

    /// Converts this spec into a Command ready for execution.
    pub fn to_std_command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        cmd
    }
}

/// Planned post-audit action derived from approved packages and --dry-run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatekeeperPlan {
    NothingToRun,
    DryRun(Vec<GatekeeperCommand>),
    Execute(Vec<GatekeeperCommand>),
}

impl GatekeeperPlan {
    /// Formatted preview strings for every planned command.
    pub fn previews(&self) -> Vec<String> {
        match self {
            Self::NothingToRun => Vec::new(),
            Self::DryRun(commands) | Self::Execute(commands) => {
                commands.iter().map(GatekeeperCommand::preview).collect()
            }
        }
    }
}

/// Builds a cargo gatekeeper command (cargo build or cargo update) with optional manifest path.
pub fn build_cargo_command(action: CargoAction, manifest_path: Option<&Path>) -> GatekeeperCommand {
    let mut args = vec![action.subcommand().to_string()];
    if let Some(path) = manifest_path {
        args.push("--manifest-path".to_string());
        args.push(path.to_string_lossy().into_owned());
    }
    GatekeeperCommand {
        program: "cargo".to_string(),
        args,
    }
}

/// Resolves an AurHelper setting into a concrete helper executable using PATH.
#[cfg_attr(not(test), allow(dead_code))]
pub fn resolve_aur_helper(configured: AurHelper) -> Result<AurHelper, GatekeeperError> {
    resolve_aur_helper_with(configured, command_in_path)
}

/// Resolves an AurHelper using a custom availability probe for deterministic tests.
fn resolve_aur_helper_with<F>(
    configured: AurHelper,
    mut is_available: F,
) -> Result<AurHelper, GatekeeperError>
where
    F: FnMut(&str) -> bool,
{
    match configured {
        AurHelper::Auto => {
            if is_available("paru") {
                Ok(AurHelper::Paru)
            } else if is_available("yay") {
                Ok(AurHelper::Yay)
            } else if is_available("makepkg") {
                Ok(AurHelper::Makepkg)
            } else {
                Err(GatekeeperError::NoAurHelper)
            }
        }
        explicit => Ok(explicit),
    }
}

/// Builds AUR install commands for packages using the resolved helper.
#[cfg_attr(not(test), allow(dead_code))]
pub fn build_aur_commands<S: AsRef<str>>(
    helper: AurHelper,
    packages: &[S],
) -> Result<Vec<GatekeeperCommand>, GatekeeperError> {
    let mut validated = Vec::with_capacity(packages.len());
    for pkg in packages {
        let name = pkg.as_ref().trim();
        if !is_safe_package_name(name) {
            return Err(GatekeeperError::UnsafePackageName(pkg.as_ref().to_string()));
        }
        validated.push(name.to_string());
    }

    if validated.is_empty() {
        return Ok(Vec::new());
    }

    let resolved = resolve_aur_helper(helper)?;
    build_aur_commands_for_resolved(resolved, validated)
}

/// Builds AUR commands once AurHelper::Auto has resolved to a concrete tool.
fn build_aur_commands_for_resolved(
    helper: AurHelper,
    packages: Vec<String>,
) -> Result<Vec<GatekeeperCommand>, GatekeeperError> {
    let cmd = match helper {
        AurHelper::Paru => {
            let mut args = Vec::with_capacity(packages.len() + 2);
            args.push("-S".to_string());
            // Terminate option parsing so package names can never be treated as flags.
            args.push("--".to_string());
            args.extend(packages);
            GatekeeperCommand {
                program: "paru".to_string(),
                args,
            }
        }
        AurHelper::Yay => {
            let mut args = Vec::with_capacity(packages.len() + 2);
            args.push("-S".to_string());
            args.push("--".to_string());
            args.extend(packages);
            GatekeeperCommand {
                program: "yay".to_string(),
                args,
            }
        }
        AurHelper::Makepkg => GatekeeperCommand {
            program: "makepkg".to_string(),
            args: vec!["-si".to_string()],
        },
        AurHelper::Auto => return Err(GatekeeperError::NoAurHelper),
    };

    Ok(vec![cmd])
}

/// Builds a GatekeeperPlan for all approved packages in report.
pub fn build_plan(
    report: &AuditReport,
    cargo_manifest: Option<&Path>,
    cargo_action: CargoAction,
    aur_helper: AurHelper,
) -> Result<GatekeeperPlan, GatekeeperError> {
    build_plan_with_probe(
        report,
        cargo_manifest,
        cargo_action,
        aur_helper,
        command_in_path,
    )
}

/// Builds a GatekeeperPlan using a custom PATH probe for unit tests.
fn build_plan_with_probe<F>(
    report: &AuditReport,
    cargo_manifest: Option<&Path>,
    cargo_action: CargoAction,
    aur_helper: AurHelper,
    is_available: F,
) -> Result<GatekeeperPlan, GatekeeperError>
where
    F: FnMut(&str) -> bool,
{
    if report.decision == Decision::Aborted {
        return Ok(GatekeeperPlan::NothingToRun);
    }

    let approved: Vec<&str> = report
        .packages
        .iter()
        .filter(|pkg| pkg.decision == Decision::Approved)
        .map(|pkg| pkg.name.as_str())
        .collect();

    if approved.is_empty() {
        return Ok(GatekeeperPlan::NothingToRun);
    }

    let commands = match report.mode {
        AuditMode::Cargo => vec![build_cargo_command(cargo_action, cargo_manifest)],
        AuditMode::Aur => {
            let mut validated = Vec::with_capacity(approved.len());
            for name in approved {
                let trimmed = name.trim();
                if !is_safe_package_name(trimmed) {
                    return Err(GatekeeperError::UnsafePackageName(name.to_string()));
                }
                validated.push(trimmed.to_string());
            }
            let resolved = resolve_aur_helper_with(aur_helper, is_available)?;
            build_aur_commands_for_resolved(resolved, validated)?
        }
    };

    if report.dry_run {
        Ok(GatekeeperPlan::DryRun(commands))
    } else {
        Ok(GatekeeperPlan::Execute(commands))
    }
}

/// Number of packages with CRITICAL findings that remain unresolved.
pub fn unresolved_critical_count(report: &AuditReport) -> usize {
    report
        .packages
        .iter()
        .filter(|pkg| {
            !matches!(pkg.decision, Decision::Approved | Decision::Quarantined)
                && pkg.all_findings().any(Finding::blocks_auto_approve)
        })
        .count()
}

/// True when any package with CRITICAL findings remains unapproved and unquarantined.
pub fn has_unresolved_critical(report: &AuditReport) -> bool {
    unresolved_critical_count(report) > 0
}

/// Runs one GatekeeperCommand, optionally discarding child output.
fn execute_command_inner(command: &GatekeeperCommand, quiet: bool) -> Result<(), GatekeeperError> {
    let mut cmd = command.to_std_command();
    if quiet {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let status = cmd.status().map_err(|err| GatekeeperError::SpawnFailed {
        program: command.program.clone(),
        message: err.to_string(),
    })?;

    if !status.success() {
        let detail = status.code().map_or_else(
            || "termination by signal".to_string(),
            |code| format!("exit code {code}"),
        );
        return Err(GatekeeperError::CommandFailed {
            command: command.preview(),
            status: detail,
        });
    }

    Ok(())
}

/// Runs one GatekeeperCommand inheriting standard terminal I/O.
pub fn execute_command(command: &GatekeeperCommand) -> Result<(), GatekeeperError> {
    execute_command_inner(command, false)
}

/// Runs all planned commands sequentially, stopping at the first failure.
pub fn execute_commands(commands: &[GatekeeperCommand]) -> Result<(), GatekeeperError> {
    for command in commands {
        execute_command(command)?;
    }
    Ok(())
}

/// Atomically caches fetched AUR revisions under cache_root for approved matching versions.
pub fn save_approved_aur_revisions(
    cache_root: &Path,
    report: &AuditReport,
    fetched: &[(AurPackageInfo, AurFetchedFiles)],
) -> Result<usize, AurError> {
    let approved_versions: BTreeMap<&str, &str> = report
        .packages
        .iter()
        .filter(|pkg| pkg.decision == Decision::Approved)
        .map(|pkg| (pkg.name.as_str(), pkg.new_version.as_str()))
        .collect();

    if approved_versions.is_empty() {
        return Ok(0);
    }

    let mut saved_bases: BTreeSet<&str> = BTreeSet::new();
    let mut saved_count = 0usize;

    for (info, files) in fetched {
        // Never cache an upstream revision whose version differs from what the user audited.
        if approved_versions.get(info.name.as_str()) != Some(&info.version.as_str()) {
            continue;
        }
        if !saved_bases.insert(info.package_base.as_str()) {
            continue;
        }

        let revision = CachedAurRevision {
            version: info.version.clone(),
            maintainer: info.maintainer.clone(),
            files: files.clone(),
        };
        save_cached_revision(cache_root, &info.package_base, &revision)?;
        saved_count += 1;
    }

    Ok(saved_count)
}

/// Validates that an AUR package name cannot inject flags, paths, or control characters.
fn is_safe_package_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '\\'))
}

/// Quotes a command argument only when needed for readable, copy-safe dry-run previews.
fn shell_quote_arg(arg: &str) -> Cow<'_, str> {
    if arg.is_empty() {
        return Cow::Borrowed("''");
    }
    let is_plain = arg.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'+' | b'@')
    });
    if is_plain {
        return Cow::Borrowed(arg);
    }
    let escaped = arg.replace('\'', "'\\''");
    Cow::Owned(format!("'{escaped}'"))
}

/// True when program resolves to an executable file on PATH.
fn command_in_path(program: &str) -> bool {
    let Some(path_env) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_env).any(|dir| is_executable_file(&dir.join(program)))
}

/// True when path exists as a regular executable file.
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use auditor_core::model::{PackageAudit, RiskBand};

    use super::*;

    // Builds a minimal package fixture with the requested decision.
    fn package(name: &str, decision: Decision) -> PackageAudit {
        PackageAudit {
            name: name.to_string(),
            old_version: None,
            new_version: "1.0.0".to_string(),
            dependency_path: Vec::new(),
            status_note: None,
            decision,
            files: Vec::new(),
        }
    }

    // Builds a minimal report fixture for plan builder tests.
    fn report(mode: AuditMode, dry_run: bool, packages: Vec<PackageAudit>) -> AuditReport {
        AuditReport {
            mode,
            command: "test".to_string(),
            dry_run,
            risk_score: 0,
            risk_band: RiskBand::Clean,
            decision: Decision::Pending,
            packages,
        }
    }

    #[test]
    fn build_cargo_command_handles_build_update_and_quoted_manifest_path() {
        let build = build_cargo_command(CargoAction::Build, None);
        assert_eq!(build.preview(), "cargo build");

        let std_cmd = build.to_std_command();
        assert_eq!(std_cmd.get_program(), OsStr::new("cargo"));
        let args: Vec<&OsStr> = std_cmd.get_args().collect();
        assert_eq!(args, [OsStr::new("build")]);

        let update = build_cargo_command(
            CargoAction::Update,
            Some(Path::new("/tmp/my workspace/Cargo.toml")),
        );
        assert_eq!(
            update.preview(),
            "cargo update --manifest-path '/tmp/my workspace/Cargo.toml'"
        );
    }

    #[test]
    fn resolve_aur_helper_auto_prefers_paru_then_yay_then_makepkg() {
        assert_eq!(
            resolve_aur_helper_with(AurHelper::Auto, |bin| bin == "paru" || bin == "yay"),
            Ok(AurHelper::Paru)
        );
        assert_eq!(
            resolve_aur_helper_with(AurHelper::Auto, |bin| bin == "yay" || bin == "makepkg"),
            Ok(AurHelper::Yay)
        );
        assert_eq!(
            resolve_aur_helper_with(AurHelper::Auto, |bin| bin == "makepkg"),
            Ok(AurHelper::Makepkg)
        );
        assert_eq!(
            resolve_aur_helper_with(AurHelper::Auto, |_| false),
            Err(GatekeeperError::NoAurHelper)
        );
        assert_eq!(
            resolve_aur_helper_with(AurHelper::Yay, |_| false),
            Ok(AurHelper::Yay)
        );
    }

    #[test]
    fn build_aur_commands_formats_helpers_and_rejects_unsafe_names() {
        let paru = build_aur_commands(AurHelper::Paru, &["yay-bin", "ripgrep-git"])
            .expect("paru command builds");
        assert_eq!(paru[0].preview(), "paru -S -- yay-bin ripgrep-git");

        let yay = build_aur_commands(AurHelper::Yay, &["yay-bin"]).expect("yay command builds");
        assert_eq!(yay[0].preview(), "yay -S -- yay-bin");

        let makepkg =
            build_aur_commands(AurHelper::Makepkg, &["yay-bin"]).expect("makepkg command builds");
        assert_eq!(makepkg[0].preview(), "makepkg -si");

        for bad in ["", "   ", "--noconfirm", "foo bar", "../evil", "pkg\nrm"] {
            assert!(matches!(
                build_aur_commands(AurHelper::Paru, &[bad]),
                Err(GatekeeperError::UnsafePackageName(_))
            ));
        }
    }

    #[test]
    fn build_plan_returns_dry_run_previews_and_skips_aborted_or_unapproved() {
        let mut aborted = report(
            AuditMode::Cargo,
            true,
            vec![package("serde", Decision::Approved)],
        );
        aborted.decision = Decision::Aborted;
        assert_eq!(
            build_plan(&aborted, None, CargoAction::Build, AurHelper::Auto),
            Ok(GatekeeperPlan::NothingToRun)
        );

        let pending_only = report(
            AuditMode::Aur,
            false,
            vec![
                package("yay-bin", Decision::Pending),
                package("evil-pkg", Decision::Quarantined),
            ],
        );
        assert_eq!(
            build_plan(&pending_only, None, CargoAction::Build, AurHelper::Paru),
            Ok(GatekeeperPlan::NothingToRun)
        );

        let dry_aur = report(
            AuditMode::Aur,
            true,
            vec![
                package("yay-bin", Decision::Approved),
                package("evil-pkg", Decision::Quarantined),
                package("paru-bin", Decision::Approved),
            ],
        );
        let plan =
            build_plan_with_probe(&dry_aur, None, CargoAction::Build, AurHelper::Auto, |bin| {
                bin == "yay"
            })
            .expect("dry-run plan builds");
        assert!(matches!(plan, GatekeeperPlan::DryRun(_)));
        assert_eq!(plan.previews(), vec!["yay -S -- yay-bin paru-bin"]);

        let live_cargo = report(
            AuditMode::Cargo,
            false,
            vec![package("serde", Decision::Approved)],
        );
        let live_plan = build_plan(
            &live_cargo,
            Some(Path::new("demo/Cargo.toml")),
            CargoAction::Build,
            AurHelper::Auto,
        )
        .expect("live cargo plan builds");
        assert!(matches!(live_plan, GatekeeperPlan::Execute(_)));
        assert_eq!(
            live_plan.previews(),
            vec!["cargo build --manifest-path demo/Cargo.toml"]
        );
    }

    #[test]
    fn unresolved_critical_tracks_pending_vs_approved_and_quarantined() {
        use auditor_core::model::{AnalyzerKind, FileAudit, Severity};

        let crit_pkg = |name: &str, decision: Decision| PackageAudit {
            name: name.to_string(),
            old_version: None,
            new_version: "1.0.0".to_string(),
            dependency_path: Vec::new(),
            status_note: None,
            decision,
            files: vec![FileAudit {
                path: "build.rs".to_string(),
                is_new: true,
                analyzer: AnalyzerKind::SynAst,
                hunks: Vec::new(),
                findings: vec![Finding {
                    rule_id: "R-RS02".to_string(),
                    severity: Severity::Critical,
                    analyzer: AnalyzerKind::SynAst,
                    line: Some(4),
                    message: "network call".to_string(),
                }],
            }],
        };

        let pending = report(
            AuditMode::Cargo,
            false,
            vec![crit_pkg("evil-a", Decision::Pending)],
        );
        assert_eq!(unresolved_critical_count(&pending), 1);
        assert!(has_unresolved_critical(&pending));

        let resolved = report(
            AuditMode::Cargo,
            false,
            vec![
                crit_pkg("evil-a", Decision::Approved),
                crit_pkg("evil-b", Decision::Quarantined),
            ],
        );
        assert_eq!(unresolved_critical_count(&resolved), 0);
        assert!(!has_unresolved_critical(&resolved));
    }

    // Runs commands with silenced stdio so expected failures stay out of test output.
    fn execute_commands_quiet(commands: &[GatekeeperCommand]) -> Result<(), GatekeeperError> {
        for command in commands {
            execute_command_inner(command, true)?;
        }
        Ok(())
    }

    #[test]
    fn execute_commands_handles_success_failure_and_missing_binary() {
        assert_eq!(execute_commands(&[]), Ok(()));

        let ok_cmd = GatekeeperCommand {
            program: "cargo".to_string(),
            args: vec!["--version".to_string()],
        };
        assert_eq!(execute_commands_quiet(&[ok_cmd]), Ok(()));

        let fail_cmd = GatekeeperCommand {
            program: "cargo".to_string(),
            args: vec!["--definitely-invalid-flag-xyz".to_string()],
        };
        assert!(matches!(
            execute_commands_quiet(&[fail_cmd]),
            Err(GatekeeperError::CommandFailed { .. })
        ));

        let missing_cmd = GatekeeperCommand {
            program: "__supply_chain_auditor_missing_binary__".to_string(),
            args: Vec::new(),
        };
        assert!(matches!(
            execute_commands_quiet(&[missing_cmd]),
            Err(GatekeeperError::SpawnFailed { .. })
        ));
    }

    #[test]
    fn save_approved_aur_revisions_caches_matching_approved_and_skips_mismatched() {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        use auditor_core::engines::aur::{AurInstallScript, load_cached_revision};

        // RAII temp dir guard so cache test artifacts always clean up.
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supply-chain-auditor-gatekeeper-cache-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp cache dir");
        let guard = Guard(dir);

        let audit = report(
            AuditMode::Aur,
            false,
            vec![
                package("approved-pkg", Decision::Approved),
                package("stale-pkg", Decision::Approved),
                package("pending-pkg", Decision::Pending),
            ],
        );

        let fetched = vec![
            (
                AurPackageInfo {
                    name: "approved-pkg".to_string(),
                    package_base: "approved-base".to_string(),
                    version: "1.0.0".to_string(),
                    maintainer: Some("alice".to_string()),
                    last_modified: None,
                    out_of_date: None,
                },
                AurFetchedFiles {
                    pkgbuild: "pkgname=approved-pkg\npkgver=1.0.0\n".to_string(),
                    install_script: Some(AurInstallScript {
                        filename: "approved.install".to_string(),
                        content: "post_install() { :; }\n".to_string(),
                    }),
                },
            ),
            (
                AurPackageInfo {
                    name: "stale-pkg".to_string(),
                    package_base: "stale-base".to_string(),
                    version: "2.0.0".to_string(),
                    maintainer: Some("bob".to_string()),
                    last_modified: None,
                    out_of_date: None,
                },
                AurFetchedFiles {
                    pkgbuild: "pkgname=stale-pkg\npkgver=2.0.0\n".to_string(),
                    install_script: None,
                },
            ),
            (
                AurPackageInfo {
                    name: "pending-pkg".to_string(),
                    package_base: "pending-base".to_string(),
                    version: "1.0.0".to_string(),
                    maintainer: Some("carol".to_string()),
                    last_modified: None,
                    out_of_date: None,
                },
                AurFetchedFiles {
                    pkgbuild: "pkgname=pending-pkg\npkgver=1.0.0\n".to_string(),
                    install_script: None,
                },
            ),
        ];

        let saved = save_approved_aur_revisions(&guard.0, &audit, &fetched)
            .expect("approved revisions save atomically");
        assert_eq!(saved, 1);

        let loaded = load_cached_revision(&guard.0, "approved-base")
            .expect("cache reads back")
            .expect("approved-base should be cached");
        assert_eq!(loaded.version, "1.0.0");
        assert_eq!(loaded.maintainer.as_deref(), Some("alice"));
        assert!(loaded.files.install_script.is_some());

        assert_eq!(
            load_cached_revision(&guard.0, "stale-base").expect("stale lookup succeeds"),
            None
        );
        assert_eq!(
            load_cached_revision(&guard.0, "pending-base").expect("pending lookup succeeds"),
            None
        );
    }

    #[test]
    fn save_approved_aur_revisions_persists_exact_bytes_from_audit_outcome_without_network() {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        use auditor_core::engines::aur::{AurAuditOutcome, AurInstallScript, load_cached_revision};

        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supply-chain-auditor-toctou-snapshot-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp cache dir");
        let guard = Guard(dir);

        let exact_pkgbuild =
            "# Maintainer: Alice\npkgname=audited-pkg\npkgver=1.0.0\n# exact-audited-bytes\n";
        let exact_install = "post_install() { echo exact-hook-bytes; }\n";

        let outcome = AurAuditOutcome {
            report: report(
                AuditMode::Aur,
                false,
                vec![package("audited-pkg", Decision::Approved)],
            ),
            snapshots: vec![(
                AurPackageInfo {
                    name: "audited-pkg".to_string(),
                    package_base: "audited-base".to_string(),
                    version: "1.0.0".to_string(),
                    maintainer: Some("alice".to_string()),
                    last_modified: None,
                    out_of_date: None,
                },
                AurFetchedFiles {
                    pkgbuild: exact_pkgbuild.to_string(),
                    install_script: Some(AurInstallScript {
                        filename: "audited-pkg.install".to_string(),
                        content: exact_install.to_string(),
                    }),
                },
            )],
        };

        // Synchronous call with no Tokio runtime or HTTP client proves zero network re-fetch.
        let saved = save_approved_aur_revisions(&guard.0, &outcome.report, &outcome.snapshots)
            .expect("snapshot cache write should succeed offline");
        assert_eq!(saved, 1);

        let loaded = load_cached_revision(&guard.0, "audited-base")
            .expect("cache should load")
            .expect("audited-base must exist");
        assert_eq!(loaded.files.pkgbuild, exact_pkgbuild);
        assert_eq!(
            loaded
                .files
                .install_script
                .as_ref()
                .map(|s| s.content.as_str()),
            Some(exact_install)
        );
    }
}
