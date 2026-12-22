//! Safe gatekeeper command builders and dry-run previews for Cargo and AUR approvals.

use std::borrow::Cow;
use std::env;
use std::path::Path;
use std::process::Command;

use auditor_core::config::AurHelper;
use auditor_core::model::{AuditMode, AuditReport, Decision};
use thiserror::Error;

/// Errors returned while constructing post-audit gatekeeper commands.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GatekeeperError {
    #[error("No supported AUR helper (`paru`, `yay`, or `makepkg`) found in PATH")]
    NoAurHelper,

    #[error("Refusing to pass unsafe package name '{0}' to AUR helper")]
    UnsafePackageName(String),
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
    #[cfg_attr(not(test), allow(dead_code))]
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
}
