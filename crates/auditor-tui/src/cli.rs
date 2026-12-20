//! Command-line argument definitions and helpers for supply-chain-auditor.

use std::path::PathBuf;

use auditor_core::engines::aur::AurAuditOptions;
use auditor_core::engines::cargo::CargoAuditOptions;
use auditor_core::model::AuditMode;
use clap::{Args, Parser, Subcommand, ValueEnum};

/// Fast, keyboard-driven Ratatui gatekeeper for auditing Cargo dependencies and AUR packages.
#[derive(Debug, Parser)]
#[command(name = "supply-chain-auditor", version, about)]
pub struct Cli {
    /// Subcommand to execute (for example, 'audit cargo' or 'audit aur').
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Run without executing build scripts, cargo builds or AUR helpers.
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Emit machine-readable JSON output for headless CI pipelines instead of launching the TUI.
    #[arg(long, global = true)]
    pub json: bool,

    /// Color theme selection overriding 'config.toml'.
    #[arg(long, value_enum, global = true)]
    pub theme: Option<ThemeChoice>,

    /// Disable ANSI colors (also respected via the 'NO_COLOR' environment variable).
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Launch with built-in mock audit fixtures instead of scanning local packages.
    #[arg(long, value_enum)]
    pub demo: Option<DemoMode>,
}

impl Cli {
    /// Resolves the target ecosystem from --demo or the audit subcommand.
    pub fn resolve_mode(&self) -> Option<AuditMode> {
        if let Some(demo) = self.demo {
            return Some(match demo {
                DemoMode::Cargo => AuditMode::Cargo,
                DemoMode::Aur => AuditMode::Aur,
            });
        }

        self.command
            .as_ref()
            .map(|Command::Audit(args)| match &args.target {
                AuditTarget::Cargo { .. } => AuditMode::Cargo,
                AuditTarget::Aur { .. } => AuditMode::Aur,
            })
    }

    /// Formats the invocation label shown in the top TUI status pill.
    pub fn command_label(&self) -> String {
        let base = if let Some(demo) = self.demo {
            match demo {
                DemoMode::Cargo => "--demo cargo",
                DemoMode::Aur => "--demo aur",
            }
        } else {
            match &self.command {
                Some(Command::Audit(args)) => match &args.target {
                    AuditTarget::Cargo { .. } => "audit cargo",
                    AuditTarget::Aur { .. } => "audit aur",
                },
                None => "supply-chain-auditor",
            }
        };

        if self.dry_run {
            format!("{base} --dry-run")
        } else {
            base.to_string()
        }
    }

    /// True when colors are disabled via --no-color or NO_COLOR.
    pub fn colors_disabled(&self) -> bool {
        self.no_color || std::env::var_os("NO_COLOR").is_some()
    }

    /// Builds CargoAuditOptions from CLI arguments when auditing Cargo dependencies.
    pub fn cargo_options(&self) -> CargoAuditOptions {
        let mut options = CargoAuditOptions {
            dry_run: self.dry_run,
            ..Default::default()
        };

        if let Some(Command::Audit(args)) = &self.command
            && let AuditTarget::Cargo {
                manifest_path,
                no_fetch,
            } = &args.target
        {
            if let Some(path) = manifest_path {
                options.manifest_path = path.clone();
            }
            options.run_fetch = !no_fetch;
        }

        options
    }

    /// Builds AurAuditOptions from CLI arguments when auditing AUR packages.
    pub fn aur_options(&self) -> AurAuditOptions {
        let mut options = AurAuditOptions {
            dry_run: self.dry_run,
            ..Default::default()
        };

        if let Some(Command::Audit(args)) = &self.command
            && let AuditTarget::Aur {
                packages,
                cache_dir,
            } = &args.target
        {
            options.packages = packages.clone();
            options.cache_dir = cache_dir.clone();
        }

        options
    }
}

/// Top-level CLI subcommands
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inspect Cargo dependencies or AUR packages before build or installation.
    Audit(AuditArgs),
}

/// Arguments shared under the 'audit' subcommand.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Target package ecosystem to audit.
    #[command(subcommand)]
    pub target: AuditTarget,
}

/// Package ecosystem targets supported by 'audit'
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum AuditTarget {
    /// Audit Rust dependencies (`Cargo.lock`, `build.rs`, and `proc-macro` crates).
    Cargo {
        /// Path to `Cargo.toml` or workspace directory (defaults to `./Cargo.toml`).
        #[arg(long)]
        manifest_path: Option<PathBuf>,
        /// Skip `cargo fetch` and inspect only already-cached `.crate` archives.
        #[arg(long)]
        no_fetch: bool,
    },
    /// Audit Arch User Repository packages (`PKGBUILD` and `.install` hooks).
    Aur {
        /// Specific AUR package names to audit (defaults to installed 'pacman -Qm' packages).
        packages: Vec<String>,
        /// Override the local AUR revision cache directory (defaults to XDG data dir).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
}

/// CLI theme override choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ThemeChoice {
    /// Built-in Ice Blue palette.
    Default,
    /// Dynamic Matugen palette loaded from XDG config with silent fallback.
    Matugen,
    /// Automatically use matugen if available, falling back to Ice Blue.
    Auto,
}

/// Built-in demo fixture modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DemoMode {
    /// Show the Cargo dependency tree and 'build.rs' AST mockup fixture.
    Cargo,
    /// Show the AUR 'PKGBUILD' and '.install' mockup fixture.
    Aur,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_audit_cargo_with_trailing_global_flags() {
        let cli = Cli::try_parse_from([
            "supply-chain-auditor",
            "audit",
            "cargo",
            "--dry-run",
            "--json",
        ])
        .expect("audit cargo invocation should parse");

        assert_eq!(cli.resolve_mode(), Some(AuditMode::Cargo));
        assert_eq!(cli.command_label(), "audit cargo --dry-run");
        assert!(cli.dry_run);
        assert!(cli.json);
        assert_eq!(cli.theme, None);
    }

    #[test]
    fn parses_audit_aur_with_leading_global_flags() {
        let cli = Cli::try_parse_from([
            "supply-chain-auditor",
            "--dry-run",
            "--no-color",
            "audit",
            "aur",
        ])
        .expect("audit aur invocation with leading flags should parse");

        assert_eq!(cli.resolve_mode(), Some(AuditMode::Aur));
        assert_eq!(cli.command_label(), "audit aur --dry-run");
        assert!(cli.dry_run);
        assert!(cli.no_color);
    }

    #[test]
    fn parses_demo_mode_with_theme_override() {
        let cli = Cli::try_parse_from([
            "supply-chain-auditor",
            "--demo",
            "aur",
            "--theme",
            "matugen",
        ])
        .expect("demo invocation should parse");

        assert_eq!(cli.resolve_mode(), Some(AuditMode::Aur));
        assert_eq!(cli.command_label(), "--demo aur");
        assert_eq!(cli.demo, Some(DemoMode::Aur));
        assert_eq!(cli.theme, Some(ThemeChoice::Matugen));
    }

    #[test]
    fn bare_invocation_resolves_no_audit_mode() {
        let cli = Cli::try_parse_from(["supply-chain-auditor"])
            .expect("bare invocation should parse without error");

        assert_eq!(cli.resolve_mode(), None);
        assert_eq!(cli.command_label(), "supply-chain-auditor");
    }

    #[test]
    fn parses_audit_cargo_manifest_path_and_no_fetch_flags() {
        let cli = Cli::try_parse_from([
            "supply-chain-auditor",
            "audit",
            "cargo",
            "--manifest-path",
            "demo/Cargo.toml",
            "--no-fetch",
            "--dry-run",
        ])
        .expect("audit cargo flags should parse");

        let opts = cli.cargo_options();
        assert_eq!(opts.manifest_path, PathBuf::from("demo/Cargo.toml"));
        assert!(!opts.run_fetch);
        assert!(opts.dry_run);
    }

    #[test]
    fn parses_audit_aur_packages_and_cache_dir_flags() {
        let cli = Cli::try_parse_from([
            "supply-chain-auditor",
            "audit",
            "aur",
            "yay",
            "paru-bin",
            "--cache-dir",
            "/tmp/aur-cache",
            "--dry-run",
            "--json",
        ])
        .expect("audit aur flags and positional packages should parse");

        let opts = cli.aur_options();
        assert_eq!(opts.packages, vec!["yay", "paru-bin"]);
        assert_eq!(opts.cache_dir, Some(PathBuf::from("/tmp/aur-cache")));
        assert!(opts.dry_run);
        assert!(cli.json);
    }
}
