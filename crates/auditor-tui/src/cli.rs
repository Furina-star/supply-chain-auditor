//! Command-line argument definitions and helpers for supply-chain-auditor.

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
            .map(|Command::Audit(args)| match args.target {
                AuditTarget::Cargo => AuditMode::Cargo,
                AuditTarget::Aur => AuditMode::Aur,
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
                Some(Command::Audit(args)) => match args.target {
                    AuditTarget::Cargo => "audit cargo",
                    AuditTarget::Aur => "audit aur",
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
}

/// Top-level CLI subcommands
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inspect Cargo dependencies or AUR packages before build or installation.
    Audit(AuditArgs),
}

/// Arugments shared under the 'audit' subcommand.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Target package ecosystem to audit.
    #[command(subcommand)]
    pub target: AuditTarget,
}

/// Package ecosystem targets supported by 'audit'
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum AuditTarget {
    /// Audit Rust dependencies ('Cargo.lock', 'build.rs', and 'proc-macro' crates).
    Cargo,
    /// Audit Arch User Repository packages. ('PKGBUILD' and '.install' hooks).
    Aur,
}

/// CLI theme overrirde choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ThemeChoice {
    /// Built-in Obsidian Slate palette.
    Default,
    /// Dynamic Matugen palette loaded from XDG config with silent fallback.
    Matugen,
    /// Automatically use matugen if available, falling back to Obsidian Slate.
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
