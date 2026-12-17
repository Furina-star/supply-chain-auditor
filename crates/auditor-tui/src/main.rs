//! Interactive Ratatui gatekeeper and CLI entry point for supply-chain-auditor.

mod app;
mod cli;
mod demo;
mod event;
mod theme;

use std::process::ExitCode;

use anyhow::Result;
use auditor_core::model::{AuditMode, AuditReport, Decision, RiskBand};
use auditor_core::scoring::apply_report_score;
use clap::{CommandFactory, Parser};

use crate::cli::Cli;
use crate::theme::Theme;

/// Exit code returned when an unexpected runtime or I/O error occurs.
const EXIT_ERROR: u8 = 1;

/// Exit code returned when critical findings block automated approval.
const EXIT_BLOCKED: u8 = 2;

fn main() -> ExitCode {
    let args = Cli::parse();

    match run(&args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Dispatches CLI invocations to headless JSON reporting or the interactive TUI shell.
fn run(args: &Cli) -> Result<ExitCode> {
    let Some(mode) = args.resolve_mode() else {
        Cli::command().print_help()?;
        println!();
        return Ok(ExitCode::SUCCESS);
    };

    let active_theme = Theme::load(args.theme, args.colors_disabled());

    let report = if args.demo.is_some() {
        demo::build_report(mode, args.command_label(), args.dry_run)
    } else {
        let mut empty = AuditReport {
            mode,
            command: args.command_label(),
            dry_run: args.dry_run,
            risk_score: 0,
            risk_band: RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        apply_report_score(&mut empty);
        empty
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let target_label = match mode {
            AuditMode::Cargo => "Cargo",
            AuditMode::Aur => "AUR",
        };
        let source = if args.demo.is_some() { "demo" } else { "live" };

        println!(
            "supply-chain-auditor v{} — {source} {target_label} audit ({} packages, risk {}/100 {}, accent: {:?})",
            auditor_core::core_version(),
            report.packages.len(),
            report.risk_score,
            report.risk_band.label(),
            active_theme.accent,
        );
    }

    if report.has_critical() {
        Ok(ExitCode::from(EXIT_BLOCKED))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}
