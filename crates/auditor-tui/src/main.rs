//! Interactive Ratatui gatekeeper and CLI entry point for supply-chain-auditor.

mod app;
mod cli;
mod demo;
mod event;
mod theme;
mod ui;

use std::process::ExitCode;

use anyhow::{Context, Result};
use auditor_core::engines::cargo::{CargoAuditOptions, audit_cargo};
use auditor_core::model::{AuditMode, AuditReport, Decision, RiskBand};
use auditor_core::scoring::apply_report_score;
use clap::{CommandFactory, Parser};

use crate::app::AppState;
use crate::cli::Cli;
use crate::event::{AppEvent, EventHandler};
use crate::theme::Theme;

/// Exit code returned when an unexpected runtime or I/O error occurs.
const EXIT_ERROR: u8 = 1;

/// Exit code returned when critical findings block automated approval.
const EXIT_BLOCKED: u8 = 2;

#[tokio::main]
async fn main() -> ExitCode {
    let args = Cli::parse();

    match run(&args).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Dispatches CLI invocations to headless JSON reporting or the interactive TUI shell.
async fn run(args: &Cli) -> Result<ExitCode> {
    let Some(mode) = args.resolve_mode() else {
        Cli::command().print_help()?;
        println!();
        return Ok(ExitCode::SUCCESS);
    };

    let active_theme = Theme::load(args.theme, args.colors_disabled());

    let report = if args.demo.is_some() {
        demo::build_report(mode, args.command_label(), args.dry_run)
    } else if mode == AuditMode::Cargo {
        run_cargo_audit_async(args.cargo_options()).await?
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

    let final_report = if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        report
    } else {
        run_tui(report, &active_theme).await?
    };

    if final_report.decision == Decision::Aborted || final_report.has_critical() {
        Ok(ExitCode::from(EXIT_BLOCKED))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Runs the blocking zero-execution Cargo audit engine on Tokio's blocking thread pool.
async fn run_cargo_audit_async(options: CargoAuditOptions) -> Result<AuditReport> {
    tokio::task::spawn_blocking(move || audit_cargo(&options))
        .await
        .context("Cargo audit worker task panicked")?
        .map_err(Into::into)
}

/// Enter Ratatui alternate-screen mode, runs the event loop, and always restores the terminal.
async fn run_tui(report: AuditReport, theme: &Theme) -> Result<AuditReport> {
    let mut terminal = ratatui::init();
    let result = tui_event_loop(&mut terminal, report, theme).await;
    ratatui::restore();
    result
}

/// Derives redraws strictly on incoming terminal key or resize events until quit.
async fn tui_event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    report: AuditReport,
    theme: &Theme,
) -> Result<AuditReport> {
    let mut app = AppState::new(report);
    let mut events = EventHandler::spawn();

    loop {
        terminal.draw(|frame| ui::render(frame, &app, theme))?;

        let Some(event) = events.next().await else {
            break;
        };

        match event {
            AppEvent::Key(key) => {
                app.handle_key(key);
                if app.should_quit {
                    break;
                }
            }
            // Resize wakes the loop so Ratatui automatically re-layouts on the next draw.
            AppEvent::Resize(_, _) => {}
        }
    }

    Ok(app.report)
}
