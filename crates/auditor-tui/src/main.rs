//! Interactive Ratatui gatekeeper and CLI entry point for supply-chain-auditor.

mod app;
mod cli;
mod demo;
mod event;
mod theme;
mod ui;

use std::io;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow};
use auditor_core::engines::cargo::{CargoAuditOptions, audit_cargo};
use auditor_core::model::{AuditMode, AuditReport, Decision, RiskBand};
use auditor_core::scoring::apply_report_score;
use clap::{CommandFactory, Parser};
use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;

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

    let final_report = if args.json {
        let report = if args.demo.is_some() {
            demo::build_report(mode, args.command_label(), args.dry_run)
        } else if mode == AuditMode::Cargo {
            run_cargo_audit_async(args.cargo_options()).await?
        } else {
            empty_report(mode, args.command_label(), args.dry_run)
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        report
    } else {
        let (initial_report, cargo_options) = if args.demo.is_some() {
            (
                demo::build_report(mode, args.command_label(), args.dry_run),
                None,
            )
        } else if mode == AuditMode::Cargo {
            (
                empty_report(mode, args.command_label(), args.dry_run),
                Some(args.cargo_options()),
            )
        } else {
            (empty_report(mode, args.command_label(), args.dry_run), None)
        };
        run_tui(initial_report, cargo_options, &active_theme).await?
    };

    if final_report.decision == Decision::Aborted || final_report.has_critical() {
        Ok(ExitCode::from(EXIT_BLOCKED))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Builds an empty placeholder report used while a background scan runs or for stubbed modes.
fn empty_report(mode: AuditMode, command: String, dry_run: bool) -> AuditReport {
    let mut empty = AuditReport {
        mode,
        command,
        dry_run,
        risk_score: 0,
        risk_band: RiskBand::Clean,
        decision: Decision::Pending,
        packages: Vec::new(),
    };
    apply_report_score(&mut empty);
    empty
}

/// Runs the blocking zero-execution Cargo audit engine on Tokio's blocking thread pool.
async fn run_cargo_audit_async(options: CargoAuditOptions) -> Result<AuditReport> {
    tokio::task::spawn_blocking(move || audit_cargo(&options))
        .await
        .context("Cargo audit worker task panicked")?
        .map_err(Into::into)
}

// RAII guard that enables terminal mouse capture and always disables it on exit.
struct MouseCaptureGuard;

impl MouseCaptureGuard {
    // Enables crossterm mouse capture on stdout.
    fn enable() -> io::Result<Self> {
        execute!(io::stdout(), EnableMouseCapture)?;
        Ok(Self)
    }
}

impl Drop for MouseCaptureGuard {
    // Restores normal terminal mouse handling before exiting alternate screen.
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableMouseCapture);
    }
}

/// Enters Ratatui alternate-screen mode, runs the event loop, and always restores the terminal.
async fn run_tui(
    report: AuditReport,
    cargo_options: Option<CargoAuditOptions>,
    theme: &Theme,
) -> Result<AuditReport> {
    let mut terminal = ratatui::init();
    let _mouse_guard = MouseCaptureGuard::enable().ok();
    let result = tui_event_loop(&mut terminal, report, cargo_options, theme).await;
    drop(_mouse_guard);
    ratatui::restore();
    result
}

/// Drives redraws strictly on incoming terminal or background scanner events until quit.
async fn tui_event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    report: AuditReport,
    cargo_options: Option<CargoAuditOptions>,
    theme: &Theme,
) -> Result<AuditReport> {
    let mut app = AppState::new(report);
    let (mut events, event_tx) = EventHandler::spawn();

    if let Some(options) = cargo_options {
        app.status_message = Some("Scanning Cargo dependencies...".to_string());
        tokio::spawn(async move {
            let outcome = match run_cargo_audit_async(options).await {
                Ok(scanned) => AppEvent::AuditComplete(Box::new(scanned)),
                Err(err) => AppEvent::AuditFailed(format!("{err:#}")),
            };
            let _ = event_tx.send(outcome);
        });
    } else {
        drop(event_tx);
    }

    let mut dirty = true;
    loop {
        if dirty {
            terminal.draw(|frame| ui::render(frame, &mut app, theme))?;
            dirty = false;
        }

        let Some(first_event) = events.next().await else {
            break;
        };

        // Process the waking event plus any already-queued burst before redrawing once.
        let mut next_event = Some(first_event);
        while let Some(event) = next_event {
            match event {
                AppEvent::Key(key) => {
                    app.handle_key(key);
                    dirty = true;
                    if app.should_quit {
                        break;
                    }
                }
                AppEvent::Mouse(mouse) => {
                    dirty |= app.handle_mouse(mouse);
                }
                // Resize wakes the loop so Ratatui automatically re-layouts on the next draw.
                AppEvent::Resize => {
                    dirty = true;
                }
                AppEvent::AuditComplete(scanned) => {
                    app.apply_report(*scanned);
                    dirty = true;
                }
                AppEvent::AuditFailed(message) => {
                    return Err(anyhow!(message));
                }
            }
            next_event = events.try_recv();
        }

        if app.should_quit {
            break;
        }
    }

    Ok(app.report)
}
