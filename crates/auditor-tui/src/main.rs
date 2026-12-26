//! Interactive Ratatui gatekeeper and CLI entry point for supply-chain-auditor.

#![forbid(unsafe_code)]

mod app;
mod cli;
mod demo;
mod event;
mod gatekeeper;
mod theme;
mod ui;

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io;
use std::panic;
use std::process::ExitCode;
use std::sync::Once;

use anyhow::{Context, Result, anyhow};
use auditor_core::config::{
    AppConfig, QuarantineList, ThemeSetting, default_data_dir, default_quarantine_path,
    load_config, load_quarantine,
};
use auditor_core::engines::aur::{
    AurAuditOptions, AurFetchedFiles, AurPackageInfo, audit_aur, audit_aur_with_progress,
    default_aur_cache_dir, ensure_arch_environment,
};
use auditor_core::engines::cargo::{CargoAuditOptions, audit_cargo};
use auditor_core::export::export_report_json;
use auditor_core::model::{AuditMode, AuditReport, Decision, RiskBand};
use clap::{CommandFactory, Parser};
use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;

use crate::app::{AppState, StatusKind};
use crate::cli::{AuditTarget, Cli, Command, ThemeChoice};
use crate::event::{AppEvent, EventHandler};
use crate::gatekeeper::{
    CargoAction, GatekeeperPlan, build_plan, execute_commands, execute_makepkg_packages,
    has_unresolved_critical, save_approved_aur_revisions,
};
use crate::theme::Theme;

const EXIT_ERROR: u8 = 1;

// Non-zero exit code for CI when critical findings block auto-approve.
const EXIT_BLOCKED: u8 = 2;

#[tokio::main]
async fn main() -> ExitCode {
    let args = Cli::parse();

    match run(&args).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", sanitize_cli_output(&format!("{err:#}")));
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// True when `ch` is a Unicode BiDi control or zero-width spoofing character.
const fn is_cli_spoofing_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// Consumes an ECMA-48 CSI (`ESC [` or `0x9B`) sequence without swallowing following lines.
fn skip_csi_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&next) = chars.peek() {
        if ('\x20'..='\x3f').contains(&next) {
            chars.next();
        } else if ('\x40'..='\x7E').contains(&next) {
            chars.next();
            break;
        } else {
            break;
        }
    }
}

/// Consumes a string-terminated escape sequence (OSC/DCS/SOS/PM/APC) until ST or optional BEL.
fn skip_string_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    while let Some(next) = chars.next() {
        if (allow_bel && next == '\x07') || next == '\u{009C}' {
            break;
        }
        if next == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

/// Strips ANSI/OSC escape sequences and neutralizes control or BiDi chars before CLI printing.
fn sanitize_cli_output(input: &str) -> Cow<'_, str> {
    let needs_sanitizing = input
        .chars()
        .any(|ch| (ch.is_control() && ch != '\n' && ch != '\t') || is_cli_spoofing_char(ch));
    if !needs_sanitizing {
        return Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\x1B' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    skip_csi_sequence(&mut chars);
                }
                Some(']') => {
                    chars.next();
                    skip_string_sequence(&mut chars, true);
                }
                Some('P' | 'X' | '^' | '_') => {
                    chars.next();
                    skip_string_sequence(&mut chars, false);
                }
                Some(next) if ('\x20'..='\x7E').contains(&next) => {
                    // Consume 2-byte / intermediate ESC sequences (e.g. `ESC c`, `ESC ( B`).
                    chars.next();
                    if ('\x20'..='\x2F').contains(&next) {
                        while let Some(&c) = chars.peek() {
                            chars.next();
                            if ('\x30'..='\x7E').contains(&c) {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            },
            // 8-bit C1 CSI (`0x9B`) and string sequences (`0x90`, `0x98`, `0x9D`, `0x9E`, `0x9F`).
            '\u{009B}' => skip_csi_sequence(&mut chars),
            '\u{009D}' => skip_string_sequence(&mut chars, true),
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                skip_string_sequence(&mut chars, false);
            }
            '\r' => {
                // Normalize CRLF cleanly while neutralizing lone `\r` line-overwrite attempts.
                if chars.peek() != Some(&'\n') {
                    out.push('\u{FFFD}');
                }
            }
            '\n' | '\t' => out.push(ch),
            c if is_cli_spoofing_char(c) => {
                let _ = write!(out, "[U+{:04X}]", u32::from(c));
            }
            c if c.is_control() => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }

    Cow::Owned(out)
}

/// Dispatches CLI arguments to headless JSON output or the TUI.
async fn run(args: &Cli) -> Result<ExitCode> {
    let Some(mode) = args.resolve_mode() else {
        Cli::command().print_help()?;
        println!();
        return Ok(ExitCode::SUCCESS);
    };

    let app_config = match load_config() {
        Ok(config) => config,
        Err(err) => {
            eprintln!(
                "warning: {}",
                sanitize_cli_output(&format!("{err}; using default config"))
            );
            AppConfig::default()
        }
    };
    let theme_choice = resolve_theme_choice(args.theme, app_config.theme);
    let active_theme = Theme::load(Some(theme_choice), args.colors_disabled());

    let (final_report, aur_snapshots) = if args.json {
        let report = if args.demo.is_some() {
            demo::build_report(mode, args.command_label(), args.dry_run)
        } else if mode == AuditMode::Cargo {
            run_cargo_audit_async(args.cargo_options()).await?
        } else {
            audit_aur(&args.aur_options()).await?
        };
        println!("{}", export_report_json(&report)?);
        (report, Vec::new())
    } else {
        let (initial_report, background_job) = if args.demo.is_some() {
            (
                demo::build_report(mode, args.command_label(), args.dry_run),
                None,
            )
        } else if mode == AuditMode::Cargo {
            (
                empty_report(mode, args.command_label(), args.dry_run),
                Some(BackgroundAudit::Cargo(args.cargo_options())),
            )
        } else {
            // Fail fast with a clear message before entering alternate screen on non-Arch systems.
            ensure_arch_environment()?;
            (
                empty_report(mode, args.command_label(), args.dry_run),
                Some(BackgroundAudit::Aur(args.aur_options())),
            )
        };
        let outcome = run_tui(initial_report, background_job, &active_theme).await?;
        (outcome.report, outcome.aur_snapshots)
    };

    if !args.json && args.demo.is_none() {
        let plan = build_plan(
            &final_report,
            cargo_manifest_path(args),
            CargoAction::Build,
            app_config.aur_helper,
            &aur_snapshots,
        )?;
        let executed = match &plan {
            GatekeeperPlan::NothingToRun => false,
            GatekeeperPlan::DryRun(_) => {
                for preview in plan.previews() {
                    println!("[dry-run] {}", sanitize_cli_output(&preview));
                }
                false
            }
            GatekeeperPlan::Execute(commands) => {
                for preview in plan.previews() {
                    println!("Running: {}", sanitize_cli_output(&preview));
                }
                execute_commands(commands)?;
                true
            }
            GatekeeperPlan::ExecuteMakepkg(bases) => {
                execute_makepkg_packages(bases)?;
                true
            }
        };

        if executed
            && final_report.mode == AuditMode::Aur
            && let Some(cache_root) = default_aur_cache_dir()
            && let Err(err) =
                save_approved_aur_revisions(&cache_root, &final_report, &aur_snapshots)
        {
            eprintln!(
                "warning: {}",
                sanitize_cli_output(&format!("failed to update AUR revision cache: {err}"))
            );
        }
    }

    Ok(exit_code_for_report(&final_report))
}

/// Resolves the effective ThemeChoice, letting CLI --theme override config.toml.
const fn resolve_theme_choice(
    cli_theme: Option<ThemeChoice>,
    config_theme: ThemeSetting,
) -> ThemeChoice {
    if let Some(choice) = cli_theme {
        return choice;
    }
    match config_theme {
        ThemeSetting::Default => ThemeChoice::Default,
        ThemeSetting::Matugen => ThemeChoice::Matugen,
        ThemeSetting::Auto => ThemeChoice::Auto,
    }
}

/// Extracts an explicit --manifest-path from a Cargo CLI invocation, if provided.
fn cargo_manifest_path(args: &Cli) -> Option<&std::path::Path> {
    match &args.command {
        Some(Command::Audit(audit)) => match &audit.target {
            AuditTarget::Cargo { manifest_path, .. } => manifest_path.as_deref(),
            AuditTarget::Aur { .. } => None,
        },
        None => None,
    }
}

/// Builds an empty placeholder report displayed while a background scan runs.
fn empty_report(mode: AuditMode, command: String, dry_run: bool) -> AuditReport {
    AuditReport {
        mode,
        command,
        dry_run,
        risk_score: 0,
        risk_band: RiskBand::Clean,
        decision: Decision::Pending,
        packages: Vec::new(),
    }
}

/// Runs the blocking Cargo audit engine on Tokio's blocking pool.
async fn run_cargo_audit_async(options: CargoAuditOptions) -> Result<AuditReport> {
    tokio::task::spawn_blocking(move || audit_cargo(&options))
        .await
        .context("Cargo audit worker task panicked")?
        .map_err(Into::into)
}

/// Maps a finished report to its CLI exit code (0 clean/approved, 2 blocked).
fn exit_code_for_report(report: &AuditReport) -> ExitCode {
    if report.decision == Decision::Aborted || has_unresolved_critical(report) {
        ExitCode::from(EXIT_BLOCKED)
    } else {
        ExitCode::SUCCESS
    }
}

/// Final TUI audit state returned once the user finishes or aborts.
struct TuiAuditOutcome {
    report: AuditReport,
    aur_snapshots: Vec<(AurPackageInfo, AurFetchedFiles)>,
}

/// Background live audit job executed asynchronously while the TUI stays responsive.
enum BackgroundAudit {
    Cargo(CargoAuditOptions),
    Aur(AurAuditOptions),
}

impl BackgroundAudit {
    /// Transient status text shown in the TUI while scanning.
    const fn status_message(&self) -> &'static str {
        match self {
            Self::Cargo(_) => "Scanning Cargo dependencies...",
            Self::Aur(_) => "Scanning AUR packages...",
        }
    }

    /// Runs the configured background audit and streams progress updates to the TUI channel.
    async fn execute(
        self,
        event_tx: &tokio::sync::mpsc::UnboundedSender<AppEvent>,
    ) -> Result<TuiAuditOutcome> {
        match self {
            Self::Cargo(options) => Ok(TuiAuditOutcome {
                report: run_cargo_audit_async(options).await?,
                aur_snapshots: Vec::new(),
            }),
            Self::Aur(options) => {
                let tx = event_tx.clone();
                let outcome = audit_aur_with_progress(&options, move |progress| {
                    let msg = format!(
                        "Scanning AUR packages ({}/{}): {}...",
                        progress.completed, progress.total, progress.package_base
                    );
                    let _ = tx.send(AppEvent::AuditProgress(msg));
                })
                .await?;
                Ok(TuiAuditOutcome {
                    report: outcome.report,
                    aur_snapshots: outcome.snapshots,
                })
            }
        }
    }
}

/// RAII guard that enables terminal mouse capture and always disables it on exit.
struct MouseCaptureGuard;

impl MouseCaptureGuard {
    /// Enables crossterm mouse capture on stdout.
    fn enable() -> io::Result<Self> {
        execute!(io::stdout(), EnableMouseCapture)?;
        Ok(Self)
    }
}

impl Drop for MouseCaptureGuard {
    /// Restores normal terminal mouse handling before exiting alternate screen.
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableMouseCapture);
    }
}

/// Chains `DisableMouseCapture` ahead of the active panic hook once per process.
fn install_mouse_cleanup_panic_hook() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let prev_hook = panic::take_hook();
        panic::set_hook(Box::new(move |panic_info| {
            // Run before `ratatui::restore()` prints the panic so mouse escape
            // codes don`t keep flooding the user's shell after a crash.
            let _ = execute!(io::stdout(), DisableMouseCapture);
            prev_hook(panic_info);
        }));
    });
}

/// Enters alternate-screen mode, runs the event loop, and always restores the terminal.
async fn run_tui(
    report: AuditReport,
    background_job: Option<BackgroundAudit>,
    theme: &Theme,
) -> Result<TuiAuditOutcome> {
    let mut terminal = ratatui::init();
    install_mouse_cleanup_panic_hook();
    let _mouse_guard = MouseCaptureGuard::enable().ok();
    let result = tui_event_loop(&mut terminal, report, background_job, theme).await;
    drop(_mouse_guard);
    ratatui::restore();
    result
}

/// Drives redraws from incoming terminal or background scanner events until quit.
async fn tui_event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    report: AuditReport,
    background_job: Option<BackgroundAudit>,
    theme: &Theme,
) -> Result<TuiAuditOutcome> {
    let (quarantine, mut pending_quarantine_warning) = match load_quarantine() {
        Ok(list) => (list, None),
        Err(err) => (QuarantineList::default(), Some(format!("Warning: {err}"))),
    };
    let export_dir = default_data_dir().map(|dir| dir.join("exports"));
    let mut app = AppState::new(report)
        .with_quarantine(quarantine, default_quarantine_path())
        .with_export_dir(export_dir);
    let mut aur_snapshots = Vec::new();
    let (mut events, event_tx) = EventHandler::spawn();

    if let Some(job) = background_job {
        app.start_scanning(job.status_message());
        tokio::spawn(async move {
            let outcome = match job.execute(&event_tx).await {
                Ok(scanned) => AppEvent::AuditComplete {
                    report: Box::new(scanned.report),
                    aur_snapshots: scanned.aur_snapshots,
                },
                Err(err) => AppEvent::AuditFailed(format!("{err:#}")),
            };
            let _ = event_tx.send(outcome);
        });
    } else {
        if let Some(warning) = pending_quarantine_warning.take() {
            app.set_status(StatusKind::Warn, warning);
        }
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
                AppEvent::AuditProgress(message) => {
                    app.update_scan_progress(message);
                    dirty = true;
                }
                AppEvent::AuditComplete {
                    report,
                    aur_snapshots: snapshots,
                } => {
                    app.apply_report(*report);
                    aur_snapshots = snapshots;
                    // Preserve any quarantine load warning once the live scan finishes.
                    if let Some(warning) = pending_quarantine_warning.take() {
                        app.set_status(StatusKind::Warn, warning);
                    }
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

    Ok(TuiAuditOutcome {
        report: app.report,
        aur_snapshots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_core::model::{AnalyzerKind, FileAudit, Finding, PackageAudit, Severity};

    #[test]
    fn exit_code_is_success_for_clean_and_warning_reports() {
        let mut report = empty_report(AuditMode::Aur, "audit aur --dry-run".to_string(), true);
        assert_eq!(exit_code_for_report(&report), ExitCode::SUCCESS);

        report.packages.push(PackageAudit {
            name: "warn-pkg".to_string(),
            old_version: None,
            new_version: "1.0.0-1".to_string(),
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
        });
        assert_eq!(exit_code_for_report(&report), ExitCode::SUCCESS);
    }

    #[test]
    fn exit_code_is_blocked_for_critical_or_aborted_reports() {
        let mut aborted = empty_report(AuditMode::Aur, "audit aur --dry-run".to_string(), true);
        aborted.decision = Decision::Aborted;
        assert_eq!(exit_code_for_report(&aborted), ExitCode::from(EXIT_BLOCKED));

        let mut critical = empty_report(AuditMode::Aur, "audit aur --dry-run".to_string(), true);
        critical.packages.push(PackageAudit {
            name: "evil-pkg".to_string(),
            old_version: None,
            new_version: "1.0.0-1".to_string(),
            dependency_path: Vec::new(),
            status_note: None,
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
                    line: Some(8),
                    message: "Remote piped execution".to_string(),
                }],
            }],
        });
        assert_eq!(
            exit_code_for_report(&critical),
            ExitCode::from(EXIT_BLOCKED)
        );
    }

    #[test]
    fn background_audit_reports_mode_specific_status_messages() {
        let cargo_job = BackgroundAudit::Cargo(CargoAuditOptions::default());
        let aur_job = BackgroundAudit::Aur(AurAuditOptions::default());

        assert_eq!(cargo_job.status_message(), "Scanning Cargo dependencies...");
        assert_eq!(aur_job.status_message(), "Scanning AUR packages...");
    }

    #[test]
    fn resolve_theme_choice_prefers_cli_flag_over_config() {
        assert_eq!(
            resolve_theme_choice(Some(ThemeChoice::Default), ThemeSetting::Matugen),
            ThemeChoice::Default
        );
        assert_eq!(
            resolve_theme_choice(None, ThemeSetting::Matugen),
            ThemeChoice::Matugen
        );
        assert_eq!(
            resolve_theme_choice(None, ThemeSetting::Auto),
            ThemeChoice::Auto
        );
        assert_eq!(
            resolve_theme_choice(None, ThemeSetting::Default),
            ThemeChoice::Default
        );
    }

    #[test]
    fn exit_code_is_success_when_critical_packages_are_resolved_and_finished() {
        let mut report = empty_report(AuditMode::Aur, "audit aur".to_string(), false);
        report.decision = Decision::Approved;
        report.packages.push(PackageAudit {
            name: "overridden-pkg".to_string(),
            old_version: None,
            new_version: "1.0.0-1".to_string(),
            dependency_path: Vec::new(),
            status_note: None,
            decision: Decision::Approved,
            files: vec![FileAudit {
                path: "PKGBUILD".to_string(),
                is_new: true,
                analyzer: AnalyzerKind::TreeSitterBash,
                hunks: Vec::new(),
                findings: vec![Finding {
                    rule_id: "R-SH01".to_string(),
                    severity: Severity::Critical,
                    analyzer: AnalyzerKind::TreeSitterBash,
                    line: Some(8),
                    message: "Remote piped execution".to_string(),
                }],
            }],
        });
        assert_eq!(exit_code_for_report(&report), ExitCode::SUCCESS);
    }

    #[test]
    fn sanitize_cli_output_strips_ansi_osc_escapes_and_neutralizes_control_and_bidi_chars() {
        assert!(matches!(
            sanitize_cli_output("clean error: line 1\n\tindented"),
            Cow::Borrowed("clean error: line 1\n\tindented")
        ));

        // Strips OSC 52 clipboard hijacks (BEL- and ST-terminated) and CSI SGR/clear codes.
        let injected = "failed: \x1b]52;c;SGVsbG8=\x07\x1b[31mspoofed\x1b[0m \x1b]0;title\x1b\\ok";
        assert_eq!(sanitize_cli_output(injected), "failed: spoofed ok");

        // Strips 8-bit C1 CSI/OSC, normalizes CRLF, neutralizes lone CR/NUL, and shows BiDi.
        let tricky = "\u{009B}2J\u{009D}0;bad\u{009C}a\r\nb\rc\x00\u{202E}d";
        assert_eq!(
            sanitize_cli_output(tricky),
            "a\nb\u{FFFD}c\u{FFFD}[U+202E]d"
        );

        // Malformed CSI stops before newline instead of swallowing subsequent lines.
        assert_eq!(sanitize_cli_output("\x1b[31\nsafe"), "\nsafe");
    }
}
