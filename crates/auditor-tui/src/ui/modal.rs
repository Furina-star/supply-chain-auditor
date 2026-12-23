//! Centered modal overlay frame renderer respecting the active UI theme.

use auditor_core::model::{Finding, Severity};

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};

use crate::app::{ActiveModal, AppState};
use crate::theme::Theme;
use crate::ui::{badge_text_style, sanitize_terminal_text};

// Outer width target for the Help & Rule Legend modal.
const HELP_MAX_WIDTH: u16 = 82;

/// Outer height target for the Help & Rule Legend modal.
const HELP_MAX_HEIGHT: u16 = 22;

// Outer width target for the Critical Override confirmation modal.
const CONFIRM_MAX_WIDTH: u16 = 70;

// Outer height target for the Critical Override confirmation modal.
const CONFIRM_MAX_HEIGHT: u16 = 13;

// Maximum number of individual CRITICAL findings previewed inside the override modal.
const MAX_PREVIEW_FINDINGS: usize = 4;

// Paired left/right keybinding entries rendered on one row of the Help modal.
struct HelpKeyPair {
    left_key: &'static str,
    left_desc: &'static str,
    right_key: &'static str,
    right_desc: &'static str,
}

// Built-in static analysis rule row rendered in the Help modal.
struct HelpRuleEntry {
    id: &'static str,
    severity: Severity,
    mode: &'static str,
    summary: &'static str,
}

// Finalized keybinding entries displayed in the Help modal.
const HELP_KEYS: &[HelpKeyPair] = &[
    HelpKeyPair {
        left_key: "j/k, ↑/↓",
        left_desc: "Move / scroll",
        right_key: "a",
        right_desc: "Approve (CRIT confirms)",
    },
    HelpKeyPair {
        left_key: "Enter/Space",
        left_desc: "Expand / collapse",
        right_key: "f",
        right_desc: "Finish & run approved",
    },
    HelpKeyPair {
        left_key: "Tab",
        left_desc: "Switch Tree/Diff",
        right_key: "x / Esc",
        right_desc: "Abort & exit non-zero",
    },
    HelpKeyPair {
        left_key: "n / N",
        left_desc: "Next/prev finding",
        right_key: "Q",
        right_desc: "Quarantine package",
    },
    HelpKeyPair {
        left_key: "/",
        left_desc: "Filter packages",
        right_key: "e",
        right_desc: "Export JSON & MD logs",
    },
    HelpKeyPair {
        left_key: "g/G, PgUp/Dn",
        left_desc: "Top/bot & page",
        right_key: "?",
        right_desc: "Toggle help & rules",
    },
    HelpKeyPair {
        left_key: "Ctrl+u / d",
        left_desc: "Page up / down",
        right_key: "Ctrl+c",
        right_desc: "Abort immediately",
    },
];

// Built-in Cargo and AUR static analysis rules displayed in the Help modal.
const HELP_RULES: &[HelpRuleEntry] = &[
    HelpRuleEntry {
        id: "R-RS01",
        severity: Severity::Critical,
        mode: "Cargo",
        summary: "Process spawn (Command, duct) in build/macro",
    },
    HelpRuleEntry {
        id: "R-RS02",
        severity: Severity::Critical,
        mode: "Cargo",
        summary: "Network call (TcpStream, reqwest, ureq, curl)",
    },
    HelpRuleEntry {
        id: "R-RS03",
        severity: Severity::High,
        mode: "Cargo",
        summary: "Sensitive paths (~/.ssh, /etc) or obfuscation",
    },
    HelpRuleEntry {
        id: "R-RS04",
        severity: Severity::Warn,
        mode: "Cargo",
        summary: "New build.rs or proc-macro in lockfile delta",
    },
    HelpRuleEntry {
        id: "R-RS05",
        severity: Severity::Warn,
        mode: "Cargo",
        summary: "Broad env harvesting (std::env::vars())",
    },
    HelpRuleEntry {
        id: "R-SH01",
        severity: Severity::Critical,
        mode: "AUR",
        summary: "Remote piped exec (curl/wget | sh, base64)",
    },
    HelpRuleEntry {
        id: "R-SH02",
        severity: Severity::High,
        mode: "AUR",
        summary: "Obfuscation (eval, xxd, one-liners, raw IPs)",
    },
    HelpRuleEntry {
        id: "R-AUR02",
        severity: Severity::Warn,
        mode: "AUR",
        summary: "# Maintainer: changed vs. cached revision",
    },
    HelpRuleEntry {
        id: "R-AUR03",
        severity: Severity::Warn,
        mode: "AUR",
        summary: "SKIP checksum on non-VCS remote sources",
    },
    HelpRuleEntry {
        id: "R-AUR04",
        severity: Severity::High,
        mode: "AUR",
        summary: ".install systemd, /etc, or privileged calls",
    },
];

/// Layout and chrome configuration for a centered modal overlay frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ModalFrame<'a> {
    pub(super) title: &'a str,
    pub(super) footer_hint: Option<&'a str>,
    pub(super) border_color: Color,
    pub(super) max_width: u16,
    pub(super) max_height: u16,
}

/// Renders any active modal overlay above the 3-pane workspace.
pub(super) fn render(frame: &mut Frame, area: Rect, app: &AppState, theme: &Theme) {
    match app.active_modal {
        Some(ActiveModal::Help) => render_help_modal(frame, area, theme),
        Some(ActiveModal::ConfirmCriticalApprove { pkg_idx }) => {
            render_critical_override_modal(frame, area, app, pkg_idx, theme);
        }
        None => {}
    }
}

/// Renders the Help & Rule Legend modal listing keybindings and built-in rules.
fn render_help_modal(frame: &mut Frame, area: Rect, theme: &Theme) {
    let inner = render_frame(
        frame,
        area,
        ModalFrame {
            title: "HELP & RULE LEGEND",
            footer_hint: Some("? / Esc / q Close"),
            border_color: theme.accent,
            max_width: HELP_MAX_WIDTH,
            max_height: HELP_MAX_HEIGHT,
        },
        theme,
    );
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines = Vec::with_capacity(HELP_KEYS.len() + HELP_RULES.len() + 3);
    lines.push(Line::from(Span::styled(
        " KEYBINDINGS",
        badge_text_style(theme.accent, theme),
    )));

    for pair in HELP_KEYS {
        lines.push(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                format!("{:<12}", pair.left_key),
                badge_text_style(theme.accent_dim, theme),
            ),
            Span::raw(" "),
            Span::styled(
                format!("{:<20}", pair.left_desc),
                Style::default().fg(theme.fg),
            ),
            Span::raw("  "),
            Span::styled(
                format!("{:<9}", pair.right_key),
                badge_text_style(theme.accent_dim, theme),
            ),
            Span::raw(" "),
            Span::styled(pair.right_desc, Style::default().fg(theme.fg)),
        ]));
    }

    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        " BUILT-IN RULES",
        badge_text_style(theme.accent, theme),
    )));

    for rule in HELP_RULES {
        let sev_color = match rule.severity {
            Severity::Critical => theme.crit,
            Severity::High | Severity::Warn => theme.warn,
            Severity::Info => theme.clean,
        };
        lines.push(Line::from(vec![
            Span::raw(" "),
            Span::styled(format!("{:<8}", rule.id), badge_text_style(theme.fg, theme)),
            Span::styled(
                format!("{:<9}", rule.severity.badge()),
                badge_text_style(sev_color, theme),
            ),
            Span::styled(
                format!("{:<7}", rule.mode),
                Style::default().fg(theme.accent_dim),
            ),
            Span::styled(rule.summary, Style::default().fg(theme.fg)),
        ]));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

/// Renders the Critical Override confirmation dialog listing unresolved `CRITICAL` findings.
fn render_critical_override_modal(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    pkg_idx: usize,
    theme: &Theme,
) {
    let Some(pkg) = app.report.packages.get(pkg_idx) else {
        return;
    };

    let inner = render_frame(
        frame,
        area,
        ModalFrame {
            title: "CONFIRM CRITICAL OVERRIDE",
            footer_hint: Some("y Approve  n / Esc Cancel"),
            border_color: theme.crit,
            max_width: CONFIRM_MAX_WIDTH,
            max_height: CONFIRM_MAX_HEIGHT,
        },
        theme,
    );
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let critical: Vec<&Finding> = pkg
        .all_findings()
        .filter(|finding| finding.blocks_auto_approve())
        .collect();
    let crit_count = critical.len();
    let noun = if crit_count == 1 {
        "finding"
    } else {
        "findings"
    };

    let mut lines = Vec::with_capacity(MAX_PREVIEW_FINDINGS + 6);
    lines.push(Line::from(vec![
        Span::styled(" Package: ", Style::default().fg(theme.fg_muted)),
        Span::styled(
            format!(
                "{} {}",
                sanitize_terminal_text(&pkg.name),
                sanitize_terminal_text(&pkg.new_version)
            ),
            badge_text_style(theme.fg, theme),
        ),
        Span::styled(
            format!("  ({crit_count} CRITICAL {noun})"),
            badge_text_style(theme.crit, theme),
        ),
    ]));
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        " Approving overrides unresolved CRITICAL security findings:",
        Style::default().fg(theme.fg),
    )));

    for finding in critical.iter().take(MAX_PREVIEW_FINDINGS) {
        // Collapse embedded newlines so every finding preview stays on one modal row.
        let flattened = finding.message.replace(['\r', '\n'], " ");
        let message = sanitize_terminal_text(&flattened).into_owned();
        lines.push(Line::from(vec![
            Span::styled("  • ", Style::default().fg(theme.crit)),
            Span::styled(
                format!("[{}] ", sanitize_terminal_text(&finding.rule_id)),
                badge_text_style(theme.crit, theme),
            ),
            Span::styled(message, Style::default().fg(theme.fg)),
        ]));
    }

    if crit_count > MAX_PREVIEW_FINDINGS {
        let extra = crit_count - MAX_PREVIEW_FINDINGS;
        let extra_noun = if extra == 1 { "finding" } else { "findings" };
        lines.push(Line::from(Span::styled(
            format!("  … and {extra} more critical {extra_noun}"),
            Style::default().fg(theme.fg_muted),
        )));
    }

    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::styled(" Press ", Style::default().fg(theme.fg)),
        Span::styled("y", badge_text_style(theme.crit, theme)),
        Span::styled(" to override & approve, or ", Style::default().fg(theme.fg)),
        Span::styled("n", badge_text_style(theme.accent, theme)),
        Span::styled(" / ", Style::default().fg(theme.fg_muted)),
        Span::styled("Esc", badge_text_style(theme.accent, theme)),
        Span::styled(" to cancel.", Style::default().fg(theme.fg)),
    ]));

    frame.render_widget(Paragraph::new(lines), inner);
}

/// Computes a [`Rect`] centered inside `area`, clamped to `max_width` by `max_height`.
pub(super) fn centered_rect(area: Rect, max_width: u16, max_height: u16) -> Rect {
    let width = max_width.min(area.width);
    let height = max_height.min(area.height);
    if width == 0 || height == 0 {
        return Rect::new(area.x, area.y, 0, 0);
    }

    let x = area.x.saturating_add((area.width - width) / 2);
    let y = area.y.saturating_add((area.height - height) / 2);
    Rect::new(x, y, width, height)
}

/// Clears a centered region inside area, draws a themed modal frame, and returns its inner Rect.
pub(super) fn render_frame(
    frame: &mut Frame,
    area: Rect,
    spec: ModalFrame<'_>,
    theme: &Theme,
) -> Rect {
    let modal_area = centered_rect(area, spec.max_width, spec.max_height);
    if modal_area.width == 0 || modal_area.height == 0 {
        return modal_area;
    }

    // Clear underlying pane cells before painting so tree/diff text and backgrounds never bleed through.
    frame.render_widget(Clear, modal_area);

    let border_style = if theme.no_color {
        Style::default()
    } else {
        Style::default().fg(spec.border_color)
    };

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(Style::default().bg(theme.surface).fg(theme.fg))
        .title_top(
            Line::from(Span::styled(
                format!(" {} ", sanitize_terminal_text(spec.title)),
                badge_text_style(spec.border_color, theme),
            ))
            .left_aligned(),
        );

    if let Some(hint) = spec.footer_hint {
        block = block.title_bottom(
            Line::from(Span::styled(
                format!(" {} ", sanitize_terminal_text(hint)),
                Style::default().fg(theme.fg_muted),
            ))
            .right_aligned(),
        );
    }

    let inner = block.inner(modal_area);
    frame.render_widget(block, modal_area);
    inner
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::widgets::Paragraph;

    use super::*;

    #[test]
    fn centered_rect_centers_within_area_and_preserves_origin_offset() {
        let root = Rect::new(0, 0, 120, 34);
        assert_eq!(centered_rect(root, 72, 20), Rect::new(24, 7, 72, 20));

        let offset = Rect::new(10, 5, 80, 24);
        assert_eq!(centered_rect(offset, 40, 10), Rect::new(30, 12, 40, 10));
    }

    #[test]
    fn centered_rect_clamps_to_tiny_and_zero_areas() {
        let tiny = Rect::new(2, 3, 40, 12);
        assert_eq!(centered_rect(tiny, 80, 30), Rect::new(2, 3, 40, 12));

        assert_eq!(centered_rect(tiny, 0, 10), Rect::new(2, 3, 0, 0));
        assert_eq!(
            centered_rect(Rect::new(4, 6, 0, 0), 20, 10),
            Rect::new(4, 6, 0, 0)
        );
    }

    #[test]
    fn render_frame_clears_underlying_content_and_applies_theme_colors() {
        let theme = Theme::default();
        let backend = TestBackend::new(60, 20);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");

        let mut inner = Rect::default();
        terminal
            .draw(|frame| {
                let area = frame.area();
                // Fill the full canvas to confirm `Clear` erases only the modal footprint.
                let backdrop =
                    vec![Line::from("X".repeat(usize::from(area.width))); usize::from(area.height)];
                frame.render_widget(
                    Paragraph::new(backdrop).style(Style::default().bg(theme.selection_bg)),
                    area,
                );

                inner = render_frame(
                    frame,
                    area,
                    ModalFrame {
                        title: "HELP & RULES",
                        footer_hint: Some("Esc Close"),
                        border_color: theme.accent,
                        max_width: 30,
                        max_height: 10,
                    },
                    &theme,
                );
            })
            .expect("modal frame should render");

        // 30x10 centered inside 60x20 sits at (15, 5), so inner is (16, 6, 28, 8).
        assert_eq!(inner, Rect::new(16, 6, 28, 8));

        let buf = terminal.backend().buffer();
        // Outside cell stays untouched.
        assert_eq!(buf[(0, 0)].symbol(), "X");
        assert_eq!(buf[(0, 0)].bg, theme.selection_bg);

        // Border corner uses rounded glyph and configured border color.
        assert_eq!(buf[(15, 5)].symbol(), "╭");
        assert_eq!(buf[(15, 5)].fg, theme.accent);

        // Interior cell is cleared to blank space on `theme.surface`.
        assert_eq!(buf[(20, 8)].symbol(), " ");
        assert_eq!(buf[(20, 8)].bg, theme.surface);

        let top_row: String = (15..45).map(|x| buf[(x, 5)].symbol()).collect();
        let bottom_row: String = (15..45).map(|x| buf[(x, 14)].symbol()).collect();
        assert!(top_row.contains("HELP & RULES"));
        assert!(bottom_row.contains("Esc Close"));
    }

    #[test]
    fn render_frame_respects_monochrome_and_tiny_terminals() {
        let mono = Theme::monochrome();
        let backend = TestBackend::new(30, 10);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");

        terminal
            .draw(|frame| {
                let area = frame.area();
                let inner = render_frame(
                    frame,
                    area,
                    ModalFrame {
                        title: "CONFIRM",
                        footer_hint: None,
                        border_color: Color::Red,
                        max_width: 20,
                        max_height: 6,
                    },
                    &mono,
                );
                assert_eq!(inner, Rect::new(6, 3, 18, 4));
            })
            .expect("monochrome modal should render");

        let buf = terminal.backend().buffer();
        assert_eq!(buf[(5, 2)].fg, Color::Reset);
        assert_eq!(buf[(6, 3)].bg, Color::Reset);

        // Tiny 2x2 area yields a 0x0 inner rect without panicking.
        let tiny_backend = TestBackend::new(2, 2);
        let mut tiny_term = Terminal::new(tiny_backend).expect("tiny terminal should initialize");
        tiny_term
            .draw(|frame| {
                let inner = render_frame(
                    frame,
                    frame.area(),
                    ModalFrame {
                        title: "TINY",
                        footer_hint: None,
                        border_color: mono.accent,
                        max_width: 20,
                        max_height: 10,
                    },
                    &mono,
                );
                assert_eq!(inner.width, 0);
                assert_eq!(inner.height, 0);
            })
            .expect("tiny modal should render without panicking");
    }

    #[test]
    fn help_modal_renders_all_keybindings_and_builtin_rules_at_80x24() {
        use auditor_core::model::AuditMode;

        use crate::app::ActiveModal;
        use crate::demo;

        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));
        app.active_modal = Some(ActiveModal::Help);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &app, &theme))
            .expect("help modal should render");

        let buf = terminal.backend().buffer();
        let mut screen = String::new();
        for y in 0..24u16 {
            for x in 0..80u16 {
                screen.push_str(buf[(x, y)].symbol());
            }
            screen.push('\n');
        }

        for expected in [
            "HELP & RULE LEGEND",
            "KEYBINDINGS",
            "BUILT-IN RULES",
            "j/k",
            "Enter/Space",
            "Tab",
            "n / N",
            "/",
            "Approve",
            "x / Esc",
            "Quarantine",
            "Export",
            "?",
            "R-RS01",
            "R-RS02",
            "R-RS03",
            "R-RS04",
            "R-RS05",
            "R-SH01",
            "R-SH02",
            "R-AUR02",
            "R-AUR03",
            "R-AUR04",
        ] {
            assert!(
                screen.contains(expected),
                "expected {expected:?} inside 80x24 help modal:\n{screen}"
            );
        }
    }

    #[test]
    fn help_modal_renders_cleanly_on_tiny_40x12_without_panicking() {
        use auditor_core::model::AuditMode;

        use crate::app::ActiveModal;
        use crate::demo;

        let theme = Theme::monochrome();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Aur,
            "--demo aur".to_string(),
            true,
        ));
        app.active_modal = Some(ActiveModal::Help);

        let backend = TestBackend::new(40, 12);
        let mut terminal = Terminal::new(backend).expect("tiny terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &app, &theme))
            .expect("help modal should render without panicking at 40x12");
    }

    #[test]
    fn critical_override_modal_renders_findings_and_crit_border_at_80x24() {
        use auditor_core::model::AuditMode;

        use crate::app::ActiveModal;
        use crate::demo;

        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));
        app.active_modal = Some(ActiveModal::ConfirmCriticalApprove { pkg_idx: 0 });

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &app, &theme))
            .expect("override modal should render");

        let buf = terminal.backend().buffer();
        let mut screen = String::new();
        for y in 0..24u16 {
            for x in 0..80u16 {
                screen.push_str(buf[(x, y)].symbol());
            }
            screen.push('\n');
        }

        // 70x13 centered inside 80x24 places top-left corner at (5, 5).
        assert_eq!(buf[(5, 5)].symbol(), "╭");
        assert_eq!(buf[(5, 5)].fg, theme.crit);

        for expected in [
            "CONFIRM CRITICAL OVERRIDE",
            "fast-serde-ext",
            "CRITICAL",
            "R-RS02",
            "y Approve",
            "Esc Cancel",
        ] {
            assert!(
                screen.contains(expected),
                "expected {expected:?} inside critical override modal:\n{screen}"
            );
        }
    }

    #[test]
    fn critical_override_modal_summarizes_overflow_and_handles_tiny_terminal() {
        use auditor_core::model::{
            AnalyzerKind, AuditMode, AuditReport, Decision, FileAudit, PackageAudit, RiskBand,
        };

        use crate::app::ActiveModal;

        let findings: Vec<Finding> = (1..=6)
            .map(|n| Finding {
                rule_id: format!("R-RS0{n}"),
                severity: Severity::Critical,
                analyzer: AnalyzerKind::SynAst,
                line: Some(n),
                message: format!("critical issue {n}\nwith newline"),
            })
            .collect();

        let report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 100,
            risk_band: RiskBand::High,
            decision: Decision::Pending,
            packages: vec![PackageAudit {
                name: "danger-crate".to_string(),
                old_version: None,
                new_version: "0.1.0".to_string(),
                dependency_path: Vec::new(),
                status_note: None,
                decision: Decision::Pending,
                files: vec![FileAudit {
                    path: "build.rs".to_string(),
                    is_new: true,
                    analyzer: AnalyzerKind::SynAst,
                    hunks: Vec::new(),
                    findings,
                }],
            }],
        };

        let theme = Theme::default();
        let mut app = AppState::new(report);
        app.active_modal = Some(ActiveModal::ConfirmCriticalApprove { pkg_idx: 0 });

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &app, &theme))
            .expect("overflow override modal should render");

        let buf = terminal.backend().buffer();
        let mut screen = String::new();
        for y in 0..24u16 {
            for x in 0..80u16 {
                screen.push_str(buf[(x, y)].symbol());
            }
            screen.push('\n');
        }
        assert!(screen.contains("6 CRITICAL findings"));
        assert!(screen.contains("and 2 more critical findings"));

        let tiny_backend = TestBackend::new(40, 12);
        let mut tiny_term = Terminal::new(tiny_backend).expect("tiny terminal should initialize");
        tiny_term
            .draw(|frame| render(frame, frame.area(), &app, &Theme::monochrome()))
            .expect("tiny override modal should render without panicking");
    }
}
