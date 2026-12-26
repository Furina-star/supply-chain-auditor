//! Top-level 3-pane Ratatui layout and shared UI helpers.

mod diff_pane;
mod footer;
mod header;
mod modal;
mod tree_pane;

use std::borrow::Cow;
use std::fmt::Write as _;

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders};
use unicode_width::UnicodeWidthChar;

use crate::app::{AppState, LayoutAreas};
use crate::theme::Theme;

// Number of columns per visual tab stop when expanding literal tabs for Ratatui.
const TAB_WIDTH: usize = 4;

// Pre-allocated 256-column padding buffers so normal redraws borrow static slices
// instead of allocating `" ".repeat(...)` or `"-".repeat(...)` on every frame.
const STATIC_SPACES: &str = concat!(
    "                                                                ",
    "                                                                ",
    "                                                                ",
    "                                                                ",
);
const STATIC_RULES: &str = concat!(
    "────────────────────────────────────────────────────────────────",
    "────────────────────────────────────────────────────────────────",
    "────────────────────────────────────────────────────────────────",
    "────────────────────────────────────────────────────────────────",
);

/// Renders the full 3-pane gatekeeper UI into the frame.
pub fn render(frame: &mut Frame, app: &mut AppState, theme: &Theme) {
    let root = frame.area();

    // Fill the canvas background first so gaps and transparent terminals stay consistent.
    frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), root);

    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(root);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(32), Constraint::Percentage(68)])
        .split(vertical[1]);

    // Cache geometry before rendering so mouse hit-testing and scroll clamping stay exact.
    let tree_inner = Block::default().borders(Borders::ALL).inner(body[0]);
    let diff_inner = Block::default().borders(Borders::ALL).inner(body[1]);
    let diff_scrollbar = diff_pane::scrollbar_rect(body[1], app.active_file().is_some());
    app.layout = LayoutAreas {
        tree_pane: body[0],
        tree_inner,
        diff_pane: body[1],
        diff_inner,
        diff_scrollbar,
    };
    app.clamp_diff_scroll();

    header::render(frame, vertical[0], app, theme);
    tree_pane::render(frame, body[0], app, theme);
    diff_pane::render(frame, body[1], app, theme);
    footer::render(frame, vertical[2], app, theme);
    modal::render(frame, root, app, theme);
}

/// Bold text-only badge style without background fill.
pub(super) fn badge_text_style(fg: Color, theme: &Theme) -> Style {
    if theme.no_color {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(fg).add_modifier(Modifier::BOLD)
    }
}

/// Returns `n` ASCII spaces, borrowing a static slice for common terminal widths.
pub(super) fn spaces(n: usize) -> Cow<'static, str> {
    if let Some(slice) = STATIC_SPACES.get(..n) {
        Cow::Borrowed(slice)
    } else {
        // Fallback for ultra-wide terminals (>256 cols) so we never clip or panic...
        Cow::Owned(" ".repeat(n))
    }
}

/// Returns `n` horizontal `-` glyphs, borrowing a static slice for common terminal widths.
pub(super) fn horizontal_rule(n: usize) -> Cow<'static, str> {
    // Worth noting is that `-` (U+2500) is 3 UTF-8 bytes, so multiplying by `len_utf8()`
    // guarantees the byte slice always lands on a valid char boundary.
    let byte_len = n.saturating_mul('─'.len_utf8());
    if let Some(slice) = STATIC_RULES.get(..byte_len) {
        Cow::Borrowed(slice)
    } else {
        Cow::Owned("─".repeat(n))
    }
}

/// True when `ch` is a Unicode BiDi control or zero-width spoofing character (Trojan Source).
const fn is_trojan_source_char(ch: char) -> bool {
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

/// Expands tabs, replaces control chars, and renders BiDi/zero-width spoofing chars visibly.
pub(super) fn sanitize_terminal_text(input: &str) -> Cow<'_, str> {
    if !input
        .chars()
        .any(|ch| ch.is_control() || is_trojan_source_char(ch))
    {
        return Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len() + 8);
    let mut col = 0usize;
    for ch in input.chars() {
        if ch == '\t' {
            let spaces = TAB_WIDTH - (col % TAB_WIDTH);
            for _ in 0..spaces {
                out.push(' ');
            }
            col += spaces;
        } else if is_trojan_source_char(ch) {
            // Render invisible BiDi/zero-width format chars as explicit `[U+XXXX]` markers.
            let before = out.len();
            let _ = write!(out, "[U+{:04X}]", u32::from(ch));
            col += out.len() - before;
        } else if ch.is_control() {
            out.push('\u{FFFD}');
            col += 1;
        } else {
            out.push(ch);
            // Track actual display columns so tabs after 2-col CJK glyphs still line up.
            col += UnicodeWidthChar::width(ch).unwrap_or(0);
        }
    }

    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use auditor_core::model::AuditMode;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::demo;

    // Renders app into an in-memory terminal and returns its text lines.
    fn render_to_string(app: &mut AppState, theme: &Theme, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, app, theme))
            .expect("frame should render without panicking");

        let buffer = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..height {
            for x in 0..width {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        text
    }

    #[test]
    fn renders_cargo_and_aur_demos_at_standard_120x34() {
        let theme = Theme::default();

        let mut cargo_app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));
        let cargo_screen = render_to_string(&mut cargo_app, &theme, 120, 34);
        assert!(cargo_screen.contains("DEPENDENCY TREE (5)"));
        assert!(cargo_screen.contains("R-RS02 CRITICAL"));
        assert!(cargo_screen.contains("BLOCKED - before cargo build"));

        let mut aur_app = AppState::new(demo::build_report(
            AuditMode::Aur,
            "--demo aur".to_string(),
            true,
        ));
        let aur_screen = render_to_string(&mut aur_app, &theme, 120, 34);
        assert!(aur_screen.contains("FLAGGED PACKAGES (5)"));
        assert!(aur_screen.contains("R-SH01 CRITICAL"));
        assert!(aur_screen.contains("BLOCKED - awaiting decision"));
    }

    #[test]
    fn renders_compact_80x24_with_all_risk_badges_visible() {
        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));

        let screen = render_to_string(&mut app, &theme, 80, 24);
        assert!(screen.contains("1 CRIT"));
        assert!(screen.contains("1 WARN"));
        assert!(screen.contains("3 CLEAN"));
        assert!(screen.contains("RISK 100/100 HIGH"));
        assert!(screen.contains("R-RS02 CRITICAL"));
    }

    #[test]
    fn renders_tiny_terminal_and_monochrome_without_panicking() {
        let mono = Theme::monochrome();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Aur,
            "--demo aur".to_string(),
            true,
        ));

        let screen = render_to_string(&mut app, &mono, 40, 12);
        assert!(!screen.trim().is_empty());
    }

    #[test]
    fn sanitize_terminal_text_borrows_clean_strings_and_expands_tabs_and_controls() {
        assert!(matches!(
            sanitize_terminal_text("plain ascii 123"),
            Cow::Borrowed("plain ascii 123")
        ));
        assert_eq!(sanitize_terminal_text("\tgtk3"), "    gtk3");
        assert_eq!(sanitize_terminal_text("\t\tx"), "        x");
        assert_eq!(sanitize_terminal_text("a\tb"), "a   b");
        assert_eq!(sanitize_terminal_text("ab\tc"), "ab  c");
        assert_eq!(sanitize_terminal_text("abcd\te"), "abcd    e");
        assert_eq!(
            sanitize_terminal_text("a\rb\x1bc\0d\x7fe\u{009b}f"),
            "a\u{FFFD}b\u{FFFD}c\u{FFFD}d\u{FFFD}e\u{FFFD}f"
        );
    }

    #[test]
    fn full_render_sanitizes_control_chars_across_all_panes() {
        use auditor_core::model::{
            AnalyzerKind, AuditReport, Decision, DiffHunk, DiffLine, DiffLineKind, FileAudit,
            Finding, PackageAudit, RiskBand, Severity,
        };

        let report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit\tcargo\x1b[31m".to_string(),
            dry_run: true,
            risk_score: 50,
            risk_band: RiskBand::Medium,
            decision: Decision::Pending,
            packages: vec![PackageAudit {
                name: "pkg\tname\x1b[31m".to_string(),
                old_version: None,
                new_version: "1.0.0".to_string(),
                dependency_path: vec!["root\tdep\x1b[31m".to_string()],
                status_note: None,
                decision: Decision::Pending,
                files: vec![FileAudit {
                    path: "build\t.rs\x1b[31m".to_string(),
                    is_new: true,
                    analyzer: AnalyzerKind::SynAst,
                    hunks: vec![DiffHunk {
                        header: "@@\t-0,0 +1,1\x1b[31m @@".to_string(),
                        lines: vec![DiffLine {
                            old_line: None,
                            new_line: Some(1),
                            kind: DiffLineKind::Added,
                            content: "\tlet x = 1;\x1b[31m".to_string(),
                        }],
                    }],
                    findings: vec![Finding {
                        rule_id: "R-RS01".to_string(),
                        severity: Severity::Warn,
                        analyzer: AnalyzerKind::SynAst,
                        line: Some(1),
                        message: "bad\tmsg\x1b[31m".to_string(),
                    }],
                }],
            }],
        };

        let theme = Theme::default();
        let mut app = AppState::new(report);
        app.status_message = Some("status\tmsg\x1b[31m".to_string());

        let backend = TestBackend::new(120, 34);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, &mut app, &theme))
            .expect("frame should render without panicking");

        let buffer = terminal.backend().buffer();
        for y in 0..34u16 {
            for x in 0..120u16 {
                let sym = buffer[(x, y)].symbol();
                assert!(
                    !sym.chars().any(char::is_control),
                    "found control character {sym:?} at ({x}, {y})"
                );
            }
        }
    }

    #[test]
    fn sanitize_terminal_text_renders_bidi_and_zero_width_chars_visibly() {
        assert_eq!(
            sanitize_terminal_text("let x = \"\u{202E}evil\u{2069}\";"),
            "let x = \"[U+202E]evil[U+2069]\";"
        );
        assert_eq!(
            sanitize_terminal_text("a\u{200B}b\u{FEFF}c"),
            "a[U+200B]b[U+FEFF]c"
        );
        // `[U+202E]` is 8 columns wide (exact multiple of TAB_WIDTH=4), so `\t` adds 4 spaces.
        assert_eq!(sanitize_terminal_text("\u{202E}\tx"), "[U+202E]    x");
    }

    #[test]
    fn static_padding_helpers_borrow_within_limit_and_fall_back_above_256() {
        assert!(matches!(spaces(0), Cow::Borrowed("")));
        assert!(
            matches!(spaces(42), Cow::Borrowed(s) if s.len() == 42 && s.bytes().all(|b| b == b' '))
        );
        assert!(matches!(spaces(256), Cow::Borrowed(s) if s.len() == 256));
        assert!(matches!(spaces(300), Cow::Owned(ref s) if s.len() == 300));

        assert!(matches!(horizontal_rule(0), Cow::Borrowed("")));
        assert!(
            matches!(horizontal_rule(50), Cow::Borrowed(s) if s.chars().count() == 50 && s.chars().all(|c| c == '─'))
        );
        assert!(matches!(horizontal_rule(256), Cow::Borrowed(s) if s.chars().count() == 256));
        assert!(matches!(horizontal_rule(300), Cow::Owned(ref s) if s.chars().count() == 300));

        // Tab expansion after a 2-column CJK glyph snaps cleanly to the next 4-col tab stop.
        assert_eq!(sanitize_terminal_text("警\tx"), "警  x");
    }
}
