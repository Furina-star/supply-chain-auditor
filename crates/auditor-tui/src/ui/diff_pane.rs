//! Right pane rendering unified diff hunks and interleved 3-row AST callout cards.

use auditor_core::model::{AuditMode, DiffLine, DiffLineKind, FileAudit, Finding, Severity};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::app::{
    ActivePane, AppState, finding_markers, scrollbar_row_for_diff_row, total_diff_rows,
};
use crate::theme::Theme;
use crate::ui::badge_text_style;

// Returns the right-border track rectangle inside the diff frame, leaving corners intact.
pub(super) fn scrollbar_rect(pane_area: Rect, enabled: bool) -> Rect {
    if enabled && pane_area.width >= 12 && pane_area.height > 2 {
        Rect {
            x: pane_area.x + pane_area.width - 1,
            y: pane_area.y + 1,
            width: 1,
            height: pane_area.height - 2,
        }
    } else {
        Rect::default()
    }
}

/// Renderss the right-hand diff viewer with inline AST finding callouts.
pub fn render(frame: &mut Frame, area: Rect, app: &AppState, theme: &Theme) {
    let focused = app.active_pane == ActivePane::Diff;
    let border_color = if focused { theme.accent } else { theme.border };

    let title_left = build_pane_title(app);
    let analyzer_tag = app
        .active_file()
        .map(|file| file.analyzer.header_tag())
        .unwrap_or("CLEAN");

    let inner_height = area.height.saturating_sub(2);
    let total_rows = app.active_file().map(total_diff_rows).unwrap_or(0);
    let pct_prefix = if total_rows > inner_height && inner_height > 0 {
        let max_scroll = usize::from(total_rows.saturating_sub(inner_height)).max(1);
        let pct = (usize::from(app.diff_scroll) * 100 / max_scroll).min(100);
        format!("{pct}% · ")
    } else {
        String::new()
    };

    let right_label = if focused {
        format!(" {pct_prefix}{analyzer_tag} ")
    } else {
        format!(" {pct_prefix}{analyzer_tag} · TAB ")
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme.bg))
        .title_top(
            Line::from(Span::styled(
                title_left,
                Style::default()
                    .fg(if focused {
                        theme.accent
                    } else {
                        theme.fg_muted
                    })
                    .add_modifier(Modifier::BOLD),
            ))
            .left_aligned(),
        )
        .title_top(
            Line::from(Span::styled(
                right_label,
                Style::default()
                    .fg(theme.accent_dim)
                    .add_modifier(Modifier::BOLD),
            ))
            .right_aligned(),
        );

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(file) = app.active_file() else {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                " No suspicious diff hunks for this package.",
                Style::default().fg(theme.fg_muted),
            ))),
            inner,
        );
        return;
    };

    let lines = build_diff_lines(file, app.selected_finding, usize::from(inner.width), theme);
    let paragraph = Paragraph::new(lines)
        .style(Style::default().bg(theme.bg))
        .scroll((app.diff_scroll, 0));

    frame.render_widget(paragraph, inner);

    let scrollbar = scrollbar_rect(area, true);
    if scrollbar.width > 0 {
        let track_h = usize::from(scrollbar.height);
        // Aggregate findings landing on the same track cell to track severity, count, and focus.
        let mut track_markers: Vec<Option<TrackMarker>> = vec![None; track_h];
        for marker in finding_markers(file) {
            let y = usize::from(scrollbar_row_for_diff_row(
                marker.row,
                total_rows,
                scrollbar.height,
            ));
            let is_selected = app.selected_finding == Some(marker.finding_idx);
            match &mut track_markers[y] {
                None => {
                    track_markers[y] = Some(TrackMarker {
                        severity: marker.severity,
                        count: 1,
                        is_selected,
                    });
                }
                Some(entry) => {
                    entry.severity = entry.severity.max(marker.severity);
                    entry.count += 1;
                    entry.is_selected |= is_selected;
                }
            }
        }

        render_border_scrollbar(
            frame.buffer_mut(),
            scrollbar,
            usize::from(total_rows),
            usize::from(inner.height),
            usize::from(app.diff_scroll),
            &track_markers,
            focused,
            theme,
        );
    }
}

// Aggregated finding marker state for one scrollbar track cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrackMarker {
    severity: Severity,
    count: usize,
    is_selected: bool,
}

// Draws a 1-column overview scrollbar directly along the diff pane's right vertical border.
#[allow(clippy::too_many_arguments)]
fn render_border_scrollbar(
    buf: &mut Buffer,
    area: Rect,
    total_rows: usize,
    viewport_height: usize,
    scroll_offset: usize,
    track_markers: &[Option<TrackMarker>],
    focused: bool,
    theme: &Theme,
) {
    let track_h = usize::from(area.height);
    if track_h == 0 || area.width == 0 {
        return;
    }

    let total = total_rows.max(1);
    let view = viewport_height.max(1);
    let (thumb_start, thumb_end) = if total <= view {
        (0, track_h)
    } else {
        let max_scroll = total - view;
        let thumb_len = ((view * track_h) / total).clamp(1, track_h);
        let max_thumb_start = track_h - thumb_len;
        let start = (scroll_offset.min(max_scroll) * max_thumb_start / max_scroll.max(1))
            .min(max_thumb_start);
        (start, start + thumb_len)
    };

    let border_color = if focused { theme.accent } else { theme.border };
    let thumb_fg = if focused {
        theme.accent
    } else {
        theme.accent_dim
    };

    for y in 0..track_h {
        let marker = track_markers.get(y).copied().flatten();
        let in_thumb = y >= thumb_start && y < thumb_end;
        let cell = &mut buf[(area.x, area.y + y as u16)];

        match (marker, in_thumb) {
            (Some(m), true) => {
                let glyph = marker_glyph(m);
                let style = if theme.no_color {
                    Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                        .fg(marker_color(m.severity, theme))
                        .bg(theme.selection_bg)
                        .add_modifier(Modifier::BOLD)
                };
                cell.set_symbol(glyph).set_style(style);
            }
            (Some(m), false) => {
                let glyph = marker_glyph(m);
                let style = if theme.no_color {
                    Style::default().add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(marker_color(m.severity, theme))
                        .bg(theme.bg)
                        .add_modifier(Modifier::BOLD)
                };
                cell.set_symbol(glyph).set_style(style);
            }
            (None, true) => {
                let style = if theme.no_color {
                    Style::default().add_modifier(Modifier::REVERSED)
                } else {
                    Style::default().fg(thumb_fg).bg(theme.bg)
                };
                cell.set_symbol("█").set_style(style);
            }
            (None, false) => {
                cell.set_symbol("│")
                    .set_style(Style::default().fg(border_color).bg(theme.bg));
            }
        }
    }
}

// Selects heavy, double, or light horizontal tick for selected, clustered, or single findings.
const fn marker_glyph(marker: TrackMarker) -> &'static str {
    if marker.is_selected {
        "━"
    } else if marker.count > 1 {
        "═"
    } else {
        "─"
    }
}

// Maps finding severity to its scrollbar marker foreground color.
fn marker_color(severity: Severity, theme: &Theme) -> Color {
    match severity {
        Severity::Critical => theme.crit,
        Severity::High | Severity::Warn => theme.warn,
        Severity::Info => theme.accent_dim,
    }
}

/// Format the top-left diff pane header showing the active package and file path.
fn build_pane_title(app: &AppState) -> String {
    let prefix = match app.report.mode {
        AuditMode::Cargo => "AST & DIFF",
        AuditMode::Aur => "DIFF & AST FINDINGS",
    };

    match (app.active_package(), app.active_file()) {
        (Some(pkg), Some(file)) => {
            if app.report.mode == AuditMode::Cargo {
                format!(
                    " {prefix} - {} {} / {} ",
                    pkg.name.to_uppercase(),
                    pkg.new_version,
                    file.path.to_uppercase()
                )
            } else {
                format!(
                    " {prefix} - {} / {} ",
                    pkg.name.to_uppercase(),
                    file.path.to_uppercase()
                )
            }
        }
        (Some(pkg), None) => format!(" {prefix} — {} ", pkg.name.to_uppercase()),
        _ => format!(" {prefix} "),
    }
}

/// Builds all styled diff rows and interleaved 3-row AST callout cards for 'file'.
fn build_diff_lines<'a>(
    file: &'a FileAudit,
    selected_finding: Option<usize>,
    width: usize,
    theme: &Theme,
) -> Vec<Line<'a>> {
    let mut out = Vec::new();
    let mut finding_cursor: usize = 0;

    for (hunk_idx, hunk) in file.hunks.iter().enumerate() {
        if hunk_idx > 0 {
            out.push(Line::raw(""));
        }

        out.push(
            Line::from(Span::styled(
                format!(" {} ", hunk.header),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ))
            .style(Style::default().bg(theme.surface)),
        );

        for line in &hunk.lines {
            let line_severity = line.new_line.and_then(|new_line| {
                file.findings
                    .iter()
                    .filter(|f| f.line == Some(new_line))
                    .map(|f| f.severity)
                    .max()
            });
            out.push(render_diff_line(line, line_severity, theme));

            if let Some(new_line) = line.new_line {
                for finding in file.findings.iter().filter(|f| f.line == Some(new_line)) {
                    let is_selected = selected_finding == Some(finding_cursor);
                    push_callout_lines(&mut out, finding, is_selected, width, theme);
                    finding_cursor += 1;
                }
            }
        }
    }

    out
}

/// Renders one numbered unified diff line on a transparent canvas with severity gutters.
fn render_diff_line<'a>(
    line: &'a DiffLine,
    line_severity: Option<Severity>,
    theme: &Theme,
) -> Line<'a> {
    let line_num = line
        .new_line
        .or(line.old_line)
        .map_or_else(|| "   ".to_string(), |n| format!("{n:>3}"));

    let marker = match line.kind {
        DiffLineKind::Added => '+',
        DiffLineKind::Removed => '-',
        DiffLineKind::Context => ' ',
    };

    let (gutter, gutter_color, num_color, code_fg) = match line_severity {
        Some(Severity::Critical) => ("▎", theme.crit, theme.crit, theme.crit),
        Some(Severity::High | Severity::Warn) => ("▎", theme.warn, theme.warn, theme.warn),
        Some(Severity::Info) | None => match line.kind {
            DiffLineKind::Added => ("▎", theme.clean, theme.fg_muted, theme.clean),
            DiffLineKind::Removed => ("▎", theme.crit, theme.fg_muted, theme.crit),
            DiffLineKind::Context => (" ", theme.fg_muted, theme.fg_muted, theme.fg),
        },
    };

    Line::from(vec![
        Span::styled(
            gutter,
            Style::default()
                .fg(gutter_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("{line_num} "), Style::default().fg(num_color)),
        Span::styled(
            format!("{marker} "),
            Style::default().fg(code_fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled(line.content.as_str(), Style::default().fg(code_fg)),
    ])
    .style(Style::default().bg(theme.bg))
}

/// Appends a 3-row transparent AST finding callout card (`CALLOUT_ROWS == 3`).
fn push_callout_lines<'a>(
    out: &mut Vec<Line<'a>>,
    finding: &'a Finding,
    is_selected: bool,
    pane_width: usize,
    theme: &Theme,
) {
    let accent = match finding.severity {
        Severity::Critical => theme.crit,
        Severity::High | Severity::Warn => theme.warn,
        Severity::Info => theme.accent_dim,
    };

    let indent = if pane_width >= 48 { "       " } else { "  " };
    // Reserve columns for borders and clamp cleanly on narrow terminals.
    let box_inner = pane_width.saturating_sub(indent.len() + 3).max(10);
    let horizontal = "─".repeat(box_inner);

    let (border_style, prefix_len, msg_style, prefix_span) = if is_selected {
        (
            Style::default().fg(accent).add_modifier(Modifier::BOLD),
            2usize,
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            Span::styled(
                "▸ ",
                Style::default().fg(accent).add_modifier(Modifier::BOLD),
            ),
        )
    } else {
        (
            Style::default().fg(accent),
            1usize,
            Style::default().fg(theme.fg),
            Span::raw(" "),
        )
    };

    // Row 1: Top border.
    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled(format!("╭{horizontal}╮"), border_style),
    ]));

    // Row 2: Text-only severity badge + truncated message padded to the right border.
    let badge_text = format!("[{} {}]", finding.rule_id, finding.severity.badge());
    let badge_len = badge_text.chars().count();
    let msg_budget = box_inner.saturating_sub(prefix_len + badge_len + 3);
    let msg = truncate_chars(&finding.message, msg_budget);
    let msg_len = msg.chars().count();
    let used = prefix_len + badge_len + 2 + msg_len;
    let right_pad = " ".repeat(box_inner.saturating_sub(used));

    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled("│", border_style),
        prefix_span,
        Span::styled(badge_text, badge_text_style(accent, theme)),
        Span::styled(format!("  {msg}{right_pad}"), msg_style),
        Span::styled("│", border_style),
    ]));

    // Row 3: Bottom border.
    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled(format!("╰{horizontal}╯"), border_style),
    ]));
}

/// Safely truncates `text` to at most `max_chars` Unicode characters with an ellipsis.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else if max_chars <= 1 {
        "…".chars().take(max_chars).collect()
    } else {
        let mut out: String = text.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::total_diff_rows;
    use crate::demo;

    /// Collects the rendered text of one `Line` by concatenating its span contents.
    fn line_text(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn diff_lines_use_transparent_bg_and_flag_finding_lines() {
        let theme = Theme::default();
        let report = demo::build_report(AuditMode::Cargo, "--demo cargo".to_string(), true);
        let build_rs = &report.packages[0].files[0];

        let lines = build_diff_lines(build_rs, None, 80, &theme);

        // No diff row or callout row should carry opaque add_bg or crit_bg fills.
        for line in &lines {
            assert_ne!(line.style.bg, Some(theme.add_bg));
            assert_ne!(line.style.bg, Some(theme.crit_bg));
            for span in &line.spans {
                assert_ne!(span.style.bg, Some(theme.add_bg));
                assert_ne!(span.style.bg, Some(theme.crit_bg));
            }
        }

        // Unflagged added line 1 uses clean thin gutter and clean text.
        let line_1 = lines
            .iter()
            .find(|l| line_text(l).contains("use std::net::TcpStream;"))
            .expect("line 1 should be present");
        assert_eq!(line_1.spans[0].content.as_ref(), "▎");
        assert_eq!(line_1.spans[0].style.fg, Some(theme.clean));
        assert_eq!(line_1.spans[3].style.fg, Some(theme.clean));

        // Critical finding line 4 uses uniform thin left-aligned gutter and crit foreground.
        let line_4 = lines
            .iter()
            .find(|l| line_text(l).contains("TcpStream::connect"))
            .expect("line 4 should be present");
        assert_eq!(line_4.spans[0].content.as_ref(), "▎");
        assert_eq!(line_4.spans[0].style.fg, Some(theme.crit));
        assert_eq!(line_4.spans[3].style.fg, Some(theme.crit));
    }

    #[test]
    fn callout_cards_preserve_row_count_and_distinguish_selected_state() {
        let theme = Theme::default();
        let report = demo::build_report(AuditMode::Cargo, "--demo cargo".to_string(), true);
        let build_rs = &report.packages[0].files[0];

        let lines = build_diff_lines(build_rs, Some(0), 80, &theme);
        assert_eq!(lines.len(), usize::from(total_diff_rows(build_rs)));

        // No callout span should carry opaque background fills.
        for line in &lines {
            for span in &line.spans {
                assert_ne!(span.style.bg, Some(theme.crit_bg));
                assert_ne!(span.style.bg, Some(theme.warn_bg));
                assert_ne!(span.style.bg, Some(theme.crit));
                assert_ne!(span.style.bg, Some(theme.warn));
            }
        }

        // Finding 0 is selected: transparent rounded border, pointer prefix, bold message.
        let selected_line = lines
            .iter()
            .find(|l| line_text(l).contains("▸ [R-RS02 CRITICAL]"))
            .expect("selected callout row should be present");
        assert!(
            selected_line.spans[4]
                .style
                .add_modifier
                .contains(Modifier::BOLD)
        );

        // Finding 1 is unselected: rounded frame without pointer prefix or bold message.
        let unselected_line = lines
            .iter()
            .find(|l| line_text(l).contains("│ [R-RS01 CRITICAL]"))
            .expect("unselected callout row should be present");
        assert!(
            !unselected_line.spans[4]
                .style
                .add_modifier
                .contains(Modifier::BOLD)
        );
        assert!(lines.iter().all(|l| !line_text(l).contains('┏')));
        assert!(lines.iter().any(|l| line_text(l).contains('╭')));
    }

    #[test]
    fn right_scrollbar_renders_thumb_track_and_colored_finding_markers() {
        use auditor_core::model::{
            AnalyzerKind, AuditReport, Decision, DiffHunk, PackageAudit, RiskBand,
        };
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let lines: Vec<DiffLine> = (1..=60)
            .map(|n| DiffLine {
                old_line: None,
                new_line: Some(n),
                kind: DiffLineKind::Added,
                content: format!("line {n}"),
            })
            .collect();

        let report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 80,
            risk_band: RiskBand::High,
            decision: Decision::Pending,
            packages: vec![PackageAudit {
                name: "demo".to_string(),
                old_version: None,
                new_version: "1.0.0".to_string(),
                dependency_path: vec![],
                status_note: None,
                decision: Decision::Pending,
                files: vec![FileAudit {
                    path: "build.rs".to_string(),
                    is_new: true,
                    analyzer: AnalyzerKind::SynAst,
                    hunks: vec![DiffHunk {
                        header: "@@ -0,0 +1,60 @@".to_string(),
                        lines,
                    }],
                    findings: vec![
                        Finding {
                            rule_id: "R-RS02".to_string(),
                            severity: Severity::Critical,
                            analyzer: AnalyzerKind::SynAst,
                            line: Some(5),
                            message: "crit".to_string(),
                        },
                        Finding {
                            rule_id: "R-RS01".to_string(),
                            severity: Severity::Warn,
                            analyzer: AnalyzerKind::SynAst,
                            line: Some(30),
                            message: "cluster-a".to_string(),
                        },
                        Finding {
                            rule_id: "R-RS01".to_string(),
                            severity: Severity::Critical,
                            analyzer: AnalyzerKind::SynAst,
                            line: Some(30),
                            message: "cluster-b".to_string(),
                        },
                        Finding {
                            rule_id: "R-RS03".to_string(),
                            severity: Severity::Warn,
                            analyzer: AnalyzerKind::SynAst,
                            line: Some(55),
                            message: "warn".to_string(),
                        },
                    ],
                }],
            }],
        };

        let theme = Theme::default();
        let mut app = AppState::new(report);
        app.active_pane = ActivePane::Diff;
        app.selected_finding = Some(0);

        let backend = TestBackend::new(60, 20);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &app, &theme))
            .expect("diff pane should render");
        let buf = terminal.backend().buffer();

        // Rounded right corners stay intact while scrollbar replaces the vertical border.
        assert_eq!(buf[(59, 0)].symbol(), "╮");
        assert_eq!(buf[(59, 19)].symbol(), "╯");
        // Diff content starts flush against the left inner edge with no wasted gutter.
        assert_eq!(buf[(1, 1)].symbol(), " ");
        assert_eq!(buf[(2, 1)].symbol(), "@");

        let mut saw_selected_inside_thumb = false;
        let mut saw_cluster_outside_thumb = false;
        let mut saw_warn_outside_thumb = false;
        let mut saw_thumb = false;
        let mut saw_track = false;

        for y in 1..19 {
            let cell = &buf[(59, y)];
            match cell.symbol() {
                "━" if cell.fg == theme.crit && cell.bg == theme.selection_bg => {
                    saw_selected_inside_thumb = true;
                }
                "═" if cell.fg == theme.crit && cell.bg == theme.bg => {
                    saw_cluster_outside_thumb = true;
                }
                "─" if cell.fg == theme.warn && cell.bg == theme.bg => {
                    saw_warn_outside_thumb = true;
                }
                "█" if cell.fg == theme.accent => saw_thumb = true,
                "│" if cell.fg == theme.accent => saw_track = true,
                _ => {}
            }
        }

        assert!(saw_selected_inside_thumb);
        assert!(saw_cluster_outside_thumb);
        assert!(saw_warn_outside_thumb);
        assert!(saw_thumb);
        assert!(saw_track);
    }

    #[test]
    fn scrollbar_handles_large_2000_line_file_and_narrow_width_without_panicking() {
        use auditor_core::model::{
            AnalyzerKind, AuditReport, Decision, DiffHunk, PackageAudit, RiskBand,
        };
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let lines: Vec<DiffLine> = (1..=2000)
            .map(|n| DiffLine {
                old_line: None,
                new_line: Some(n),
                kind: DiffLineKind::Added,
                content: format!("let x_{n} = {n};"),
            })
            .collect();

        let report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 50,
            risk_band: RiskBand::Medium,
            decision: Decision::Pending,
            packages: vec![PackageAudit {
                name: "huge".to_string(),
                old_version: None,
                new_version: "1.0.0".to_string(),
                dependency_path: vec![],
                status_note: None,
                decision: Decision::Pending,
                files: vec![FileAudit {
                    path: "lib.rs".to_string(),
                    is_new: true,
                    analyzer: AnalyzerKind::SynAst,
                    hunks: vec![DiffHunk {
                        header: "@@ -0,0 +1,2000 @@".to_string(),
                        lines,
                    }],
                    findings: vec![Finding {
                        rule_id: "R-RS01".to_string(),
                        severity: Severity::Critical,
                        analyzer: AnalyzerKind::SynAst,
                        line: Some(1500),
                        message: "late finding".to_string(),
                    }],
                }],
            }],
        };

        let theme = Theme::default();
        let mut app = AppState::new(report);
        app.diff_scroll = 1200;

        let sb_narrow = scrollbar_rect(Rect::new(0, 0, 11, 20), true);
        assert_eq!(sb_narrow.width, 0);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &app, &theme))
            .expect("large diff pane should render");
    }
}
