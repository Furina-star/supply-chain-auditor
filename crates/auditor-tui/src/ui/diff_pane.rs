//! Right pane rendering unified diff hunks and interleved 3-row AST callout cards.

use auditor_core::model::{AuditMode, DiffLine, DiffLineKind, FileAudit, Finding, Severity};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::app::{ActivePane, AppState};
use crate::theme::Theme;
use crate::ui::badge_text_style;

/// Renderss the right-hand diff viewer with inline AST finding callouts.
pub fn render(frame: &mut Frame, area: Rect, app: &AppState, theme: &Theme) {
    let focused = app.active_pane == ActivePane::Diff;
    let border_color = if focused { theme.accent } else { theme.border };

    let title_left = build_pane_title(app);
    let analyzer_tag = app
        .active_file()
        .map(|file| file.analyzer.header_tag())
        .unwrap_or("CLEAN");

    let right_label = if focused {
        format!(" {analyzer_tag} ")
    } else {
        format!(" {analyzer_tag} · TAB ")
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
        Some(Severity::Critical) => ("┃", theme.crit, theme.crit, theme.crit),
        Some(Severity::High | Severity::Warn) => ("┃", theme.warn, theme.warn, theme.warn),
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

    let (tl, h_glyph, tr, v_glyph, bl, br, border_style, prefix_len, msg_style) = if is_selected {
        (
            "┏",
            "━",
            "┓",
            "┃",
            "┗",
            "┛",
            Style::default().fg(accent).add_modifier(Modifier::BOLD),
            2usize,
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )
    } else {
        (
            "╭",
            "─",
            "╮",
            "│",
            "╰",
            "╯",
            Style::default().fg(accent),
            1usize,
            Style::default().fg(theme.fg),
        )
    };
    let horizontal = h_glyph.repeat(box_inner);

    // Row 1: Top border.
    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled(format!("{tl}{horizontal}{tr}"), border_style),
    ]));

    // Row 2: Text-only severity badge + truncated message padded to the right border.
    let badge_text = format!("[{} {}]", finding.rule_id, finding.severity.badge());
    let badge_len = badge_text.chars().count();
    let msg_budget = box_inner.saturating_sub(prefix_len + badge_len + 3);
    let msg = truncate_chars(&finding.message, msg_budget);
    let msg_len = msg.chars().count();
    let used = prefix_len + badge_len + 2 + msg_len;
    let right_pad = " ".repeat(box_inner.saturating_sub(used));

    let prefix_span = if is_selected {
        Span::styled(
            "▸ ",
            Style::default().fg(accent).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw(" ")
    };

    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled(v_glyph, border_style),
        prefix_span,
        Span::styled(badge_text, badge_text_style(accent, theme)),
        Span::styled(format!("  {msg}{right_pad}"), msg_style),
        Span::styled(v_glyph, border_style),
    ]));

    // Row 3: Bottom border.
    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled(format!("{bl}{horizontal}{br}"), border_style),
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

        // Critical finding line 4 uses heavy severity gutter and crit foreground.
        let line_4 = lines
            .iter()
            .find(|l| line_text(l).contains("TcpStream::connect"))
            .expect("line 4 should be present");
        assert_eq!(line_4.spans[0].content.as_ref(), "┃");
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

        let rendered: Vec<String> = lines.iter().map(line_text).collect();

        // Finding 0 is selected: heavy frame and pointer prefix.
        assert!(rendered.iter().any(|l| l.contains('┏')));
        assert!(rendered.iter().any(|l| l.contains("▸ [R-RS02 CRITICAL]")));

        // Finding 1 is unselected: rounded frame without pointer prefix.
        assert!(rendered.iter().any(|l| l.contains('╭')));
        assert!(rendered.iter().any(|l| l.contains("│ [R-RS01 CRITICAL]")));
    }
}
