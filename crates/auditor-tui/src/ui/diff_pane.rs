//! Right pane rendering unified diff hunks and interleved 3-row AST callout cards.

use auditor_core::model::{AuditMode, DiffLine, DiffLineKind, FileAudit, Finding, Severity};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::app::{ActivePane, AppState};
use crate::theme::Theme;
use crate::ui::pill_style;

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
            out.push(render_diff_line(line, theme));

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

/// Renders one numbered unified diff line with '+'/'-' tinting.
fn render_diff_line<'a>(line: &'a DiffLine, theme: &Theme) -> Line<'a> {
    let line_num = line
        .new_line
        .or(line.old_line)
        .map_or_else(|| "   ".to_string(), |n| format!("{n:>3}"));

    let (marker, fg, bg) = match line.kind {
        DiffLineKind::Added => ('+', theme.clean, theme.add_bg),
        DiffLineKind::Removed => ('-', theme.crit, theme.crit_bg),
        DiffLineKind::Context => (' ', theme.fg, theme.bg),
    };

    Line::from(vec![
        Span::styled(format!(" {line_num} "), Style::default().fg(theme.fg_muted)),
        Span::styled(
            format!("{marker} "),
            Style::default().fg(fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled(line.content.as_str(), Style::default().fg(fg)),
    ])
    .style(Style::default().bg(bg))
}

/// Appends a 3-row bordered AST finding callout box (`CALLOUT_ROWS == 3`).
fn push_callout_lines<'a>(
    out: &mut Vec<Line<'a>>,
    finding: &'a Finding,
    is_selected: bool,
    pane_width: usize,
    theme: &Theme,
) {
    let (accent, card_bg) = match finding.severity {
        Severity::Critical => (theme.crit, theme.crit_bg),
        Severity::High | Severity::Warn => (theme.warn, theme.warn_bg),
        Severity::Info => (theme.accent_dim, theme.surface),
    };

    let indent = if pane_width >= 48 { "      " } else { "  " };
    // Reserve columns for borders and clamp cleanly on narrow terminals.
    let box_inner = pane_width.saturating_sub(indent.len() + 3).max(10);
    let horizontal = "─".repeat(box_inner);

    let border_style = if is_selected {
        Style::default()
            .fg(accent)
            .bg(card_bg)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(accent).bg(card_bg)
    };

    // Row 1: Top border.
    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled(format!("┌{horizontal}┐"), border_style),
    ]));

    // Row 2: Severity badge pill + truncated message padded to the right border.
    let badge_text = format!(" {} {} ", finding.rule_id, finding.severity.badge());
    let badge_len = badge_text.chars().count();
    let msg_budget = box_inner.saturating_sub(badge_len + 4);
    let msg = truncate_chars(&finding.message, msg_budget);
    let msg_len = msg.chars().count();
    let used = 1 + badge_len + 2 + msg_len;
    let right_pad = " ".repeat(box_inner.saturating_sub(used));

    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled("│", border_style),
        Span::styled(" ", Style::default().bg(card_bg)),
        Span::styled(badge_text, pill_style(theme.bg, accent, theme)),
        Span::styled(
            format!("  {msg}{right_pad}"),
            Style::default().fg(theme.fg).bg(card_bg),
        ),
        Span::styled("│", border_style),
    ]));

    // Row 3: Bottom border.
    out.push(Line::from(vec![
        Span::raw(indent),
        Span::styled(format!("└{horizontal}┘"), border_style),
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
