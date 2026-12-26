//! Right pane rendering unified diff hunks with inline 3-row AST callout cards.

use std::borrow::Cow;

use auditor_core::model::{AuditMode, DiffLine, DiffLineKind, FileAudit, Finding, Severity};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::{ActivePane, AppState, DiffRow, DiffViewCache};
use crate::theme::Theme;
use crate::ui::{badge_text_style, horizontal_rule, sanitize_terminal_text, spaces};

/// Right-border track rectangle inside the diff frame, leaving corners intact.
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

/// Renders the right-hand diff viewer with inline AST finding callouts.
pub fn render(frame: &mut Frame, area: Rect, app: &mut AppState, theme: &Theme) {
    // Keep the flat row cache fresh even if a caller/test mutated selection directly.
    app.ensure_diff_cache();

    let focused = app.active_pane == ActivePane::Diff;
    let border_color = if focused { theme.accent } else { theme.border };

    let title_left = build_pane_title(app);
    let analyzer_tag = app
        .active_file()
        .map(|file| file.analyzer.header_tag())
        .unwrap_or("CLEAN");

    let inner_height = usize::from(area.height.saturating_sub(2));
    let total_rows = app.diff_cache.total_rows();
    let scroll = app.diff_scroll_offset();
    let pct_prefix = if total_rows > inner_height && inner_height > 0 {
        let max_scroll = total_rows.saturating_sub(inner_height).max(1);
        // Wide u128 math keeps `scroll * 100` from wrapping on huge files.
        let pct = ((scroll as u128) * 100 / (max_scroll as u128)).min(100);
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

    let viewport_h = usize::from(inner.height);
    let lines = build_visible_diff_lines(
        file,
        &app.diff_cache,
        app.selected_finding,
        scroll,
        viewport_h,
        usize::from(inner.width),
        theme,
    );
    // No `.scroll((u16, 0))` needed here since `lines` is already sliced to the visible
    // viewport and that also sidesteps Ratatui's 65,535-line u16 scroll cap.
    frame.render_widget(
        Paragraph::new(lines).style(Style::default().bg(theme.bg)),
        inner,
    );

    let scrollbar = scrollbar_rect(area, true);
    if scrollbar.width > 0 {
        let track_h = usize::from(scrollbar.height);
        // Aggregate findings landing on the same track cell to track severity, count, and focus.
        let mut track_markers: Vec<Option<TrackMarker>> = vec![None; track_h];
        for marker in &app.diff_cache.markers {
            let y = usize::from(
                app.diff_cache
                    .scrollbar_row_for_diff_row(marker.row, scrollbar.height),
            );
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
            total_rows,
            viewport_h,
            scroll,
            &track_markers,
            focused,
            theme,
        );
    }
}

/// Aggregated finding marker state for one scrollbar track cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrackMarker {
    severity: Severity,
    count: usize,
    is_selected: bool,
}

/// Draws a 1-column overview scrollbar along the diff pane's right border.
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

/// Selects heavy, double, or light horizontal tick for selected, clustered, or single findings.
const fn marker_glyph(marker: TrackMarker) -> &'static str {
    if marker.is_selected {
        "━"
    } else if marker.count > 1 {
        "═"
    } else {
        "─"
    }
}

/// Maps finding severity to its scrollbar marker color.
fn marker_color(severity: Severity, theme: &Theme) -> Color {
    match severity {
        Severity::Critical => theme.crit,
        Severity::High | Severity::Warn => theme.warn,
        Severity::Info => theme.accent_dim,
    }
}

/// Formats the top-left diff pane header with active package and file path.
fn build_pane_title(app: &AppState) -> String {
    let prefix = match app.report.mode {
        AuditMode::Cargo => "AST & DIFF",
        AuditMode::Aur => "DIFF & AST FINDINGS",
    };

    let title = match (app.active_package(), app.active_file()) {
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
        (Some(pkg), None) => format!(" {prefix} - {} ", pkg.name.to_uppercase()),
        _ => format!(" {prefix} "),
    };
    sanitize_terminal_text(&title).into_owned()
}

/// Builds only the styled diff and callout lines visible within `scroll..scroll + viewport_h`.
fn build_visible_diff_lines<'a>(
    file: &'a FileAudit,
    cache: &DiffViewCache,
    selected_finding: Option<usize>,
    scroll: usize,
    viewport_h: usize,
    width: usize,
    theme: &Theme,
) -> Vec<Line<'a>> {
    let start = scroll.min(cache.rows.len());
    let end = start.saturating_add(viewport_h).min(cache.rows.len());
    let mut out = Vec::with_capacity(end.saturating_sub(start));

    for row in &cache.rows[start..end] {
        out.push(render_cached_row(
            file,
            *row,
            cache.line_num_width,
            selected_finding,
            width,
            theme,
        ));
    }

    out
}

/// Converts one cached `DiffRow` entry into its styled Ratatui `Line`.
fn render_cached_row<'a>(
    file: &'a FileAudit,
    row: DiffRow,
    line_num_width: usize,
    selected_finding: Option<usize>,
    width: usize,
    theme: &Theme,
) -> Line<'a> {
    match row {
        DiffRow::HunkSeparator => Line::raw(""),
        DiffRow::HunkHeader { hunk_idx } => {
            let hunk = &file.hunks[hunk_idx];
            Line::from(Span::styled(
                format!(" {} ", sanitize_terminal_text(&hunk.header)),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ))
            .style(Style::default().bg(theme.surface))
        }
        DiffRow::CodeLine {
            hunk_idx,
            line_idx,
            max_severity,
        } => {
            let line = &file.hunks[hunk_idx].lines[line_idx];
            render_diff_line(line, max_severity, line_num_width, theme)
        }
        DiffRow::Callout {
            file_finding_idx,
            marker_idx,
            card_row,
        } => {
            let finding = &file.findings[file_finding_idx];
            let is_selected = selected_finding == Some(marker_idx);
            render_callout_row(finding, is_selected, card_row, width, theme)
        }
    }
}

/// Renders one numbered diff line on a transparent canvas with severity gutters.
fn render_diff_line<'a>(
    line: &'a DiffLine,
    line_severity: Option<Severity>,
    line_num_width: usize,
    theme: &Theme,
) -> Line<'a> {
    // Keep blank gutters zero-alloc via `spaces(...)`; only format when a line number exists.
    let line_num: Cow<'static, str> = line.new_line.or(line.old_line).map_or_else(
        || spaces(line_num_width + 1),
        |n| Cow::Owned(format!("{n:>line_num_width$} ")),
    );

    // Pre-spaced static markers avoid allocating `format!("{marker} ")` for every visible line.
    let marker = match line.kind {
        DiffLineKind::Added => "+ ",
        DiffLineKind::Removed => "- ",
        DiffLineKind::Context => "  ",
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
        Span::styled(line_num, Style::default().fg(num_color)),
        Span::styled(
            marker,
            Style::default().fg(code_fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            sanitize_terminal_text(&line.content),
            Style::default().fg(code_fg),
        ),
    ])
    .style(Style::default().bg(theme.bg))
}

/// Renders one row (`0` = top border, `1` = message, `2` = bottom border) of a callout card.
fn render_callout_row<'a>(
    finding: &'a Finding,
    is_selected: bool,
    card_row: u8,
    pane_width: usize,
    theme: &Theme,
) -> Line<'a> {
    let accent = match finding.severity {
        Severity::Critical => theme.crit,
        Severity::High | Severity::Warn => theme.warn,
        Severity::Info => theme.accent_dim,
    };

    let indent = if pane_width >= 48 { "       " } else { "  " };
    // Reserve columns for borders and clamp cleanly on narrow terminals.
    let box_inner = pane_width.saturating_sub(indent.len() + 3).max(10);
    let border_style = if is_selected {
        Style::default().fg(accent).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(accent)
    };

    match card_row {
        0 => Line::from(vec![
            Span::raw(indent),
            Span::styled("╭", border_style),
            Span::styled(horizontal_rule(box_inner), border_style),
            Span::styled("╮", border_style),
        ]),
        1 => {
            let (prefix_len, msg_style, prefix_span) = if is_selected {
                (
                    2usize,
                    Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
                    Span::styled(
                        "▸ ",
                        Style::default().fg(accent).add_modifier(Modifier::BOLD),
                    ),
                )
            } else {
                (1usize, Style::default().fg(theme.fg), Span::raw(" "))
            };

            let badge_text = format!(
                "[{} {}]",
                sanitize_terminal_text(&finding.rule_id),
                finding.severity.badge()
            );
            let badge_len = badge_text.width();
            let msg_budget = box_inner.saturating_sub(prefix_len + badge_len + 3);
            let clean_msg = sanitize_terminal_text(&finding.message);
            let msg = truncate_to_width(&clean_msg, msg_budget);
            let msg_len = msg.width();
            let used = prefix_len + badge_len + 2 + msg_len;

            // Keep the trailing space padding in its own borrowed Span rather than
            // allocating a combined `format!("  {msg}{right_pad}")` string.
            Line::from(vec![
                Span::raw(indent),
                Span::styled("│", border_style),
                prefix_span,
                Span::styled(badge_text, badge_text_style(accent, theme)),
                Span::styled(format!("  {msg}"), msg_style),
                Span::raw(spaces(box_inner.saturating_sub(used))),
                Span::styled("│", border_style),
            ])
        }
        _ => Line::from(vec![
            Span::raw(indent),
            Span::styled("╰", border_style),
            Span::styled(horizontal_rule(box_inner), border_style),
            Span::styled("╯", border_style),
        ]),
    }
}

/// Truncates text to at most `max_width` display columns with an ellipsis, borrowing when it fits.
fn truncate_to_width(text: &str, max_width: usize) -> Cow<'_, str> {
    if text.width() <= max_width {
        return Cow::Borrowed(text);
    }
    if max_width == 0 {
        return Cow::Borrowed("");
    }
    if max_width == 1 {
        return Cow::Borrowed("…");
    }

    // Stop before adding a 2-col, should be careful with wide Unicode here.
    // char that would push `used + 1` past `max_width`, so the callout border stays flush.
    let limit = max_width - 1;
    let mut out = String::with_capacity(text.len().min(max_width * 4));
    let mut used = 0usize;

    for ch in text.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > limit {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo;

    // Collects the rendered text of one Line by concatenating its spans.
    fn line_text(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn diff_lines_use_transparent_bg_and_flag_finding_lines() {
        let theme = Theme::default();
        let app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));
        let build_rs = &app.report.packages[0].files[0];

        let lines = build_visible_diff_lines(
            build_rs,
            &app.diff_cache,
            None,
            0,
            app.diff_cache.total_rows(),
            80,
            &theme,
        );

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
        let app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));
        let build_rs = &app.report.packages[0].files[0];

        let lines = build_visible_diff_lines(
            build_rs,
            &app.diff_cache,
            Some(0),
            0,
            app.diff_cache.total_rows(),
            80,
            &theme,
        );
        assert_eq!(lines.len(), app.diff_cache.total_rows());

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
            .draw(|frame| render(frame, frame.area(), &mut app, &theme))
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
        app.set_diff_scroll(1200);

        let sb_narrow = scrollbar_rect(Rect::new(0, 0, 11, 20), true);
        assert_eq!(sb_narrow.width, 0);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &mut app, &theme))
            .expect("large diff pane should render");
    }

    #[test]
    fn diff_pane_expands_tabs_and_sanitizes_control_chars_in_buffer() {
        use auditor_core::model::{
            AnalyzerKind, AuditReport, Decision, DiffHunk, PackageAudit, RiskBand,
        };
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let report = AuditReport {
            mode: AuditMode::Aur,
            command: "audit aur".to_string(),
            dry_run: true,
            risk_score: 50,
            risk_band: RiskBand::Medium,
            decision: Decision::Pending,
            packages: vec![
                PackageAudit {
                    name: "brave-bin".to_string(),
                    old_version: None,
                    new_version: "1.101.63-1".to_string(),
                    dependency_path: vec![],
                    status_note: None,
                    decision: Decision::Pending,
                    files: vec![FileAudit {
                        path: "PKGBUILD".to_string(),
                        is_new: true,
                        analyzer: AnalyzerKind::TreeSitterBash,
                        hunks: vec![DiffHunk {
                            header: "@@ -0,0 +1,6 @@".to_string(),
                            lines: vec![
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(1),
                                    kind: DiffLineKind::Added,
                                    content: "\tgtk3".to_string(),
                                },
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(2),
                                    kind: DiffLineKind::Added,
                                    content: "\t\tinstall -Dm0644".to_string(),
                                },
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(3),
                                    kind: DiffLineKind::Added,
                                    content: "ab\tc".to_string(),
                                },
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(4),
                                    kind: DiffLineKind::Added,
                                    content: "foo\rbar".to_string(),
                                },
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(5),
                                    kind: DiffLineKind::Added,
                                    content: "safe\x1b[31mred".to_string(),
                                },
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(6),
                                    kind: DiffLineKind::Added,
                                    content: "null\0byte".to_string(),
                                },
                            ],
                        }],
                        findings: vec![Finding {
                            rule_id: "R-AUR01".to_string(),
                            severity: Severity::Warn,
                            analyzer: AnalyzerKind::TreeSitterBash,
                            line: Some(1),
                            message: "tab\there\x1b[2K".to_string(),
                        }],
                    }],
                },
                PackageAudit {
                    name: "bibata-cursor-theme-bin".to_string(),
                    old_version: None,
                    new_version: "2.0.7-1".to_string(),
                    dependency_path: vec![],
                    status_note: None,
                    decision: Decision::Pending,
                    files: vec![FileAudit {
                        path: "PKGBUILD".to_string(),
                        is_new: true,
                        analyzer: AnalyzerKind::TreeSitterBash,
                        hunks: vec![DiffHunk {
                            header: "@@ -0,0 +1,2 @@".to_string(),
                            lines: vec![
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(1),
                                    kind: DiffLineKind::Added,
                                    content: "pkgname=bibata".to_string(),
                                },
                                DiffLine {
                                    old_line: None,
                                    new_line: Some(2),
                                    kind: DiffLineKind::Added,
                                    content: "pkgver=2.0.7".to_string(),
                                },
                            ],
                        }],
                        findings: vec![],
                    }],
                },
            ],
        };

        let theme = Theme::default();
        let mut app = AppState::new(report);
        app.active_pane = ActivePane::Diff;

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &mut app, &theme))
            .expect("brave-bin diff pane should render");

        let buf = terminal.backend().buffer();
        let mut screen = String::new();
        for y in 0..24u16 {
            for x in 0..80u16 {
                let sym = buf[(x, y)].symbol();
                assert!(
                    !sym.chars().any(char::is_control),
                    "found control character {sym:?} at ({x}, {y})"
                );
                screen.push_str(sym);
            }
            screen.push('\n');
        }

        assert!(screen.contains("    gtk3"), "missing expanded single tab");
        assert!(
            screen.contains("        install -Dm0644"),
            "missing expanded double tab"
        );
        assert!(screen.contains("ab  c"), "missing tab-stop alignment");
        assert!(screen.contains("foo\u{FFFD}bar"), "missing CR replacement");
        assert!(
            screen.contains("safe\u{FFFD}[31mred"),
            "missing ESC replacement"
        );
        assert!(
            screen.contains("null\u{FFFD}byte"),
            "missing NUL replacement"
        );
        assert!(
            screen.contains("tab here\u{FFFD}[2K"),
            "missing callout sanitization"
        );

        // Switch to the shorter package and redraw on the same terminal.
        app.expanded = vec![false, true];
        app.selected_row = 2;
        terminal
            .draw(|frame| render(frame, frame.area(), &mut app, &theme))
            .expect("bibata diff pane should render");

        let buf2 = terminal.backend().buffer();
        for y in 0..24u16 {
            for x in 0..80u16 {
                let sym = buf2[(x, y)].symbol();
                assert!(
                    !sym.chars().any(char::is_control),
                    "found control character {sym:?} after switch at ({x}, {y})"
                );
            }
        }
        for y in 4..23u16 {
            for x in 1..79u16 {
                assert_eq!(
                    buf2[(x, y)].symbol(),
                    " ",
                    "stale cell at ({x}, {y}) after switching package"
                );
            }
        }
    }

    #[test]
    fn callout_card_truncates_wide_unicode_message_to_exact_border_width() {
        let theme = Theme::default();
        let finding = Finding {
            rule_id: "R-AUR01".to_string(),
            severity: Severity::Warn,
            analyzer: auditor_core::model::AnalyzerKind::TreeSitterBash,
            line: Some(1),
            message: "警告テスト".repeat(10),
        };
        let lines: Vec<Line<'_>> = (0..3)
            .map(|card_row| render_callout_row(&finding, false, card_row, 60, &theme))
            .collect();

        assert_eq!(lines.len(), 3);
        let top_w = lines[0].width();
        let mid_w = lines[1].width();
        let bot_w = lines[2].width();
        assert_eq!(mid_w, top_w);
        assert_eq!(bot_w, top_w);
    }

    #[test]
    fn virtualized_render_slices_only_viewport_and_scrolls_past_u16_max() {
        use auditor_core::model::{
            AnalyzerKind, AuditReport, Decision, DiffHunk, PackageAudit, RiskBand,
        };
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let line_count = 70_000u32;
        let lines: Vec<DiffLine> = (1..=line_count)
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
            risk_score: 80,
            risk_band: RiskBand::High,
            decision: Decision::Pending,
            packages: vec![PackageAudit {
                name: "giant-crate".to_string(),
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
                        header: format!("@@ -0,0 +1,{line_count} @@"),
                        lines,
                    }],
                    findings: vec![Finding {
                        rule_id: "R-RS02".to_string(),
                        severity: Severity::Critical,
                        analyzer: AnalyzerKind::SynAst,
                        line: Some(68_500),
                        message: "late past u16".to_string(),
                    }],
                }],
            }],
        };

        let theme = Theme::default();
        let mut app = AppState::new(report);
        app.active_pane = ActivePane::Diff;
        app.set_diff_scroll(68_498);

        let file = app.active_file().expect("giant file should be active");
        let visible = build_visible_diff_lines(
            file,
            &app.diff_cache,
            app.selected_finding,
            app.diff_scroll_offset(),
            22,
            78,
            &theme,
        );
        // Only the 22 visible rows are constructed, never all 70,004 rows.
        assert_eq!(visible.len(), 22);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &mut app, &theme))
            .expect("giant file past u16::MAX should render");

        let buf = terminal.backend().buffer();
        let mut screen = String::new();
        for y in 0..24u16 {
            for x in 0..80u16 {
                screen.push_str(buf[(x, y)].symbol());
            }
            screen.push('\n');
        }
        assert!(screen.contains("68500 + let x_68500 = 68500;"));
        assert!(screen.contains("[R-RS02 CRITICAL]"));
        assert!(screen.contains("late past u16"));

        // Scrolling directly onto the middle row of a callout card slices it cleanly.
        app.set_diff_scroll(68_502);
        terminal
            .draw(|frame| render(frame, frame.area(), &mut app, &theme))
            .expect("partially scrolled callout card should render");
        let buf2 = terminal.backend().buffer();
        let first_inner_row: String = (1..79u16).map(|x| buf2[(x, 1)].symbol()).collect();
        assert!(first_inner_row.contains("[R-RS02 CRITICAL]"));
    }

    #[test]
    fn truncate_to_width_borrows_fitting_text_and_respects_wide_unicode_columns() {
        assert!(matches!(
            truncate_to_width("fits cleanly", 12),
            Cow::Borrowed("fits cleanly")
        ));
        assert_eq!(truncate_to_width("abcdef", 4), "abc…");
        // Each CJK glyph is 2 columns wide; budget 5 fits 2 glyphs (4 cols) + `…` (1 col) = 5.
        assert_eq!(truncate_to_width("警告テスト", 5), "警告…");
        // Budget 4 can't fit 2 glyphs + `…` (5 cols), so it stops at 1 glyph (2 cols) + `…` = 3.
        assert_eq!(truncate_to_width("警告テスト", 4), "警…");
        assert_eq!(truncate_to_width("警告テスト", 1), "…");
        assert_eq!(truncate_to_width("警告テスト", 0), "");
    }
}
