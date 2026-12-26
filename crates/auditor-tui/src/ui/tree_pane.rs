//! Left pane showing the expandable package/crate tree and per-file flag counts.

use auditor_core::model::{AuditMode, Decision, FileAudit, PackageAudit, Severity};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph};

use crate::app::{ActivePane, AppState, TreeRow};
use crate::theme::Theme;
use crate::ui::{sanitize_terminal_text, spaces};

/// Renders the left-hand flagged package or dependency tree.
pub fn render(frame: &mut Frame, area: Rect, app: &mut AppState, theme: &Theme) {
    // Keep cached rows and match count fresh even if a test edited `search_query` directly.
    app.ensure_tree_cache();
    let focused = app.active_pane == ActivePane::Tree;
    let border_color = if focused { theme.accent } else { theme.border };

    let title_label = match app.report.mode {
        AuditMode::Cargo => "DEPENDENCY TREE",
        AuditMode::Aur => "FLAGGED PACKAGES",
    };

    let total_pkgs = app.report.packages.len();
    let count_label = if app.scanning {
        "...".to_string()
    } else if app.has_active_filter() {
        format!("{}/{total_pkgs}", app.matching_package_count())
    } else {
        total_pkgs.to_string()
    };

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme.bg))
        .title_top(
            Line::from(Span::styled(
                format!(" {title_label} ({count_label}) "),
                Style::default()
                    .fg(if focused {
                        theme.accent
                    } else {
                        theme.fg_muted
                    })
                    .add_modifier(Modifier::BOLD),
            ))
            .left_aligned(),
        );

    // Show a subtle TAB hint in the top-right border when the user can switch into this pane.
    if !focused {
        block = block.title_top(
            Line::from(Span::styled(" TAB ", Style::default().fg(theme.fg_muted))).right_aligned(),
        );
    }

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let rows = app.visible_rows();
    if rows.is_empty() {
        let (empty_text, text_color) = if app.scanning {
            let msg = app.scan_status.as_deref().unwrap_or("Scanning packages...");
            (format!(" {}", sanitize_terminal_text(msg)), theme.accent)
        } else if app.has_active_filter() {
            (
                format!(
                    " No packages match \"{}\".",
                    sanitize_terminal_text(app.search_query.trim())
                ),
                theme.fg_muted,
            )
        } else {
            (" No packages to audit.".to_string(), theme.fg_muted)
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                empty_text,
                Style::default().fg(text_color),
            ))),
            inner,
        );
        return;
    }

    let width = usize::from(inner.width);
    let items: Vec<ListItem<'_>> = rows
        .iter()
        .map(|row| match *row {
            TreeRow::Package { pkg_idx } => build_package_item(
                &app.report.packages[pkg_idx],
                app.expanded.get(pkg_idx).copied().unwrap_or(false),
                width,
                theme,
            ),
            TreeRow::File { pkg_idx, file_idx } => {
                let pkg = &app.report.packages[pkg_idx];
                let is_last = file_idx + 1 == pkg.files.len();
                build_file_item(&pkg.files[file_idx], is_last, width, theme)
            }
        })
        .collect();

    let highlight_style = if theme.no_color {
        Style::default().add_modifier(Modifier::REVERSED)
    } else if focused {
        Style::default()
            .bg(theme.selection_bg)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().bg(theme.selection_bg)
    };

    let list = List::new(items).highlight_style(highlight_style);
    app.tree_state.select(Some(app.selected_row));

    frame.render_stateful_widget(list, inner, &mut app.tree_state);
}

/// Builds a top-level package row (and its dep path line when expanded).
fn build_package_item<'a>(
    pkg: &'a PackageAudit,
    is_expanded: bool,
    width: usize,
    theme: &Theme,
) -> ListItem<'a> {
    let arrow = if pkg.files.is_empty() {
        "  "
    } else if is_expanded {
        "▼ "
    } else {
        "▶ "
    };

    let (sev_tag, sev_color) = severity_tag(pkg.max_severity(), theme);

    // Show inline version next to the name only when there is no old->new transition.
    let raw_display_name = if pkg.old_version.is_none() {
        format!("{} {}", pkg.name, pkg.new_version)
    } else {
        pkg.name.clone()
    };
    let display_name = sanitize_terminal_text(&raw_display_name).into_owned();

    let left = vec![
        Span::styled(format!(" {arrow}"), Style::default().fg(theme.fg_muted)),
        Span::styled(
            format!("{sev_tag} "),
            Style::default().fg(sev_color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(display_name, Style::default().fg(theme.fg)),
    ];

    let right = package_right_span(pkg, theme);
    let mut lines = vec![padded_line(left, right, width)];

    if is_expanded && !pkg.dependency_path.is_empty() {
        let chain = pkg.dependency_path.join(" · ");
        lines.push(Line::from(Span::styled(
            format!("   via {}", sanitize_terminal_text(&chain)),
            Style::default().fg(theme.fg_muted),
        )));
    }

    ListItem::new(lines)
}

/// Builds an indented child file row with branch glyphs and flag counts.
fn build_file_item<'a>(
    file: &'a FileAudit,
    is_last: bool,
    width: usize,
    theme: &Theme,
) -> ListItem<'a> {
    let branch = if is_last { "   └─ " } else { "   ├─ " };
    let count = file.finding_count();

    let (badge_text, badge_color) = if count == 0 {
        ("[clean]".to_string(), theme.fg_muted)
    } else {
        let noun = if count == 1 { "flag" } else { "flags" };
        let text = if file.is_new {
            format!("[NEW · {count} {noun}]")
        } else {
            format!("[{count} {noun}]")
        };
        let color = severity_color(file.max_severity(), theme);
        (text, color)
    };

    let left = vec![
        Span::styled(branch, Style::default().fg(theme.border)),
        Span::styled(
            sanitize_terminal_text(&file.path),
            Style::default().fg(theme.accent_dim),
        ),
    ];

    let right = Span::styled(
        badge_text,
        Style::default()
            .fg(badge_color)
            .add_modifier(Modifier::BOLD),
    );

    ListItem::new(padded_line(left, right, width))
}

/// Picks the right-aligned metadata label for a package row.
fn package_right_span(pkg: &PackageAudit, theme: &Theme) -> Span<'static> {
    match pkg.decision {
        Decision::Approved => Span::styled(
            "[APPROVED]".to_string(),
            Style::default()
                .fg(theme.clean)
                .add_modifier(Modifier::BOLD),
        ),
        Decision::Quarantined => Span::styled(
            "[QUARANTINED]".to_string(),
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        ),
        Decision::Pending | Decision::Aborted => {
            if let Some(note) = &pkg.status_note {
                let color = if pkg.finding_count() > 0 {
                    theme.warn
                } else {
                    theme.fg_muted
                };
                Span::styled(
                    sanitize_terminal_text(note).into_owned(),
                    Style::default().fg(color),
                )
            } else if let Some(old) = &pkg.old_version {
                Span::styled(
                    format!(
                        "{}→{}",
                        sanitize_terminal_text(old),
                        sanitize_terminal_text(&pkg.new_version)
                    ),
                    Style::default().fg(theme.accent_dim),
                )
            } else {
                let count = pkg.finding_count();
                let noun = if count == 1 { "flag" } else { "flags" };
                Span::styled(
                    format!("{count} {noun}"),
                    Style::default().fg(theme.fg_muted),
                )
            }
        }
    }
}

/// Maps a package's max severity to its bracketed tag and color.
fn severity_tag(severity: Option<Severity>, theme: &Theme) -> (&'static str, Color) {
    match severity {
        Some(Severity::Critical) => ("[CRIT]", theme.crit),
        Some(Severity::High | Severity::Warn) => ("[WARN]", theme.warn),
        Some(Severity::Info) | None => ("[OK]", theme.clean),
    }
}

/// Maps a file's max severity to its semantic color.
fn severity_color(severity: Option<Severity>, theme: &Theme) -> Color {
    severity_tag(severity, theme).1
}

/// Joins left spans and one right-aligned span padded to width.
fn padded_line<'a>(mut left: Vec<Span<'a>>, right: Span<'a>, width: usize) -> Line<'a> {
    let left_w: usize = left.iter().map(Span::width).sum();
    let right_w = right.width();

    // On narrow panes if full right-aligned padding won't fit,
    // drop to a single space gap instead of shoving the right badge off-screen.
    if width > left_w + right_w + 1 {
        let gap = width - left_w - right_w - 1;
        left.push(Span::raw(spaces(gap)));
        left.push(right);
        left.push(Span::raw(" "));
    } else if width > left_w + 1 {
        left.push(Span::raw(" "));
        left.push(right);
    }

    Line::from(left)
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::demo;

    // Renders only the tree pane into an in-memory buffer for style assertions.
    fn render_tree_buffer(app: &mut AppState, theme: &Theme) -> ratatui::buffer::Buffer {
        let backend = TestBackend::new(40, 12);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), app, theme))
            .expect("tree pane should render");
        terminal.backend().buffer().clone()
    }

    #[test]
    fn selected_row_uses_selection_bg_without_rail() {
        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));

        let buf = render_tree_buffer(&mut app, &theme);

        // Initial Cargo selection is row 1 (`build.rs`) at y=3 below the 2-line expanded package.
        let selected_cell = &buf[(1, 3)];
        assert_eq!(selected_cell.symbol(), " ");
        assert_eq!(selected_cell.bg, theme.selection_bg);
        assert!(selected_cell.modifier.contains(Modifier::BOLD));

        // Row 0 (`fast-serde-ext`) at y=1 is unselected and keeps canvas bg.
        let unselected_cell = &buf[(1, 1)];
        assert_eq!(unselected_cell.bg, theme.bg);
    }

    #[test]
    fn unfocused_selected_row_keeps_selection_bg_without_bold() {
        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));
        app.active_pane = ActivePane::Diff;

        let buf = render_tree_buffer(&mut app, &theme);
        let selected_cell = &buf[(1, 3)];
        assert_eq!(selected_cell.symbol(), " ");
        assert_eq!(selected_cell.bg, theme.selection_bg);
        assert!(!selected_cell.modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn expanded_and_collapsed_package_rows_use_matched_large_triangles() {
        assert_eq!(Span::raw("▼ ").width(), 2);
        assert_eq!(Span::raw("▶ ").width(), 2);

        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));

        let buf = render_tree_buffer(&mut app, &theme);

        // Package 0 is expanded at y=1; its arrow must be the large down-pointing triangle.
        assert_eq!(buf[(2, 1)].symbol(), "▼");

        let mut saw_collapsed_arrow = false;
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let sym = buf[(x, y)].symbol();
                assert_ne!(sym, "▸", "found small right arrow at ({x}, {y})");
                assert_ne!(sym, "▾", "found small down arrow at ({x}, {y})");
            }
            if buf[(2, y)].symbol() == "▶" {
                saw_collapsed_arrow = true;
            }
        }
        assert!(
            saw_collapsed_arrow,
            "expected at least one collapsed large right arrow"
        );
    }

    #[test]
    fn filtered_tree_displays_match_count_and_empty_state() {
        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));

        app.search_query = "macro".to_string();
        let buf = render_tree_buffer(&mut app, &theme);
        let header: String = (0..buf.area.width).map(|x| buf[(x, 0)].symbol()).collect();
        assert!(header.contains("DEPENDENCY TREE (1/5)"));

        app.search_query = "no-such-pkg".to_string();
        let empty_buf = render_tree_buffer(&mut app, &theme);
        let mut text = String::new();
        for y in 0..empty_buf.area.height {
            for x in 0..empty_buf.area.width {
                text.push_str(empty_buf[(x, y)].symbol());
            }
            text.push('\n');
        }
        assert!(text.contains("DEPENDENCY TREE (0/5)"));
        assert!(text.contains("No packages match \"no-such-pkg\""));
    }

    #[test]
    fn scanning_state_renders_progress_message_instead_of_empty_state() {
        let theme = Theme::default();
        let placeholder = auditor_core::model::AuditReport {
            mode: AuditMode::Aur,
            command: "audit aur".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let mut app = AppState::new(placeholder);
        app.start_scanning("Scanning AUR packages...");

        let buf = render_tree_buffer(&mut app, &theme);
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(buf[(x, y)].symbol());
            }
            text.push('\n');
        }

        assert!(text.contains("FLAGGED PACKAGES (...)"));
        assert!(text.contains("Scanning AUR packages..."));
        assert!(!text.contains("No packages to audit."));
    }
}
