//! Bottom 1-row keybind hint bar and inline search prompt.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::AppState;
use crate::theme::Theme;
use crate::ui::{badge_text_style, sanitize_terminal_text};

/// Renders active keybinding hints or the inline / search prompt on the bottom row.
pub fn render(frame: &mut Frame, area: Rect, app: &AppState, theme: &Theme) {
    if app.search_active {
        render_search_bar(frame, area, app, theme);
        return;
    }

    let mut spans = Vec::with_capacity(28);
    spans.push(Span::raw(" "));

    if app.has_active_filter() {
        let total = app.report.packages.len();
        let matched = app.matching_package_count();
        let query = sanitize_terminal_text(app.search_query.trim());
        spans.push(Span::styled(
            format!("Filter: \"{query}\" ({matched}/{total})  "),
            badge_text_style(theme.accent, theme),
        ));
        push_hint(&mut spans, "/", "Edit", theme.accent, theme);
        push_hint(&mut spans, "Esc", "Clear", theme.warn, theme);
        push_hint(&mut spans, "j/k", "Move", theme.accent, theme);
        push_hint(&mut spans, "a", "Approve", theme.clean, theme);
        push_hint(&mut spans, "f", "Finish", theme.clean, theme);
        push_hint(&mut spans, "Q", "Quarantine", theme.warn, theme);
    } else {
        push_hint(&mut spans, "j/k", "Move", theme.accent, theme);
        push_hint(&mut spans, "Tab", "Pane", theme.accent, theme);

        // Show extra navigation hints only when horizontal space avoids clipping.
        if area.width >= 114 {
            push_hint(&mut spans, "Enter", "Toggle", theme.accent, theme);
        }
        if area.width >= 90 {
            push_hint(&mut spans, "n/N", "Finding", theme.accent, theme);
        }
        if area.width >= 100 {
            push_hint(&mut spans, "/", "Filter", theme.accent, theme);
        }
        push_hint(&mut spans, "a", "Approve", theme.clean, theme);
        push_hint(&mut spans, "f", "Finish", theme.clean, theme);
        push_hint(&mut spans, "x", "Abort", theme.crit, theme);
        push_hint(&mut spans, "Q", "Quarantine", theme.warn, theme);
        push_hint(&mut spans, "?", "Help", theme.accent, theme);
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.surface)),
        area,
    );
}

/// Renders the inline / search input prompt in the bottom footer row.
fn render_search_bar(frame: &mut Frame, area: Rect, app: &AppState, theme: &Theme) {
    let total = app.report.packages.len();
    let matched = app.matching_package_count();
    let query = sanitize_terminal_text(&app.search_query);

    let mut spans = vec![
        Span::raw(" "),
        Span::styled("/", badge_text_style(theme.accent, theme)),
        Span::raw(" "),
        Span::styled(query, Style::default().fg(theme.fg)),
        Span::styled("█", badge_text_style(theme.accent, theme)),
        Span::styled(
            format!("  ({matched}/{total})  "),
            Style::default().fg(theme.fg_muted),
        ),
    ];

    push_hint(&mut spans, "Enter", "Apply", theme.clean, theme);
    push_hint(&mut spans, "Esc", "Clear", theme.warn, theme);

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.surface)),
        area,
    );
}

/// Appends one colored key hint and muted action label to the footer line.
fn push_hint<'a>(
    spans: &mut Vec<Span<'a>>,
    key: &'a str,
    label: &'a str,
    key_fg: Color,
    theme: &Theme,
) {
    spans.push(Span::styled(key, badge_text_style(key_fg, theme)));
    spans.push(Span::styled(
        format!(" {label}  "),
        Style::default().fg(theme.fg_muted),
    ));
}

#[cfg(test)]
mod tests {
    use auditor_core::model::AuditMode;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::demo;

    // Renders only the 1-row footer bar into a string for assertions.
    fn render_footer_line(app: &AppState, theme: &Theme, width: u16) -> String {
        let backend = TestBackend::new(width, 1);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), app, theme))
            .expect("footer should render");
        let buf = terminal.backend().buffer();
        (0..width).map(|x| buf[(x, 0)].symbol()).collect()
    }

    #[test]
    fn renders_live_search_prompt_and_confirmed_filter_badge() {
        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));

        app.start_search();
        app.search_query.push_str("macro");
        let typing = render_footer_line(&app, &theme, 80);
        assert!(typing.contains("/ macro█"));
        assert!(typing.contains("(1/5)"));
        assert!(typing.contains("Enter Apply"));
        assert!(typing.contains("Esc Clear"));

        app.confirm_search();
        let applied = render_footer_line(&app, &theme, 80);
        assert!(applied.contains("Filter: \"macro\" (1/5)"));
        assert!(applied.contains("/ Edit"));
        assert!(applied.contains("Esc Clear"));
    }
}
