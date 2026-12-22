//! Bottom 1-row keybind hint bar with colored text-only hints.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::AppState;
use crate::theme::Theme;
use crate::ui::badge_text_style;

/// Renders keybinding hints along the bottom row.
pub fn render(frame: &mut Frame, area: Rect, _app: &AppState, theme: &Theme) {
    let mut spans = Vec::with_capacity(24);
    spans.push(Span::raw(" "));

    push_hint(&mut spans, "j/k", "Move", theme.accent, theme);
    push_hint(&mut spans, "Tab", "Pane", theme.accent, theme);

    // Show the extra expand hint when there is comfortable horizontal room.
    if area.width >= 92 {
        push_hint(&mut spans, "Enter", "Toggle", theme.accent, theme);
    }

    push_hint(&mut spans, "n/N", "Finding", theme.accent, theme);
    push_hint(&mut spans, "a", "Approve", theme.clean, theme);
    push_hint(&mut spans, "x", "Abort", theme.crit, theme);
    push_hint(&mut spans, "Q", "Quarantine", theme.warn, theme);
    push_hint(&mut spans, "?", "Help", theme.accent, theme);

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
