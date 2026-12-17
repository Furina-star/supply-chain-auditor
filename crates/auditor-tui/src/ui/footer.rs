//! Bottom 1-row keybind hint bar with subtle keycap chip styling.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::AppState;
use crate::theme::Theme;
use crate::ui::pill_style;

/// Renders the active keybinding hints along the bottom row of the terminal.
pub fn render(frame: &mut Frame, area: Rect, _app: &AppState, theme: &Theme) {
    let mut spans = Vec::with_capacity(24);
    spans.push(Span::raw(" "));

    push_hint(
        &mut spans,
        "j/k",
        "Move",
        theme.accent,
        theme.selection_bg,
        theme,
    );
    push_hint(
        &mut spans,
        "Tab",
        "Pane",
        theme.accent,
        theme.selection_bg,
        theme,
    );

    // Show the extra expand hint when there is comfortable horizontal room.
    if area.width >= 92 {
        push_hint(
            &mut spans,
            "Enter",
            "Toggle",
            theme.accent,
            theme.selection_bg,
            theme,
        );
    }

    push_hint(
        &mut spans,
        "n/N",
        "Finding",
        theme.accent,
        theme.selection_bg,
        theme,
    );
    push_hint(&mut spans, "a", "Approve", theme.clean, theme.add_bg, theme);
    push_hint(&mut spans, "x", "Abort", theme.crit, theme.crit_bg, theme);
    push_hint(
        &mut spans,
        "Q",
        "Quarantine",
        theme.warn,
        theme.warn_bg,
        theme,
    );

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.surface)),
        area,
    );
}

/// Appends one styled keycap badge and its muted action label to the footer line.
fn push_hint<'a>(
    spans: &mut Vec<Span<'a>>,
    key: &'a str,
    label: &'a str,
    key_fg: Color,
    key_bg: Color,
    theme: &Theme,
) {
    let key_style = if key_bg == theme.selection_bg && !theme.no_color {
        Style::default()
            .fg(key_fg)
            .bg(key_bg)
            .add_modifier(Modifier::BOLD)
    } else {
        pill_style(key_fg, key_bg, theme)
    };

    spans.push(Span::styled(format!(" {key} "), key_style));
    spans.push(Span::styled(
        format!(" {label}  "),
        Style::default().fg(theme.fg_muted),
    ));
}
