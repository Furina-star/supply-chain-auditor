//! Top-level 3-pane Ratatui layout orchestrator and shared UI styling helpers.

mod diff_pane;
mod footer;
mod header;
mod tree_pane;

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::Block;

use crate::app::AppState;
use crate::theme::Theme;

/// Renders the complete 3-pane gatekeeper interface into the current terminal frame.
pub fn render(frame: &mut Frame, app: &AppState, theme: &Theme) {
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

    header::render(frame, vertical[0], app, theme);
    tree_pane::render(frame, body[0], app, theme);
    diff_pane::render(frame, body[1], app, theme);
    footer::render(frame, vertical[2], app, theme);
}

/// Builds a high-contrast badge pill style that remains legible under '--no-color'.
pub(super) fn pill_style(fg: Color, bg: Color, theme: &Theme) -> Style {
    if theme.no_color {
        Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
    } else {
        Style::default()
            .fg(fg)
            .bg(bg)
            .add_modifier(Modifier::BOLD)
    }
}