//! Top-level 3-pane Ratatui layout orchestrator and shared UI styling helpers.

mod diff_pane;
mod footer;
mod header;
mod tree_pane;

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders};

use crate::app::{AppState, LayoutAreas};
use crate::theme::Theme;

/// Renders the complete 3-pane gatekeeper interface into the current terminal frame.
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
}

/// Builds a bold text-only badge style without background fill.
pub(super) fn badge_text_style(fg: Color, theme: &Theme) -> Style {
    if theme.no_color {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(fg).add_modifier(Modifier::BOLD)
    }
}

#[cfg(test)]
mod tests {
    use auditor_core::model::AuditMode;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::demo;

    /// Renders `app` into an in-memory terminal of `(width, height)` and returns its text lines.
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
}
