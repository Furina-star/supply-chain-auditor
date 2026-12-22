//! Centered modal overlay frame renderer respecting the active UI theme.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear};

use crate::app::AppState;
use crate::theme::Theme;
use crate::ui::{badge_text_style, sanitize_terminal_text};

/// Layout and chrome config for a centered modal overlay frame.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ModalFrame<'a> {
    pub(super) title: &'a str,
    pub(super) footer_hint: Option<&'a str>,
    pub(super) border_color: Color,
    pub(super) max_width: u16,
    pub(super) max_height: u16,
}

/// Renders any active modal overlay above the 3-pane workspace.
pub(super) fn render(_frame: &mut Frame, _area: Rect, _app: &AppState, _theme: &Theme) {}

/// Computes a Rect centered inside area, clamped to max_width by max_height.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn centered_rect(area: Rect, max_width: u16, max_height: u16) -> Rect {
    let width = max_width.min(area.width);
    let height = max_height.min(area.height);
    if width == 0 || height == 0 {
        return Rect::new(area.x, area.y, 0, 0);
    }

    let x = area.x.saturating_add((area.width - width) / 2);
    let y = area.y.saturating_add((area.height - height) / 2);
    Rect::new(x, y, width, height)
}

/// Clears a centered region inside area, draws a themed modal frame, and returns its inner Rect.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn render_frame(
    frame: &mut Frame,
    area: Rect,
    spec: ModalFrame<'_>,
    theme: &Theme,
) -> Rect {
    let modal_area = centered_rect(area, spec.max_width, spec.max_height);
    if modal_area.width == 0 || modal_area.height == 0 {
        return modal_area;
    }

    // Clear underlying pane cells before painting so tree/diff text and backgrounds never bleed through.
    frame.render_widget(Clear, modal_area);

    let border_style = if theme.no_color {
        Style::default()
    } else {
        Style::default().fg(spec.border_color)
    };

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(Style::default().bg(theme.surface).fg(theme.fg))
        .title_top(
            Line::from(Span::styled(
                format!(" {} ", sanitize_terminal_text(spec.title)),
                badge_text_style(spec.border_color, theme),
            ))
            .left_aligned(),
        );

    if let Some(hint) = spec.footer_hint {
        block = block.title_bottom(
            Line::from(Span::styled(
                format!(" {} ", sanitize_terminal_text(hint)),
                Style::default().fg(theme.fg_muted),
            ))
            .right_aligned(),
        );
    }

    let inner = block.inner(modal_area);
    frame.render_widget(block, modal_area);
    inner
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::widgets::Paragraph;

    use super::*;

    #[test]
    fn centered_rect_centers_within_area_and_preserves_origin_offset() {
        let root = Rect::new(0, 0, 120, 34);
        assert_eq!(centered_rect(root, 72, 20), Rect::new(24, 7, 72, 20));

        let offset = Rect::new(10, 5, 80, 24);
        assert_eq!(centered_rect(offset, 40, 10), Rect::new(30, 12, 40, 10));
    }

    #[test]
    fn centered_rect_clamps_to_tiny_and_zero_areas() {
        let tiny = Rect::new(2, 3, 40, 12);
        assert_eq!(centered_rect(tiny, 80, 30), Rect::new(2, 3, 40, 12));

        assert_eq!(centered_rect(tiny, 0, 10), Rect::new(2, 3, 0, 0));
        assert_eq!(
            centered_rect(Rect::new(4, 6, 0, 0), 20, 10),
            Rect::new(4, 6, 0, 0)
        );
    }

    #[test]
    fn render_frame_clears_underlying_content_and_applies_theme_colors() {
        let theme = Theme::default();
        let backend = TestBackend::new(60, 20);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");

        let mut inner = Rect::default();
        terminal
            .draw(|frame| {
                let area = frame.area();
                // Fill the full canvas to confirm `Clear` erases only the modal footprint.
                let backdrop =
                    vec![Line::from("X".repeat(usize::from(area.width))); usize::from(area.height)];
                frame.render_widget(
                    Paragraph::new(backdrop).style(Style::default().bg(theme.selection_bg)),
                    area,
                );

                inner = render_frame(
                    frame,
                    area,
                    ModalFrame {
                        title: "HELP & RULES",
                        footer_hint: Some("Esc Close"),
                        border_color: theme.accent,
                        max_width: 30,
                        max_height: 10,
                    },
                    &theme,
                );
            })
            .expect("modal frame should render");

        // 30x10 centered inside 60x20 sits at (15, 5), so inner is (16, 6, 28, 8).
        assert_eq!(inner, Rect::new(16, 6, 28, 8));

        let buf = terminal.backend().buffer();
        // Outside cell stays untouched.
        assert_eq!(buf[(0, 0)].symbol(), "X");
        assert_eq!(buf[(0, 0)].bg, theme.selection_bg);

        // Border corner uses rounded glyph and configured border color.
        assert_eq!(buf[(15, 5)].symbol(), "╭");
        assert_eq!(buf[(15, 5)].fg, theme.accent);

        // Interior cell is cleared to blank space on `theme.surface`.
        assert_eq!(buf[(20, 8)].symbol(), " ");
        assert_eq!(buf[(20, 8)].bg, theme.surface);

        let top_row: String = (15..45).map(|x| buf[(x, 5)].symbol()).collect();
        let bottom_row: String = (15..45).map(|x| buf[(x, 14)].symbol()).collect();
        assert!(top_row.contains("HELP & RULES"));
        assert!(bottom_row.contains("Esc Close"));
    }

    #[test]
    fn render_frame_respects_monochrome_and_tiny_terminals() {
        let mono = Theme::monochrome();
        let backend = TestBackend::new(30, 10);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");

        terminal
            .draw(|frame| {
                let area = frame.area();
                let inner = render_frame(
                    frame,
                    area,
                    ModalFrame {
                        title: "CONFIRM",
                        footer_hint: None,
                        border_color: Color::Red,
                        max_width: 20,
                        max_height: 6,
                    },
                    &mono,
                );
                assert_eq!(inner, Rect::new(6, 3, 18, 4));
            })
            .expect("monochrome modal should render");

        let buf = terminal.backend().buffer();
        assert_eq!(buf[(5, 2)].fg, Color::Reset);
        assert_eq!(buf[(6, 3)].bg, Color::Reset);

        // Tiny 2x2 area yields a 0x0 inner rect without panicking.
        let tiny_backend = TestBackend::new(2, 2);
        let mut tiny_term = Terminal::new(tiny_backend).expect("tiny terminal should initialize");
        tiny_term
            .draw(|frame| {
                let inner = render_frame(
                    frame,
                    frame.area(),
                    ModalFrame {
                        title: "TINY",
                        footer_hint: None,
                        border_color: mono.accent,
                        max_width: 20,
                        max_height: 10,
                    },
                    &mono,
                );
                assert_eq!(inner.width, 0);
                assert_eq!(inner.height, 0);
            })
            .expect("tiny modal should render without panicking");
    }
}
