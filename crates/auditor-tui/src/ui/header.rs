//! Top 3-row summary bar with severity counts, risk score, and gate status.

use auditor_core::model::{AuditMode, RiskBand, Severity};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::app::{AppState, StatusKind};
use crate::gatekeeper::has_unresolved_critical;
use crate::theme::Theme;
use crate::ui::{badge_text_style, sanitize_terminal_text};

/// Renders the top status bar with counts, risk pill, and gatekeeper state.
pub fn render(frame: &mut Frame, area: Rect, app: &AppState, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.surface));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let (crit_count, warn_count, clean_count) = count_package_severities(app);
    let risk_fg = match app.report.risk_band {
        RiskBand::High => theme.crit,
        RiskBand::Medium | RiskBand::Low => theme.warn,
        RiskBand::Clean => theme.clean,
    };

    let version_short = auditor_core::core_version()
        .rsplit_once('.')
        .map_or(auditor_core::core_version(), |(major_minor, _)| major_minor);

    let compact = inner.width < 96;
    let title_text = if compact {
        format!(" auditor v{version_short}")
    } else {
        format!(" supply-chain-auditor v{version_short}")
    };

    let mut spans = vec![
        Span::styled(
            title_text,
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
    ];

    if !compact {
        spans.push(Span::styled(
            sanitize_terminal_text(&app.report.command),
            Style::default().fg(theme.fg_muted),
        ));
        spans.push(Span::raw("  "));
    }

    spans.extend([
        Span::styled(
            format!("{crit_count} CRIT"),
            badge_text_style(theme.crit, theme),
        ),
        Span::raw("  "),
        Span::styled(
            format!("{warn_count} WARN"),
            badge_text_style(theme.warn, theme),
        ),
        Span::raw("  "),
        Span::styled(
            format!("{clean_count} CLEAN"),
            badge_text_style(theme.clean, theme),
        ),
        Span::raw("  "),
        Span::styled(
            format!(
                "RISK {}/100 {}",
                app.report.risk_score,
                app.report.risk_band.label()
            ),
            badge_text_style(risk_fg, theme),
        ),
    ]);

    let (right_text, right_color) = gate_status(app, theme);
    let right_text = sanitize_terminal_text(right_text);
    let left_width: usize = spans.iter().map(Span::width).sum();
    let right_width = Span::raw(right_text.as_ref()).width() + 1;

    // Only append right-aligned status when the terminal is wide enough to avoid wrapping.
    if usize::from(inner.width) >= left_width + right_width {
        let padding = usize::from(inner.width) - left_width - right_width;
        if padding > 0 {
            spans.push(Span::raw(" ".repeat(padding)));
        }
        spans.push(Span::styled(
            format!("{right_text} "),
            Style::default()
                .fg(right_color)
                .add_modifier(Modifier::BOLD),
        ));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.surface)),
        inner,
    );
}

/// Counts packages by highest severity (CRIT, WARN/HIGH, CLEAN).
fn count_package_severities(app: &AppState) -> (usize, usize, usize) {
    let mut crit = 0;
    let mut warn = 0;
    let mut clean = 0;

    for pkg in &app.report.packages {
        match pkg.max_severity() {
            Some(Severity::Critical) => crit += 1,
            Some(Severity::High | Severity::Warn) => warn += 1,
            Some(Severity::Info) | None => clean += 1,
        }
    }

    (crit, warn, clean)
}

/// Right-aligned status text and color for the header bar.
fn gate_status<'a>(app: &'a AppState, theme: &Theme) -> (&'a str, ratatui::style::Color) {
    if let Some(msg) = app.status_message.as_deref() {
        let color = match app.status_kind {
            StatusKind::Error => theme.crit,
            StatusKind::Warn => theme.warn,
            StatusKind::Info => theme.clean,
        };
        return (msg, color);
    }

    if has_unresolved_critical(&app.report) {
        let text = match app.report.mode {
            AuditMode::Cargo => "BLOCKED - before cargo build",
            AuditMode::Aur => "BLOCKED - awaiting decision",
        };
        (text, theme.crit)
    } else {
        ("READY - no critical blocks", theme.clean)
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::demo;

    #[test]
    fn gate_status_uses_typed_status_kind_for_errors_and_warnings() {
        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));

        app.set_status(StatusKind::Error, "Failed to save quarantine.toml: boom");
        assert_eq!(gate_status(&app, &theme).1, theme.crit);

        app.set_status(StatusKind::Warn, "Warning: malformed quarantine.toml");
        assert_eq!(gate_status(&app, &theme).1, theme.warn);

        app.set_status(StatusKind::Info, "Approved demo");
        assert_eq!(gate_status(&app, &theme).1, theme.clean);
    }

    #[test]
    fn header_render_handles_wide_unicode_status_without_overflow() {
        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));
        // Wide CJK glyphs occupy 2 terminal columns per char.
        app.set_status(StatusKind::Warn, "警告テスト");

        let backend = TestBackend::new(90, 3);
        let mut terminal = Terminal::new(backend).expect("test terminal should initialize");
        terminal
            .draw(|frame| render(frame, frame.area(), &app, &theme))
            .expect("header should render cleanly");

        let buf = terminal.backend().buffer();
        // Right rounded border stays intact on row 1 (col 89).
        assert_eq!(buf[(89, 1)].symbol(), "│");
    }

    #[test]
    fn gate_status_clears_block_once_critical_packages_are_resolved() {
        use auditor_core::model::Decision;

        let theme = Theme::default();
        let mut app = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ));

        // While critical package 0 is still pending, the header stays blocked.
        assert_eq!(
            gate_status(&app, &theme),
            ("BLOCKED - before cargo build", theme.crit)
        );

        // Overriding and approving it clears the critical block.
        app.report.packages[0].decision = Decision::Approved;
        assert_eq!(
            gate_status(&app, &theme),
            ("READY - no critical blocks", theme.clean)
        );

        // Quarantining it also counts as resolved.
        app.report.packages[0].decision = Decision::Quarantined;
        assert_eq!(
            gate_status(&app, &theme),
            ("READY - no critical blocks", theme.clean)
        );
    }
}
