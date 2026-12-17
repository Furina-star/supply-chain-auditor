//! Top 3-row summary bar displaying title, severity badges, risk score, and gate status.

use auditor_core::model::{AuditMode, RiskBand, Severity};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::app::AppState;
use crate::theme::Theme;
use crate::ui::pill_style;

/// Renders the top status bar with counts, composite risk pill, and gatekeeper state.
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
    let (risk_fg, risk_bg) = match app.report.risk_band {
        RiskBand::High => (theme.crit, theme.crit_bg),
        RiskBand::Medium | RiskBand::Low => (theme.warn, theme.warn_bg),
        RiskBand::Clean => (theme.clean, theme.add_bg),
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
        Span::raw(" "),
    ];

    if !compact {
        spans.push(Span::styled(
            format!(" {} ", app.report.command),
            Style::default().fg(theme.fg).bg(theme.selection_bg),
        ));
        spans.push(Span::raw(" "));
    }

    spans.extend([
        Span::styled(
            format!(" {crit_count} CRIT "),
            pill_style(theme.crit, theme.crit_bg, theme),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {warn_count} WARN "),
            pill_style(theme.warn, theme.warn_bg, theme),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {clean_count} CLEAN "),
            pill_style(theme.clean, theme.add_bg, theme),
        ),
        Span::raw(" "),
        Span::styled(
            format!(
                " RISK {}/100 {} ",
                app.report.risk_score,
                app.report.risk_band.label()
            ),
            pill_style(risk_fg, risk_bg, theme),
        ),
    ]);

    let (right_text, right_color) = gate_status(app, theme);
    let left_width: usize = spans.iter().map(Span::width).sum();
    let right_width = right_text.chars().count() + 1;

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

/// Counts packages grouped by their highest finding severity ('CRIT', 'WARN'/'HIGH', 'CLEAN').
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

/// Returns the right-aligned status message and semantic color for the header bar.
fn gate_status<'a>(app: &'a AppState, theme: &Theme) -> (&'a str, ratatui::style::Color) {
    if let Some(msg) = app.status_message.as_deref() {
        let color = if msg.starts_with("Blocked") {
            theme.crit
        } else if msg.starts_with("Quarantined") {
            theme.warn
        } else {
            theme.clean
        };
        return (msg, color);
    }

    if app.report.has_critical() {
        let text = match app.report.mode {
            AuditMode::Cargo => "BLOCKED - before cargo build",
            AuditMode::Aur => "BLOCKED - awaiting decision",
        };
        (text, theme.crit)
    } else {
        ("READY - no critical blocks", theme.clean)
    }
}
