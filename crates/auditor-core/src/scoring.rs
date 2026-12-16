//! Risk scoring engine for aggregating findings into a 0-100 score and gate status.

use crate::model::{AuditReport, Finding, RiskBand, Severity};

/// Maximum possible composite risk score.
pub const MAX_RISK_SCORE: u8 = 100;

/// Returns the individual score weight contributed by a finding severity.
pub const fn finding_weight(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Warn => 12,
        Severity::High => 30,
        Severity::Critical => 55,
    }
}

/// Maps a 0-100 composite risk score to its corresponding severity band.
pub const fn risk_band_for_score(score: u8) -> RiskBand {
    match score {
        0 => RiskBand::Clean,
        1..=29 => RiskBand::Low,
        30..=69 => RiskBand::Medium,
        _ => RiskBand::High,
    }
}

/// Compute the capped 0-100 risk score and severity from an iterator of findings.
pub fn compute_risk_score<'a, I>(findings: I) -> (u8, RiskBand)
where
    I: IntoIterator<Item = &'a Finding>,
{
    // Saturate and cap at 100 on every step so heavy findings can never overflow u8.
    let score = findings.into_iter().fold(0u8, |acc, finding| {
        acc.saturating_add(finding_weight(finding.severity))
            .min(MAX_RISK_SCORE)
    });

    (score, risk_band_for_score(score))
}

/// Returns 'true' when findings contain no critical alerts that block one-key auto-approve.
pub fn can_auto_approve<'a, I>(findings: I) -> bool
where
    I: IntoIterator<Item = &'a Finding>,
{
    !findings.into_iter().any(Finding::blocks_auto_approve)
}

/// Recomputes and stores the composite risk score and band on an audit report in place.
pub fn apply_report_score(report: &mut AuditReport) {
    let (score, band) = compute_risk_score(report.all_findings());
    report.risk_score = score;
    report.risk_band = band;
}
