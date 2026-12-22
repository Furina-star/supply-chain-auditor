//! Risk scoring engine that folds findings into a 0-100 score and gate band.

use crate::model::{AuditReport, Finding, PackageAudit, RiskBand, Severity};

pub const MAX_RISK_SCORE: u8 = 100;

/// Weight a single finding adds based on its severity.
pub const fn finding_weight(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Warn => 12,
        Severity::High => 30,
        Severity::Critical => 55,
    }
}

/// Maps a 0-100 score to its severity band.
pub const fn risk_band_for_score(score: u8) -> RiskBand {
    match score {
        0 => RiskBand::Clean,
        1..=29 => RiskBand::Low,
        30..=69 => RiskBand::Medium,
        _ => RiskBand::High,
    }
}

/// Sums findings into a capped 0-100 risk score and matching band.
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

/// True when no critical finding blocks one-key auto-approve.
pub fn can_auto_approve<'a, I>(findings: I) -> bool
where
    I: IntoIterator<Item = &'a Finding>,
{
    !findings.into_iter().any(Finding::blocks_auto_approve)
}

/// Sorts packages by max severity desc, finding count desc, then name.
pub fn sort_packages_by_risk(packages: &mut [PackageAudit]) {
    packages.sort_by(|left, right| {
        right
            .max_severity()
            .cmp(&left.max_severity())
            .then_with(|| right.finding_count().cmp(&left.finding_count()))
            .then_with(|| left.name.cmp(&right.name))
    });
}

/// Recomputes and writes the aggregate score and band back onto the report.
pub fn apply_report_score(report: &mut AuditReport) {
    let (score, band) = compute_risk_score(report.all_findings());
    report.risk_score = score;
    report.risk_band = band;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AnalyzerKind, AuditMode, Decision, FileAudit, PackageAudit};

    fn finding(severity: Severity) -> Finding {
        Finding {
            rule_id: "R-TEST01".to_string(),
            severity,
            analyzer: AnalyzerKind::SynAst,
            line: Some(1),
            message: "test finding".to_string(),
        }
    }

    #[test]
    fn empty_findings_are_clean_and_auto_approvable() {
        let findings: [Finding; 0] = [];
        assert_eq!(compute_risk_score(&findings), (0, RiskBand::Clean));
        assert!(can_auto_approve(&findings));
    }

    #[test]
    fn info_findings_contribute_zero_risk() {
        let findings = [finding(Severity::Info), finding(Severity::Info)];
        assert_eq!(compute_risk_score(&findings), (0, RiskBand::Clean));
        assert!(can_auto_approve(&findings));
    }

    #[test]
    fn risk_band_boundaries_match_specification() {
        assert_eq!(risk_band_for_score(0), RiskBand::Clean);
        assert_eq!(risk_band_for_score(1), RiskBand::Low);
        assert_eq!(risk_band_for_score(29), RiskBand::Low);
        assert_eq!(risk_band_for_score(30), RiskBand::Medium);
        assert_eq!(risk_band_for_score(69), RiskBand::Medium);
        assert_eq!(risk_band_for_score(70), RiskBand::High);
        assert_eq!(risk_band_for_score(100), RiskBand::High);
        assert_eq!(risk_band_for_score(u8::MAX), RiskBand::High);
    }

    #[test]
    fn mixed_findings_sum_to_expected_scores_and_bands() {
        assert_eq!(
            compute_risk_score(&[finding(Severity::Warn)]),
            (12, RiskBand::Low)
        );
        assert_eq!(
            compute_risk_score(&[finding(Severity::Warn), finding(Severity::High)]),
            (42, RiskBand::Medium)
        );
        assert_eq!(
            compute_risk_score(&[finding(Severity::Critical), finding(Severity::High)]),
            (85, RiskBand::High)
        );
    }

    #[test]
    fn score_caps_at_100_without_u8_overflow() {
        let two_critical = [finding(Severity::Critical), finding(Severity::Critical)];
        assert_eq!(
            compute_risk_score(&two_critical),
            (MAX_RISK_SCORE, RiskBand::High)
        );

        // 10 critical hits total 550 raw weight, verifying saturating_add avoids u8 wraparound.
        let ten_critical = vec![finding(Severity::Critical); 10];
        assert_eq!(
            compute_risk_score(&ten_critical),
            (MAX_RISK_SCORE, RiskBand::High)
        );
    }

    #[test]
    fn critical_finding_blocks_auto_approve() {
        let non_critical = [
            finding(Severity::Info),
            finding(Severity::Warn),
            finding(Severity::High),
        ];
        assert!(can_auto_approve(&non_critical));

        let with_critical = [finding(Severity::Warn), finding(Severity::Critical)];
        assert!(!can_auto_approve(&with_critical));
    }

    #[test]
    fn apply_report_score_aggregates_nested_packages_and_files() {
        let mut report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo --dry-run".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: RiskBand::Clean,
            decision: Decision::Pending,
            packages: vec![
                PackageAudit {
                    name: "fast-serde-ext".to_string(),
                    old_version: Some("0.4.1".to_string()),
                    new_version: "0.4.2".to_string(),
                    dependency_path: vec!["my-app".to_string(), "hyper-util".to_string()],
                    status_note: None,
                    decision: Decision::Pending,
                    files: vec![FileAudit {
                        path: "build.rs".to_string(),
                        is_new: true,
                        analyzer: AnalyzerKind::SynAst,
                        hunks: Vec::new(),
                        findings: vec![finding(Severity::Critical), finding(Severity::Warn)],
                    }],
                },
                PackageAudit {
                    name: "macro-magic".to_string(),
                    old_version: None,
                    new_version: "1.3.0".to_string(),
                    dependency_path: Vec::new(),
                    status_note: Some("proc-macro".to_string()),
                    decision: Decision::Pending,
                    files: vec![FileAudit {
                        path: "src/lib.rs".to_string(),
                        is_new: false,
                        analyzer: AnalyzerKind::SynAst,
                        hunks: Vec::new(),
                        findings: vec![finding(Severity::High)],
                    }],
                },
            ],
        };

        apply_report_score(&mut report);

        assert_eq!(report.risk_score, 97);
        assert_eq!(report.risk_band, RiskBand::High);
        assert!(report.has_critical());
    }
}
