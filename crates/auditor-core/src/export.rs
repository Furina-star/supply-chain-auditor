//! JSON and Markdown audit report exporters and file writers.

use std::fmt::Write;
use std::fs;
use std::path::Path;

use thiserror::Error;

use crate::model::{AnalyzerKind, AuditMode, AuditReport, Decision, RiskBand, Severity};

/// Errors returned while serializing or writing an exported report.
#[derive(Debug, Error)]
pub enum ExportError {
    #[error("Failed to serialize audit report as JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Failed to write exported audit report: {0}")]
    Io(#[from] std::io::Error),
}

/// Display label for an audit ecosystem mode.
const fn mode_label(mode: AuditMode) -> &'static str {
    match mode {
        AuditMode::Cargo => "Cargo",
        AuditMode::Aur => "AUR",
    }
}

/// Uppercase label for a risk band.
const fn risk_band_label(band: RiskBand) -> &'static str {
    match band {
        RiskBand::Clean => "CLEAN",
        RiskBand::Low => "LOW",
        RiskBand::Medium => "MEDIUM",
        RiskBand::High => "HIGH",
    }
}

/// Uppercase label for a package or report decision.
const fn decision_label(decision: Decision) -> &'static str {
    match decision {
        Decision::Pending => "PENDING",
        Decision::Approved => "APPROVED",
        Decision::Quarantined => "QUARANTINED",
        Decision::Aborted => "ABORTED",
    }
}

/// Uppercase label for a finding severity.
const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "INFO",
        Severity::Warn => "WARN",
        Severity::High => "HIGH",
        Severity::Critical => "CRITICAL",
    }
}

/// Uppercase tag for the analyzer that emitted a file or finding.
const fn analyzer_label(analyzer: AnalyzerKind) -> &'static str {
    match analyzer {
        AnalyzerKind::SynAst => "SYN AST",
        AnalyzerKind::TreeSitterBash => "TREE-SITTER-BASH",
        AnalyzerKind::Regex => "REGEX",
        AnalyzerKind::Metadata => "METADATA",
    }
}

/// Serializes an AuditReport as pretty-printed JSON.
pub fn export_report_json(report: &AuditReport) -> Result<String, ExportError> {
    let json = serde_json::to_string_pretty(report)?;
    Ok(json)
}

/// Renders an AuditReport as a deterministic Markdown log.
pub fn export_report_markdown(report: &AuditReport) -> String {
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut warn = 0usize;
    let mut info = 0usize;

    for finding in report.all_findings() {
        match finding.severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Warn => warn += 1,
            Severity::Info => info += 1,
        }
    }

    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "# Supply-Chain Audit Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Mode:** {}", mode_label(report.mode));
    let _ = writeln!(out, "- **Command:** `{}`", report.command);
    let _ = writeln!(
        out,
        "- **Dry Run:** {}",
        if report.dry_run { "yes" } else { "no" }
    );
    let _ = writeln!(
        out,
        "- **Risk Score:** {}/100 ({})",
        report.risk_score,
        risk_band_label(report.risk_band)
    );
    let _ = writeln!(out, "- **Decision:** {}", decision_label(report.decision));
    let _ = writeln!(
        out,
        "- **Summary:** {} packages, {crit} critical, {high} high, {warn} warn, {info} info",
        report.packages.len()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Packages");

    if report.packages.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "_No packages audited._");
        return out;
    }

    for pkg in &report.packages {
        let _ = write!(out, "\n### {} (", pkg.name);
        if let Some(old) = pkg.old_version.as_deref() {
            let _ = write!(out, "{old} -> ");
        }
        let _ = writeln!(
            out,
            "{}) — {}",
            pkg.new_version,
            decision_label(pkg.decision)
        );

        if let Some(note) = pkg.status_note.as_deref() {
            let _ = writeln!(out, "- **Status:** {note}");
        }
        if !pkg.dependency_path.is_empty() {
            let _ = write!(out, "- **Path:** via ");
            for (idx, segment) in pkg.dependency_path.iter().enumerate() {
                if idx > 0 {
                    let _ = write!(out, " -> ");
                }
                let _ = write!(out, "{segment}");
            }
            let _ = writeln!(out);
        }

        if pkg.files.is_empty() {
            let _ = writeln!(out, "- No inspected files.");
            continue;
        }

        for file in &pkg.files {
            let count = file.finding_count();
            let _ = write!(
                out,
                "- **{}** ({}",
                file.path,
                analyzer_label(file.analyzer)
            );
            if file.is_new {
                let _ = write!(out, ", NEW");
            }
            if count == 0 {
                let _ = writeln!(out, ") — clean");
            } else {
                let noun = if count == 1 { "flag" } else { "flags" };
                let _ = writeln!(out, ") — {count} {noun}");
            }

            for finding in &file.findings {
                let _ = write!(
                    out,
                    "  - [{} {}]",
                    finding.rule_id,
                    severity_label(finding.severity)
                );
                if let Some(line) = finding.line {
                    let _ = write!(out, " (line {line})");
                }
                // Collapse embedded newlines so each finding stays on one Markdown bullet line.
                let message = finding.message.replace(['\r', '\n'], " ");
                let _ = writeln!(out, " {message}");
            }
        }
    }

    out
}

/// Writes exported report text to path, creating parent directories if needed.
pub fn write_export_to_path(path: &Path, content: &str) -> Result<(), ExportError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    fs::write(path, content)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileAudit, Finding, PackageAudit};

    // Builds a sample report with mixed severities, version transition, and dep path.
    fn sample_report() -> AuditReport {
        AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo --dry-run".to_string(),
            dry_run: true,
            risk_score: 67,
            risk_band: RiskBand::Medium,
            decision: Decision::Pending,
            packages: vec![
                PackageAudit {
                    name: "fast-serde-ext".to_string(),
                    old_version: Some("0.4.1".to_string()),
                    new_version: "0.4.2".to_string(),
                    dependency_path: vec!["my-app".to_string(), "hyper-util".to_string()],
                    status_note: Some("build.rs".to_string()),
                    decision: Decision::Quarantined,
                    files: vec![FileAudit {
                        path: "build.rs".to_string(),
                        is_new: true,
                        analyzer: AnalyzerKind::SynAst,
                        hunks: Vec::new(),
                        findings: vec![
                            Finding {
                                rule_id: "R-RS02".to_string(),
                                severity: Severity::Critical,
                                analyzer: AnalyzerKind::SynAst,
                                line: Some(12),
                                message: "Outbound network call\nin build script".to_string(),
                            },
                            Finding {
                                rule_id: "R-RS04".to_string(),
                                severity: Severity::Warn,
                                analyzer: AnalyzerKind::SynAst,
                                line: None,
                                message: "Newly added build script".to_string(),
                            },
                        ],
                    }],
                },
                PackageAudit {
                    name: "clean-dep".to_string(),
                    old_version: None,
                    new_version: "1.0.0".to_string(),
                    dependency_path: Vec::new(),
                    status_note: None,
                    decision: Decision::Approved,
                    files: vec![FileAudit {
                        path: "Cargo.toml".to_string(),
                        is_new: false,
                        analyzer: AnalyzerKind::Metadata,
                        hunks: Vec::new(),
                        findings: Vec::new(),
                    }],
                },
            ],
        }
    }

    #[test]
    fn export_report_json_outputs_pretty_valid_json() {
        let report = sample_report();
        let json = export_report_json(&report).expect("report serializes to JSON");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("output is valid JSON");

        assert!(json.contains('\n'));
        assert_eq!(parsed["mode"], "cargo");
        assert_eq!(parsed["risk_score"], 67);
        assert_eq!(parsed["packages"][0]["name"], "fast-serde-ext");
        assert_eq!(
            parsed["packages"][0]["files"][0]["findings"][0]["rule_id"],
            "R-RS02"
        );
    }

    #[test]
    fn export_report_markdown_renders_summary_findings_and_flattens_newlines() {
        let report = sample_report();
        let md = export_report_markdown(&report);

        assert!(md.contains("# Supply-Chain Audit Report"));
        assert!(md.contains("- **Mode:** Cargo"));
        assert!(md.contains("- **Risk Score:** 67/100 (MEDIUM)"));
        assert!(md.contains("- **Summary:** 2 packages, 1 critical, 0 high, 1 warn, 0 info"));
        assert!(md.contains("### fast-serde-ext (0.4.1 -> 0.4.2) — QUARANTINED"));
        assert!(md.contains("- **Path:** via my-app -> hyper-util"));
        assert!(md.contains("- **build.rs** (SYN AST, NEW) — 2 flags"));
        assert!(
            md.contains("  - [R-RS02 CRITICAL] (line 12) Outbound network call in build script")
        );
        assert!(md.contains("  - [R-RS04 WARN] Newly added build script"));
        assert!(md.contains("### clean-dep (1.0.0) — APPROVED"));
        assert!(md.contains("- **Cargo.toml** (METADATA) — clean"));
    }

    #[test]
    fn export_report_markdown_handles_empty_report() {
        let empty = AuditReport {
            mode: AuditMode::Aur,
            command: "audit aur".to_string(),
            dry_run: false,
            risk_score: 0,
            risk_band: RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let md = export_report_markdown(&empty);

        assert!(md.contains("- **Mode:** AUR"));
        assert!(md.contains("- **Dry Run:** no"));
        assert!(md.contains("_No packages audited._"));
    }

    #[test]
    fn write_export_to_path_creates_parent_directories() {
        let dir = std::env::temp_dir().join(format!(
            "supply-chain-auditor-export-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("audit.md");

        write_export_to_path(&path, "# Report\n").expect("write creates nested dirs");
        let saved = fs::read_to_string(&path).expect("saved export reads back");
        assert_eq!(saved, "# Report\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
