//! Core domain types for audit reports, diffs, and findings.

use serde::{Deserialize, Serialize};

/// Ecosystem being audited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    Cargo,
    Aur,
}

impl AuditMode {
    /// Display label for this ecosystem mode.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cargo => "Cargo",
            Self::Aur => "AUR",
        }
    }
}

/// Severity level assigned to an individual static analysis finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    // Ordered lowest to highest so derived Ord matches severity ranking.
    Info,
    Warn,
    High,
    Critical,
}

impl Severity {
    /// Uppercase badge text shown in callout cards and reports.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

/// Overall risk band derived from a 0-100 score.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskBand {
    // Ordered lowest to highest so threshold comparisons work directly.
    #[default]
    Clean,
    Low,
    Medium,
    High,
}

impl RiskBand {
    /// Uppercase label shown in the top risk summary pill.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// Static analyzer backend that inspected a file or produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzerKind {
    SynAst,
    TreeSitterBash,
    Regex,
    Metadata,
}

impl AnalyzerKind {
    /// Right-aligned analyzer tag shown in the diff pane header.
    pub const fn header_tag(self) -> &'static str {
        match self {
            Self::SynAst => "SYN AST",
            Self::TreeSitterBash => "TREE-SITTER-BASH",
            Self::Regex => "REGEX",
            Self::Metadata => "METADATA",
        }
    }
}

/// Line change kind inside a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Added,
    Removed,
}

/// Gatekeeper decision recorded for a package or whole audit session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    #[default]
    Pending,
    Approved,
    Aborted,
    Quarantined,
}

impl Decision {
    /// Uppercase display label for this gatekeeper decision.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Approved => "APPROVED",
            Self::Quarantined => "QUARANTINED",
            Self::Aborted => "ABORTED",
        }
    }
}

/// Single static analysis finding anchored to a rule and optional source line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub analyzer: AnalyzerKind,
    // 1-based line number in the new file where the inline callout attaches.
    pub line: Option<u32>,
    pub message: String,
}

impl Finding {
    /// Whether this finding disables one-key auto-approve.
    pub const fn blocks_auto_approve(&self) -> bool {
        matches!(self.severity, Severity::Critical)
    }
}

/// Single line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    // 1-based line numbers in the old and new file revisions.
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub kind: DiffLineKind,
    // Raw text without the leading '+', '-', or space diff marker.
    pub content: String,
}

/// Contiguous unified diff block with its header and lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub header: String,
    pub lines: Vec<DiffLine>,
}

/// Audit result for one inspected file inside a crate or AUR package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAudit {
    pub path: String,
    pub is_new: bool,
    pub analyzer: AnalyzerKind,
    pub hunks: Vec<DiffHunk>,
    pub findings: Vec<Finding>,
}

impl FileAudit {
    /// Number of findings attached to this file.
    pub fn finding_count(&self) -> usize {
        self.findings.len()
    }

    /// Highest severity present in this file, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }
}

/// Audit result for one Cargo crate or AUR package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageAudit {
    pub name: String,
    pub old_version: Option<String>,
    pub new_version: String,
    pub dependency_path: Vec<String>,
    pub status_note: Option<String>,
    pub decision: Decision,
    pub files: Vec<FileAudit>,
}

impl PackageAudit {
    /// Walks every finding across this package's files without allocating.
    pub fn all_findings(&self) -> impl Iterator<Item = &Finding> {
        self.files.iter().flat_map(|file| file.findings.iter())
    }

    /// Total number of findings across this package's files.
    pub fn finding_count(&self) -> usize {
        self.files.iter().map(FileAudit::finding_count).sum()
    }

    /// Highest severity across this package's files, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.files.iter().filter_map(FileAudit::max_severity).max()
    }
}

/// Full audit session output shared between headless engines and the TUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub mode: AuditMode,
    pub command: String,
    pub dry_run: bool,
    pub risk_score: u8,
    pub risk_band: RiskBand,
    pub decision: Decision,
    pub packages: Vec<PackageAudit>,
}

impl AuditReport {
    /// Walks every finding across all audited packages without allocating.
    pub fn all_findings(&self) -> impl Iterator<Item = &Finding> {
        self.packages.iter().flat_map(PackageAudit::all_findings)
    }

    /// True if any finding in the report is critical.
    pub fn has_critical(&self) -> bool {
        self.all_findings().any(Finding::blocks_auto_approve)
    }
}
