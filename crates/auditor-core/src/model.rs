//! Shared data contracts and core domain types for audit reports and findings.

use serde::{Deserialize, Serialize};

/// Target ecosystem being audited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    /// Rust Cargo dependencies ('Cargo.lock', 'build.rs', 'proc-macro').
    Cargo,
    /// Arch User Repository packages ('PKGBUILD', '.install').
    Aur,
}

/// Severity level assigned to an individual static analysis finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    // Variant order runs lowest to highest so derived 'ORD' matches severity ranking.
    /// Informational note with zero risk weight.
    Info,
    /// Suspicious change worth reviewing, such as a maintainer change or new 'build.rs'.
    Warn,
    /// High-risk behavior, such as sensitive path reads or privileged install hooks.
    High,
    /// Severe risk, such as remote execution or network calls; block auto-approve.
    Critical,
}

impl Severity {
    /// Returns the uppercase badge label shown in callout cards and reports.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

/// Composite risk classification derived from a 0-100 score.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskBand {
    // Ordered lowest to highest to support direct threshold comparisons.
    /// Score of 0 with no weighted risk findings.
    #[default]
    Clean,
    /// Score between 1 and 29.
    Low,
    /// Score between 30 and 69.
    Medium,
    /// Score between 70 and 100.
    High,
}

impl RiskBand {
    /// Returns the uppercase label shown in the top risk summary pill.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// Static analyzer backend responsible for inspecting a file or producing a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzerKind {
    /// Rust syntax tree inspection via 'syn'.
    SynAst,
    /// Bash syntax tree inspection via 'tree-sitter-bash'.
    TreeSitterBash,
    /// Built-in or user-defined regular expression rule matcher.
    Regex,
    /// Package metadata check, such as maintainer or checksum changes.
    Metadata,
}

impl AnalyzerKind {
    /// Return the right-aligned analyzer tag displayed in the diff pane header.
    pub const fn header_tag(self) -> &'static str {
        match self {
            Self::SynAst => "SYN AST",
            Self::TreeSitterBash => "TREE-SITTER-BASH",
            Self::Regex => "REGEX",
            Self::Metadata => "METADATA",
        }
    }
}

/// Line change classification inside a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    /// Unchanged surrounding context line.
    Context,
    /// Newly added line ('+').
    Added,
    /// Remove line ('-').
    Removed,
}

/// Gatekeeper decision recorded for a package or overall audit session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Awaiting user review before allowing build or installation.
    #[default]
    Pending,
    /// Explicitly approved by the user to proceed,
    Approved,
    /// Aborted by the user, blocking execution with a non-zero exit code.
    Aborted,
    /// Added to the local quarantine list to skip future installation.
    Quarantined,
}

/// Single static analysis finding anchored to a rule and optional source line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule identifier (for example, 'R-RS02' or 'R-SH01').
    pub rule_id: String,
    /// Severity level determining badge color, risk weight, and blocking behaviour.
    pub severity: Severity,
    /// Analyzer backend that produced this finding.
    pub analyzer: AnalyzerKind,
    /// 1-based line number in the new file where the inline callout attaches.
    pub line: Option<u32>,
    /// Human-readable explanation rendered inside the inline callout box.
    pub message: String,
}

impl Finding {
    /// Returns 'true' when this finding disables one-key auto-approve.
    pub const fn blocks_auto_approve(&self) -> bool {
        matches!(self.severity, Severity::Critical)
    }
}

/// Single line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    /// 1-based line number in the previous version if present.
    pub old_line: Option<u32>,
    /// 1-based line number in the new version, if present.
    pub new_line: Option<u32>,
    /// Whether this line was added, removed, or unchanged context.
    pub kind: DiffLineKind,
    /// Raw source line text without the leading '+', '-', or space marker.
    pub content: String,
}

/// Contiguous unified diff block with a section header and lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    /// Unified hunk header (for example, '@@ -0,0 +1,12 @@' or a hook label).
    pub header: String,
    /// Ordered diff lines belonging to this hunk.
    pub lines: Vec<DiffLine>,
}

/// Audit result for a single inspected file within a package or crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAudit {
    /// Relative path inside the crate or AUR package (for example, 'build.rs' or 'PKGBUILD').
    pub path: String,
    /// 'true' when the file did not exist in the previous version.
    pub is_new: bool,
    /// Primary analyzer used to inspect this file.
    pub analyzer: AnalyzerKind,
    /// Unified diff hunks shown in the right-hand diff pane.
    pub hunks: Vec<DiffHunk>,
    /// All static analysis findings discovered in this file.
    pub findings: Vec<Finding>,
}

impl FileAudit {
    /// Returns the total number of findings attached to this file.
    pub fn finding_count(&self) -> usize {
        self.findings.len()
    }

    /// Returns the highest severity present in this file, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }
}

/// Audit result for a single Cargo crate or AUR package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageAudit {
    /// Package or crate name (for example, 'fast-serde-ext' or 'fast-aur-helper').
    pub name: String,
    /// Previously installed or locked version, if this is an upgrade.
    pub old_version: Option<String>,
    /// Target version being audited.
    pub new_version: String,
    /// Transitive dependency chain in Cargo mode (for example, '["my-app", "hyper-util"]').
    pub dependency_path: Vec<String>,
    /// Optional short metadata label shown in the tree pane (for example, `proc-macro` or `cached`).
    pub status_note: Option<String>,
    /// Gatekeeper decision recorded for this package.
    pub decision: Decision,
    /// Inspected files belonging to this package.
    pub files: Vec<FileAudit>,
}

impl PackageAudit {
    /// Iterates over every finding across all files in this package without allocating.
    pub fn all_findings(&self) -> impl Iterator<Item = &Finding> {
        self.files.iter().flat_map(|file| file.findings.iter())
    }

    /// Returns the total number of findings across all files in this package.
    pub fn finding_count(&self) -> usize {
        self.files.iter().map(FileAudit::finding_count).sum()
    }

    /// Returns the highest severity across all files in this package, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.files.iter().filter_map(FileAudit::max_severity).max()
    }
}

/// Complete audit session output shared between the headless engine and the TUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Ecosystem mode audited during this run.
    pub mode: AuditMode,
    /// Display string of the invoked subcommand shown in the top status pill.
    pub command: String,
    /// Whether gatekeeper actions run in non-executing dry-run mode.
    pub dry_run: bool,
    /// Composite 0-100 risk score computed by the scoring engine.
    pub risk_score: u8,
    /// Risk band derived from 'risk_score'.
    pub risk_band: RiskBand,
    /// Overall session gatekeeper decision.
    pub decision: Decision,
    /// Packages or crates inspected during this audit.
    pub packages: Vec<PackageAudit>,
}

impl AuditReport {
    /// Iterates over every finding across all audited packages without allocating.
    pub fn all_findings(&self) -> impl Iterator<Item = &Finding> {
        self.packages.iter().flat_map(PackageAudit::all_findings)
    }

    /// Returns 'true' if any finding in the report is 'Severity::Critical'.
    pub fn has_critical(&self) -> bool {
        self.all_findings().any(Finding::blocks_auto_approve)
    }
}
