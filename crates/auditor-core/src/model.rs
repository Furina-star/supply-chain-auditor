//! Core domain types for audit reports, diffs, and findings.

use serde::{Deserialize, Serialize};

/// Ecosystem being audited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    Cargo,
    Aur,
}

/// Severity level for an individual finding.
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
pub enum DifflineKind {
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
