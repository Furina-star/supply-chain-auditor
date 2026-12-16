//! Shared data contacts and core domain types for audit reports and findings.

use serde::{Deserialize, Serialize};

/// Targe ecosystem being audited.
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
    /// Return the right-aligned analyzer tag displayed in the diff pan header.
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
pub enum DifflineKind {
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
