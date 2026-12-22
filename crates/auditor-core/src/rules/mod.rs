//! Static analysis rule modules for Cargo Rust sources and AUR shell scripts.

pub mod bash_ast;
pub mod cargo_ast;

use std::collections::HashSet;

use regex::Regex;

use crate::config::{ConfigError, CustomRule, RuleMode};
use crate::model::{AnalyzerKind, AuditMode, Finding, Severity};

/// Single custom regex rule paired with its compiled matcher.
#[derive(Debug, Clone)]
struct CompiledRule {
    id: String,
    severity: Severity,
    mode: RuleMode,
    regex: Regex,
    message: String,
}

/// Pre-compiled runner that applies user-defined rules.toml regexes across source lines.
#[derive(Debug, Default, Clone)]
pub struct CustomRuleRunner {
    rules: Vec<CompiledRule>,
}

impl CustomRuleRunner {
    /// Validates and compiles CustomRule entries into a reusable runner.
    pub fn compile(rules: &[CustomRule]) -> Result<Self, ConfigError> {
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(rules.len());
        let mut compiled = Vec::with_capacity(rules.len());

        for rule in rules {
            let trimmed_id = rule.id.trim();
            if trimmed_id.is_empty() {
                return Err(ConfigError::InvalidRule {
                    rule_id: "<empty>".to_string(),
                    reason: "rule id cannot be empty".to_string(),
                });
            }
            if !seen_ids.insert(trimmed_id) {
                return Err(ConfigError::InvalidRule {
                    rule_id: trimmed_id.to_string(),
                    reason: "duplicate rule id".to_string(),
                });
            }

            let trimmed_message = rule.message.trim();
            if trimmed_message.is_empty() {
                return Err(ConfigError::InvalidRule {
                    rule_id: trimmed_id.to_string(),
                    reason: "rule message cannot be empty".to_string(),
                });
            }

            if rule.pattern.trim().is_empty() {
                return Err(ConfigError::InvalidRule {
                    rule_id: trimmed_id.to_string(),
                    reason: "regex pattern cannot be empty".to_string(),
                });
            }

            let regex = Regex::new(&rule.pattern).map_err(|err| ConfigError::InvalidRule {
                rule_id: trimmed_id.to_string(),
                reason: format!("invalid regex pattern: {err}"),
            })?;

            compiled.push(CompiledRule {
                id: trimmed_id.to_string(),
                severity: rule.severity,
                mode: rule.mode,
                regex,
                message: trimmed_message.to_string(),
            });
        }
        Ok(Self { rules: compiled })
    }

    /// Compiles override_rules when provided, otherwise loads and compiles rules.toml.
    pub(crate) fn compile_or_load(
        override_rules: Option<&[CustomRule]>,
    ) -> Result<Self, ConfigError> {
        match override_rules {
            Some(rules) => Self::compile(rules),
            None => Self::compile(&crate::config::load_rules()?),
        }
    }

    /// Returns the number of compiled rules stored in this runner.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when no custom rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Matches all rules scoped to mode against source and returns 1-based findings.
    pub fn scan(&self, source: &str, mode: AuditMode) -> Vec<Finding> {
        if self.rules.is_empty() || source.is_empty() {
            return Vec::new();
        }

        // Pre-filter once per file so irrelevant ecosystem rules are skipped on every line.
        let active: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|rule| rule.mode.applies_to(mode))
            .collect();
        if active.is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for (idx, line) in source.lines().enumerate() {
            let line_no = idx.checked_add(1).and_then(|n| u32::try_from(n).ok());
            for rule in &active {
                // Emit at most one finding per rule per line to avoid duplicate callout cards.
                if rule.regex.is_match(line) {
                    findings.push(Finding {
                        rule_id: rule.id.clone(),
                        severity: rule.severity,
                        analyzer: AnalyzerKind::Regex,
                        line: line_no,
                        message: rule.message.clone(),
                    });
                }
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Builds a CustomRule fixture with minimal boilerplate.
    fn custom_rule(
        id: &str,
        severity: Severity,
        mode: RuleMode,
        pattern: &str,
        message: &str,
    ) -> CustomRule {
        CustomRule {
            id: id.to_string(),
            severity,
            mode,
            pattern: pattern.to_string(),
            message: message.to_string(),
        }
    }

    #[test]
    fn compile_rejects_invalid_and_duplicate_rules() {
        let duplicate = [
            custom_rule("R-DUP", Severity::Warn, RuleMode::All, "foo", "first"),
            custom_rule(" R-DUP ", Severity::High, RuleMode::All, "bar", "second"),
        ];
        assert!(matches!(
            CustomRuleRunner::compile(&duplicate),
            Err(ConfigError::InvalidRule { rule_id, .. }) if rule_id == "R-DUP"
        ));

        let bad_regex = [custom_rule(
            "R-BAD",
            Severity::Critical,
            RuleMode::Cargo,
            "[unclosed",
            "broken",
        )];
        assert!(matches!(
            CustomRuleRunner::compile(&bad_regex),
            Err(ConfigError::InvalidRule { rule_id, .. }) if rule_id == "R-BAD"
        ));
    }

    #[test]
    fn scan_filters_by_mode_and_reports_exact_one_based_lines() {
        let rules = [
            custom_rule(
                "R-ALL",
                Severity::High,
                RuleMode::All,
                r"SECRET_TOKEN",
                "Hardcoded token marker",
            ),
            custom_rule(
                "R-AUR",
                Severity::Warn,
                RuleMode::Aur,
                r"chmod\s+777",
                "World-writable permissions",
            ),
            custom_rule(
                "R-CARGO",
                Severity::Critical,
                RuleMode::Cargo,
                r"std::mem::transmute",
                "Unsafe transmute",
            ),
        ];
        let runner = CustomRuleRunner::compile(&rules).expect("rules compile cleanly");
        assert_eq!(runner.len(), 3);
        assert!(!runner.is_empty());

        let script = "pkgname=demo\r\nchmod 777 file\r\necho SECRET_TOKEN\r\n";
        let aur_findings = runner.scan(script, AuditMode::Aur);
        assert_eq!(aur_findings.len(), 2);

        assert_eq!(aur_findings[0].rule_id, "R-AUR");
        assert_eq!(aur_findings[0].severity, Severity::Warn);
        assert_eq!(aur_findings[0].analyzer, AnalyzerKind::Regex);
        assert_eq!(aur_findings[0].line, Some(2));

        assert_eq!(aur_findings[1].rule_id, "R-ALL");
        assert_eq!(aur_findings[1].severity, Severity::High);
        assert_eq!(aur_findings[1].line, Some(3));

        let cargo_findings = runner.scan(script, AuditMode::Cargo);
        assert_eq!(cargo_findings.len(), 1);
        assert_eq!(cargo_findings[0].rule_id, "R-ALL");
    }

    #[test]
    fn empty_runner_and_multiple_matches_on_same_line() {
        let empty = CustomRuleRunner::default();
        assert!(empty.is_empty());
        assert!(empty.scan("SECRET_TOKEN", AuditMode::Cargo).is_empty());

        let runner = CustomRuleRunner::compile(&[custom_rule(
            "R-ONCE",
            Severity::Warn,
            RuleMode::All,
            "TODO",
            "Marker present",
        )])
        .expect("rule compiles");

        let findings = runner.scan("TODO first TODO second\n", AuditMode::Aur);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(1));
    }
}
