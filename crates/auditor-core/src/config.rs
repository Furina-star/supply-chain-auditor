//! User configuration types and XDG config.toml loader.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use directories::ProjectDirs;
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{AuditMode, Severity};

// Application name used to resolve XDG configuration directories.
const APP_NAME: &str = "supply-chain-auditor";

// Filename for user preferences inside the config directory.
const CONFIG_FILE_NAME: &str = "config.toml";

// Filename for user-defined regex rules inside the config directory.
const RULES_FILE_NAME: &str = "rules.toml";

// Filename for persisted quarantined package names inside the data directory.
const QUARANTINE_FILE_NAME: &str = "quarantine.toml";

/// Errors returned while reading or parsing config.toml, rules.toml, or quarantine.toml.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to parse config.toml: {0}")]
    Parse(#[from] toml::de::Error),

    #[error("Failed to parse rules.toml: {0}")]
    RulesParse(toml::de::Error),

    #[error("Invalid custom rule '{rule_id}': {reason}")]
    InvalidRule { rule_id: String, reason: String },

    #[error("Failed to parse quarantine.toml: {0}")]
    QuarantineParse(toml::de::Error),

    #[error("Failed to serialize quarantine.toml: {0}")]
    QuarantineSerialize(String),
}

/// Color theme preference configured in config.toml.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeSetting {
    #[default]
    Default,
    Matugen,
    Auto,
}

/// Preferred AUR helper for approved actions (Auto tries paru, yay, then makepkg).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AurHelper {
    #[default]
    Auto,
    Paru,
    Yay,
    Makepkg,
}

/// Top-level user settings stored in $XDG_CONFIG_HOME/supply-chain-auditor/config.toml.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub theme: ThemeSetting,
    pub aur_helper: AurHelper,
}

/// Ecosystem scope selecting which audit mode a custom rule applies to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    #[default]
    All,
    Cargo,
    Aur,
}

impl RuleMode {
    /// True when a rule with this scope runs for mode.
    pub const fn applies_to(self, mode: AuditMode) -> bool {
        match self {
            Self::All => true,
            Self::Cargo => matches!(mode, AuditMode::Cargo),
            Self::Aur => matches!(mode, AuditMode::Aur),
        }
    }
}

/// User-defined regex rule loaded from rules.toml.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub severity: Severity,
    #[serde(default)]
    pub mode: RuleMode,
    pub pattern: String,
    pub message: String,
}

// Internal wrapper for [[rule]] entries in rules.toml.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RulesFile {
    rule: Vec<CustomRule>,
}

/// Persistent per-ecosystem blocklist stored in $XDG_DATA_HOME/supply-chain-auditor/quarantine.toml.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineList {
    pub cargo: BTreeSet<String>,
    pub aur: BTreeSet<String>,
}

impl QuarantineList {
    /// Shared reference to the package set for mode.
    fn bucket(&self, mode: AuditMode) -> &BTreeSet<String> {
        match mode {
            AuditMode::Cargo => &self.cargo,
            AuditMode::Aur => &self.aur,
        }
    }

    /// Mutable reference to the package set for mode.
    fn bucket_mut(&mut self, mode: AuditMode) -> &mut BTreeSet<String> {
        match mode {
            AuditMode::Cargo => &mut self.cargo,
            AuditMode::Aur => &mut self.aur,
        }
    }

    /// Adds package for mode, returning true if newly inserted.
    pub fn add(&mut self, mode: AuditMode, package: &str) -> bool {
        let trimmed = package.trim();
        if trimmed.is_empty() {
            return false;
        }
        let set = self.bucket_mut(mode);
        // Avoid allocating when the package is already quarantined.
        if set.contains(trimmed) {
            return false;
        }
        set.insert(trimmed.to_string())
    }

    /// Removes package for mode, returning true if present.
    pub fn remove(&mut self, mode: AuditMode, package: &str) -> bool {
        let trimmed = package.trim();
        self.bucket_mut(mode).remove(trimmed)
    }

    /// True when package is quarantined under mode.
    pub fn is_quarantined(&self, mode: AuditMode, package: &str) -> bool {
        let trimmed = package.trim();
        !trimmed.is_empty() && self.bucket(mode).contains(trimmed)
    }

    /// Total number of quarantined entries across both ecosystems.
    pub fn len(&self) -> usize {
        self.cargo.len() + self.aur.len()
    }

    /// True when no Cargo or AUR packages are quarantined.
    pub fn is_empty(&self) -> bool {
        self.cargo.is_empty() && self.aur.is_empty()
    }
}

/// Resolves $XDG_CONFIG_HOME/supply-chain-auditor (or the OS equivalent).
pub fn default_config_dir() -> Option<PathBuf> {
    let dirs = ProjectDirs::from("", "", APP_NAME)?;
    Some(dirs.config_dir().to_path_buf())
}

/// Default full path to config.toml.
pub fn default_config_path() -> Option<PathBuf> {
    Some(default_config_dir()?.join(CONFIG_FILE_NAME))
}

/// Parses raw config.toml text into an AppConfig, defaulting omitted fields.
pub fn parse_config(raw: &str) -> Result<AppConfig, ConfigError> {
    let config = toml::from_str(raw)?;
    Ok(config)
}

/// Loads config.toml from path, returning defaults when the file is missing.
pub fn load_config_from_path(path: &Path) -> Result<AppConfig, ConfigError> {
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        // A missing config file simply means the user has not customized settings yet.
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(AppConfig::default()),
        Err(err) => return Err(ConfigError::Io(err)),
    };

    parse_config(&raw)
}

/// Loads config.toml from the default XDG path, falling back to defaults when absent.
pub fn load_config() -> Result<AppConfig, ConfigError> {
    let Some(path) = default_config_path() else {
        return Ok(AppConfig::default());
    };
    load_config_from_path(&path)
}

/// Default full path to rules.toml.
pub fn default_rules_path() -> Option<PathBuf> {
    Some(default_config_dir()?.join(RULES_FILE_NAME))
}

/// Validates that every custom rule has unique non-empty metadata and a compilable regex.
pub fn validate_rules(rules: &[CustomRule]) -> Result<(), ConfigError> {
    // Borrow trimmed IDs directly from 'rules' so duplicate detection avoids heap copies.
    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(rules.len());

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
        if rule.message.trim().is_empty() {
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
        if let Err(err) = Regex::new(&rule.pattern) {
            return Err(ConfigError::InvalidRule {
                rule_id: trimmed_id.to_string(),
                reason: format!("invalid regex pattern: {err}"),
            });
        }
    }

    Ok(())
}

/// Parses and validates raw rules.toml text into custom rules.
pub fn parse_rules(raw: &str) -> Result<Vec<CustomRule>, ConfigError> {
    let file: RulesFile = toml::from_str(raw).map_err(ConfigError::RulesParse)?;
    validate_rules(&file.rule)?;
    Ok(file.rule)
}

/// Loads and validates rules.toml from path, returning empty when missing.
pub fn load_rules_from_path(path: &Path) -> Result<Vec<CustomRule>, ConfigError> {
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        // A missing rules file means no custom rules have been defined yet.
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(ConfigError::Io(err)),
    };

    parse_rules(&raw)
}

/// Loads and validates rules.toml from the default XDG path, returning empty when absent.
pub fn load_rules() -> Result<Vec<CustomRule>, ConfigError> {
    let Some(path) = default_rules_path() else {
        return Ok(Vec::new());
    };
    load_rules_from_path(&path)
}

/// Resolves $XDG_DATA_HOME/supply-chain-auditor (or the OS equivalent).
pub fn default_data_dir() -> Option<PathBuf> {
    let dirs = ProjectDirs::from("", "", APP_NAME)?;
    Some(dirs.data_dir().to_path_buf())
}

/// Default full path to quarantine.toml.
pub fn default_quarantine_path() -> Option<PathBuf> {
    Some(default_data_dir()?.join(QUARANTINE_FILE_NAME))
}

/// Parses raw quarantine.toml text into a QuarantineList, defaulting omitted sections.
pub fn parse_quarantine(raw: &str) -> Result<QuarantineList, ConfigError> {
    let list = toml::from_str(raw).map_err(ConfigError::QuarantineParse)?;
    Ok(list)
}

/// Loads quarantine.toml from path, returning an empty list if missing.
pub fn load_quarantine_from_path(path: &Path) -> Result<QuarantineList, ConfigError> {
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        // A missing file simply means no packages have been quarantined yet.
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(QuarantineList::default()),
        Err(err) => return Err(ConfigError::Io(err)),
    };

    parse_quarantine(&raw)
}

/// Loads quarantine.toml from the default XDG data path, returning empty when absent.
pub fn load_quarantine() -> Result<QuarantineList, ConfigError> {
    let Some(path) = default_quarantine_path() else {
        return Ok(QuarantineList::default());
    };
    load_quarantine_from_path(&path)
}

/// Writes content to path via a sibling temp file and atomic rename.
pub(crate) fn write_file_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let pid = std::process::id();
    let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Writes list as pretty TOML to path, creating parent directories if needed.
pub fn save_quarantine_to_path(path: &Path, list: &QuarantineList) -> Result<(), ConfigError> {
    let rendered = toml::to_string_pretty(list)
        .map_err(|err| ConfigError::QuarantineSerialize(err.to_string()))?;
    write_file_atomic(path, rendered.as_bytes())?;
    Ok(())
}

/// Persists list to the default XDG data path for quarantine.toml.
pub fn save_quarantine(list: &QuarantineList) -> Result<(), ConfigError> {
    let path = default_quarantine_path().ok_or_else(|| {
        ConfigError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            "could not resolve XDG data directory for quarantine.toml",
        ))
    })?;
    save_quarantine_to_path(&path, list)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Creates a unique temp file path for a config loader test.
    fn temp_config_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "supply-chain-auditor-config-test-{}-{label}.toml",
            std::process::id()
        ))
    }

    #[test]
    fn parse_config_defaults_empty_and_partial_toml() {
        let empty = parse_config("").expect("empty config parses cleanly");
        assert_eq!(empty, AppConfig::default());

        let partial = parse_config("theme = \"matugen\"\n").expect("partial config parses");
        assert_eq!(partial.theme, ThemeSetting::Matugen);
        assert_eq!(partial.aur_helper, AurHelper::Auto);
    }

    #[test]
    fn parse_config_reads_full_settings_and_rejects_invalid_values() {
        let full = parse_config("theme = \"auto\"\naur_helper = \"paru\"\n")
            .expect("valid full config parses");
        assert_eq!(full.theme, ThemeSetting::Auto);
        assert_eq!(full.aur_helper, AurHelper::Paru);

        let invalid = parse_config("aur_helper = \"unknown\"\n");
        assert!(matches!(invalid, Err(ConfigError::Parse(_))));
    }

    #[test]
    fn load_config_from_path_handles_missing_and_existing_files() {
        let path = temp_config_path("roundtrip");
        let _ = fs::remove_file(&path);

        let missing = load_config_from_path(&path).expect("missing file falls back to defaults");
        assert_eq!(missing, AppConfig::default());

        fs::write(&path, "theme = \"matugen\"\naur_helper = \"yay\"\n").expect("write temp config");
        let loaded = load_config_from_path(&path).expect("existing file loads");
        assert_eq!(loaded.theme, ThemeSetting::Matugen);
        assert_eq!(loaded.aur_helper, AurHelper::Yay);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn parse_rules_reads_valid_rules_and_defaults_mode_to_all() {
        let empty = parse_rules("").expect("empty rules.toml parses cleanly");
        assert!(empty.is_empty());

        let raw = r#"
[[rule]]
id = "R-USER01"
severity = "high"
pattern = "TODO_BACKDOOR"
message = "Suspicious marker found"

[[rule]]
id = "R-USER02"
severity = "warn"
mode = "aur"
pattern = 'chmod\s+777'
message = "World-writable permissions"
"#;

        let rules = parse_rules(raw).expect("valid rules parse and validate");
        assert_eq!(rules.len(), 2);

        assert_eq!(rules[0].id, "R-USER01");
        assert_eq!(rules[0].severity, Severity::High);
        assert_eq!(rules[0].mode, RuleMode::All);
        assert!(rules[0].mode.applies_to(AuditMode::Cargo));
        assert!(rules[0].mode.applies_to(AuditMode::Aur));

        assert_eq!(rules[1].id, "R-USER02");
        assert_eq!(rules[1].severity, Severity::Warn);
        assert_eq!(rules[1].mode, RuleMode::Aur);
        assert!(!rules[1].mode.applies_to(AuditMode::Cargo));
        assert!(rules[1].mode.applies_to(AuditMode::Aur));
    }

    #[test]
    fn parse_rules_rejects_empty_fields_duplicates_and_bad_regex() {
        let empty_id = r#"
[[rule]]
id = "   "
severity = "warn"
pattern = "abc"
message = "msg"
"#;
        assert!(matches!(
            parse_rules(empty_id),
            Err(ConfigError::InvalidRule { .. })
        ));

        let duplicate = r#"
[[rule]]
id = "R-DUP"
severity = "warn"
pattern = "foo"
message = "first"

[[rule]]
id = "R-DUP"
severity = "high"
pattern = "bar"
message = "second"
"#;
        assert!(matches!(
            parse_rules(duplicate),
            Err(ConfigError::InvalidRule { rule_id, .. }) if rule_id == "R-DUP"
        ));

        let bad_regex = r#"
[[rule]]
id = "R-BAD-RE"
severity = "critical"
pattern = "[unclosed"
message = "broken pattern"
"#;
        assert!(matches!(
            parse_rules(bad_regex),
            Err(ConfigError::InvalidRule { rule_id, .. }) if rule_id == "R-BAD-RE"
        ));

        let blank_message = r#"
[[rule]]
id = "R-NO-MSG"
severity = "info"
pattern = "abc"
message = ""
"#;
        assert!(matches!(
            parse_rules(blank_message),
            Err(ConfigError::InvalidRule { rule_id, .. }) if rule_id == "R-NO-MSG"
        ));
    }

    #[test]
    fn parse_rules_rejects_invalid_severity_and_mode() {
        let bad_severity = r#"
[[rule]]
id = "R-SEV"
severity = "extreme"
pattern = "abc"
message = "bad severity"
"#;
        assert!(matches!(
            parse_rules(bad_severity),
            Err(ConfigError::RulesParse(_))
        ));

        let bad_mode = r#"
[[rule]]
id = "R-MODE"
severity = "warn"
mode = "pip"
pattern = "abc"
message = "bad mode"
"#;
        assert!(matches!(
            parse_rules(bad_mode),
            Err(ConfigError::RulesParse(_))
        ));
    }

    #[test]
    fn load_rules_from_path_handles_missing_and_existing_files() {
        let path = temp_config_path("rules-roundtrip");
        let _ = fs::remove_file(&path);

        let missing = load_rules_from_path(&path).expect("missing rules file returns empty");
        assert!(missing.is_empty());

        let raw = r#"
[[rule]]
id = "R-USER03"
severity = "critical"
mode = "cargo"
pattern = 'std::mem::transmute'
message = "Unsafe transmute detected"
"#;
        fs::write(&path, raw).expect("write temp rules file");

        let loaded = load_rules_from_path(&path).expect("existing rules file loads");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "R-USER03");
        assert_eq!(loaded[0].mode, RuleMode::Cargo);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn quarantine_list_add_remove_lookup_and_mode_isolation() {
        let mut list = QuarantineList::default();
        assert!(list.is_empty());
        assert_eq!(list.len(), 0);

        // Blank entries are ignored; duplicate adds return false.
        assert!(!list.add(AuditMode::Cargo, "   "));
        assert!(list.add(AuditMode::Cargo, " fast-serde-ext "));
        assert!(!list.add(AuditMode::Cargo, "fast-serde-ext"));
        assert!(list.add(AuditMode::Aur, "sketchy-tool"));

        assert_eq!(list.len(), 2);
        assert!(!list.is_empty());
        assert!(list.is_quarantined(AuditMode::Cargo, "fast-serde-ext"));
        assert!(!list.is_quarantined(AuditMode::Aur, "fast-serde-ext"));
        assert!(list.is_quarantined(AuditMode::Aur, " sketchy-tool "));

        assert!(list.remove(AuditMode::Cargo, "fast-serde-ext"));
        assert!(!list.remove(AuditMode::Cargo, "fast-serde-ext"));
        assert!(!list.is_quarantined(AuditMode::Cargo, "fast-serde-ext"));
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn parse_quarantine_defaults_missing_sections_and_rejects_bad_toml() {
        let empty = parse_quarantine("").expect("empty quarantine.toml parses cleanly");
        assert!(empty.is_empty());

        let partial = parse_quarantine("aur = [\"yay-bin\", \"bad-pkg\"]\n")
            .expect("partial quarantine.toml parses");
        assert!(partial.cargo.is_empty());
        assert!(partial.is_quarantined(AuditMode::Aur, "bad-pkg"));

        let broken = parse_quarantine("cargo = [unclosed");
        assert!(matches!(broken, Err(ConfigError::QuarantineParse(_))));
    }

    #[test]
    fn load_and_save_quarantine_from_path_creates_parent_and_round_trips() {
        let dir = std::env::temp_dir().join(format!(
            "supply-chain-auditor-quarantine-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("quarantine.toml");

        let missing = load_quarantine_from_path(&path).expect("missing file returns empty list");
        assert!(missing.is_empty());

        let mut list = QuarantineList::default();
        list.add(AuditMode::Cargo, "evil-build");
        list.add(AuditMode::Aur, "bad-pkg-git");

        save_quarantine_to_path(&path, &list).expect("save creates parent dir and writes file");
        let loaded = load_quarantine_from_path(&path).expect("saved file loads back");
        assert_eq!(loaded, list);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_quarantine_to_path_overwrites_atomically_without_leaving_temp_files() {
        let dir = std::env::temp_dir().join(format!(
            "supply-chain-auditor-atomic-q-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("quarantine.toml");

        let mut list1 = QuarantineList::default();
        list1.add(AuditMode::Cargo, "first-crate");
        save_quarantine_to_path(&path, &list1).expect("initial atomic save succeeds");

        let mut list2 = QuarantineList::default();
        list2.add(AuditMode::Aur, "second-pkg");
        save_quarantine_to_path(&path, &list2).expect("overwrite atomic save succeeds");
        assert_eq!(load_quarantine_from_path(&path).unwrap(), list2);

        let blocking_dir = dir.join("blocking");
        fs::create_dir_all(&blocking_dir).expect("create blocking dir");
        assert!(matches!(
            save_quarantine_to_path(&blocking_dir, &list2),
            Err(ConfigError::Io(_))
        ));

        let leftover_tmp = fs::read_dir(&dir)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp."));
        assert!(!leftover_tmp, "unexpected leftover temp file");

        let _ = fs::remove_dir_all(&dir);
    }
}
