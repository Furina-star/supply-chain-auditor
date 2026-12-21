//! User configuration types and XDG config.toml loader.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use thiserror::Error;

// Application name used to resolve XDG configuration directories.
const APP_NAME: &str = "supply-chain-auditor";

// Filename for user preferences inside the config directory.
const CONFIG_FILE_NAME: &str = "config.toml";

/// Errors returned while reading or parsing config.toml.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to parse config.toml: {0}")]
    Parse(#[from] toml::de::Error),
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
}
