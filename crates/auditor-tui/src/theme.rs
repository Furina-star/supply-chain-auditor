//! Default Ice Blue palette, Matugen theme.toml loader, and NO_COLOR fallback.

use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use ratatui::style::Color;
use serde::Deserialize;

use crate::cli::ThemeChoice;

/// Terminal color tokens shared across all TUI panes and badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub no_color: bool,
    // Color::Reset when transparent_bg is enabled.
    pub bg: Color,
    pub surface: Color,
    pub selection_bg: Color,
    pub border: Color,
    pub accent: Color,
    pub accent_dim: Color,
    pub fg: Color,
    pub fg_muted: Color,
    pub crit: Color,
    pub crit_bg: Color,
    pub warn: Color,
    pub warn_bg: Color,
    pub clean: Color,
    pub add_bg: Color,
}

impl Default for Theme {
    /// Built-in Ice Blue palette anchored around #A2D2DF.
    fn default() -> Self {
        Self {
            no_color: false,
            bg: Color::Reset,
            surface: Color::Reset,
            selection_bg: Color::Rgb(0x2C, 0x46, 0x58),
            border: Color::Rgb(0x52, 0x72, 0x84),
            accent: Color::Rgb(0xA2, 0xD2, 0xDF),
            accent_dim: Color::Rgb(0x7F, 0xB5, 0xC6),
            fg: Color::Rgb(0xEB, 0xF4, 0xF7),
            fg_muted: Color::Rgb(0x7C, 0x97, 0xA6),
            crit: Color::Rgb(0xE0, 0x7A, 0x7A),
            crit_bg: Color::Rgb(0x2B, 0x1B, 0x1E),
            warn: Color::Rgb(0xD9, 0xB6, 0x75),
            warn_bg: Color::Rgb(0x29, 0x23, 0x18),
            clean: Color::Rgb(0x7B, 0xC4, 0x9A),
            add_bg: Color::Rgb(0x17, 0x26, 0x20),
        }
    }
}

impl Theme {
    /// Colorless theme that resets every token to the terminal default.
    pub const fn monochrome() -> Self {
        Self {
            no_color: true,
            bg: Color::Reset,
            surface: Color::Reset,
            selection_bg: Color::Reset,
            border: Color::Reset,
            accent: Color::Reset,
            accent_dim: Color::Reset,
            fg: Color::Reset,
            fg_muted: Color::Reset,
            crit: Color::Reset,
            crit_bg: Color::Reset,
            warn: Color::Reset,
            warn_bg: Color::Reset,
            clean: Color::Reset,
            add_bg: Color::Reset,
        }
    }

    /// Resolves the active theme from CLI flags, NO_COLOR, and XDG Matugen config.
    pub fn load(choice: Option<ThemeChoice>, no_color: bool) -> Self {
        let path = default_theme_path();
        Self::load_from_path(choice, no_color, path.as_deref())
    }

    /// Same as load, but takes an explicit theme path for deterministic tests.
    pub fn load_from_path(
        choice: Option<ThemeChoice>,
        no_color: bool,
        theme_path: Option<&Path>,
    ) -> Self {
        if no_color {
            return Self::monochrome();
        }

        // Default to Auto so Matugen users get dynamic colors when theme.toml exists.
        let effective = choice.unwrap_or(ThemeChoice::Auto);
        if matches!(effective, ThemeChoice::Default) {
            return Self::default();
        }

        let Some(path) = theme_path else {
            return Self::default();
        };

        // Silently fall back to Ice Blue if the file is missing or unreadable.
        let Ok(contents) = fs::read_to_string(path) else {
            return Self::default();
        };

        Self::from_toml_str(&contents)
    }

    /// Parses a Matugen theme.toml onto the Ice Blue base, falling back silently on errors.
    pub fn from_toml_str(input: &str) -> Self {
        let Ok(raw) = toml::from_str::<ThemeFile>(input) else {
            return Self::default();
        };

        let mut theme = Self::default();

        // Chrome tokens are always overridable by matugen.
        apply_color(&mut theme.bg, raw.bg.as_deref());
        apply_color(&mut theme.surface, raw.surface.as_deref());
        apply_color(&mut theme.selection_bg, raw.selection_bg.as_deref());
        apply_color(&mut theme.border, raw.border.as_deref());
        apply_color(&mut theme.accent, raw.accent.as_deref());
        apply_color(&mut theme.accent_dim, raw.accent_dim.as_deref());
        apply_color(&mut theme.fg, raw.fg.as_deref());
        apply_color(&mut theme.fg_muted, raw.fg_muted.as_deref());

        // transparent_bg always takes precedence over any configured bg hex value.
        if raw.transparent_bg {
            theme.bg = Color::Reset;
            theme.surface = Color::Reset;
        }

        // Semantic alert colors stay locked unless explicitly opted in.
        if raw.harmonize_semantic {
            apply_color(&mut theme.crit, raw.crit.as_deref());
            apply_color(&mut theme.crit_bg, raw.crit_bg.as_deref());
            apply_color(&mut theme.warn, raw.warn.as_deref());
            apply_color(&mut theme.warn_bg, raw.warn_bg.as_deref());
            apply_color(&mut theme.clean, raw.clean.as_deref());
            apply_color(&mut theme.add_bg, raw.add_bg.as_deref());
        }

        theme
    }
}

// Deserialized layout of $XDG_CONFIG_HOME/supply-chain-auditor/theme.toml.
#[derive(Debug, Default, Deserialize)]
struct ThemeFile {
    #[serde(default)]
    transparent_bg: bool,
    // Opt-in to let Matugen override semantic alert colors (crit, warn, clean).
    #[serde(default)]
    harmonize_semantic: bool,
    bg: Option<String>,
    surface: Option<String>,
    selection_bg: Option<String>,
    border: Option<String>,
    accent: Option<String>,
    accent_dim: Option<String>,
    fg: Option<String>,
    fg_muted: Option<String>,
    crit: Option<String>,
    crit_bg: Option<String>,
    warn: Option<String>,
    warn_bg: Option<String>,
    clean: Option<String>,
    add_bg: Option<String>,
}

/// Standard XDG path to theme.toml, if the config directory can be resolved.
pub fn default_theme_path() -> Option<PathBuf> {
    ProjectDirs::from("", "", "supply-chain-auditor")
        .map(|dirs| dirs.config_dir().join("theme.toml"))
}

/// Overwrites target only when hex parses as a valid #RRGGBB color.
fn apply_color(target: &mut Color, hex: Option<&str>) {
    if let Some(color) = hex.and_then(parse_hex_color) {
        *target = color;
    }
}

/// Parses a 6-digit hex color (#RRGGBB or RRGGBB) into a Ratatui RGB color.
fn parse_hex_color(input: &str) -> Option<Color> {
    let trimmed = input.trim();
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);

    // Ensure ASCII before byte-slicing so malformed UTF-8 input can never panic.
    if hex.len() != 6 || !hex.is_ascii() {
        return None;
    }

    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;

    Some(Color::Rgb(r, g, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_theme_uses_ice_blue_accent() {
        let theme = Theme::default();
        assert!(!theme.no_color);
        assert_eq!(theme.accent, Color::Rgb(0xA2, 0xD2, 0xDF));
        assert_eq!(theme.selection_bg, Color::Rgb(0x2C, 0x46, 0x58));
        assert_eq!(theme.border, Color::Rgb(0x52, 0x72, 0x84));
        assert_eq!(theme.bg, Color::Reset);
        assert_eq!(theme.crit, Color::Rgb(0xE0, 0x7A, 0x7A));
    }

    #[test]
    fn no_color_overrides_theme_choice_with_monochrome() {
        let theme = Theme::load_from_path(Some(ThemeChoice::Matugen), true, None);
        assert_eq!(theme, Theme::monochrome());
        assert!(theme.no_color);
        assert_eq!(theme.accent, Color::Reset);
        assert_eq!(theme.crit, Color::Reset);
    }

    #[test]
    fn missing_theme_file_falls_back_silently_to_ice_blue() {
        let missing = Path::new("/nonexistent/supply-chain-auditor/theme.toml");
        let theme = Theme::load_from_path(Some(ThemeChoice::Matugen), false, Some(missing));
        assert_eq!(theme, Theme::default());
    }

    #[test]
    fn malformed_toml_falls_back_silently_to_ice_blue() {
        let broken = "accent = [unclosed";
        let theme = Theme::from_toml_str(broken);
        assert_eq!(theme, Theme::default());
    }

    #[test]
    fn matugen_overrides_chrome_while_keeping_semantic_colors_locked() {
        let toml_input = r##"
            accent = "#FFAA00"
            surface = "102030"
            crit = "#112233"
            border = "not-a-hex"
        "##;

        let theme = Theme::from_toml_str(toml_input);
        let default = Theme::default();

        assert_eq!(theme.accent, Color::Rgb(0xFF, 0xAA, 0x00));
        assert_eq!(theme.surface, Color::Rgb(0x10, 0x20, 0x30));
        // Invalid hex falls back cleanly to Ice Blue's border token.
        assert_eq!(theme.border, default.border);
        // Semantic crit stays locked because harmonize_semantic is false by default.
        assert_eq!(theme.crit, default.crit);
    }

    #[test]
    fn transparent_bg_and_harmonize_semantic_flags_are_respected() {
        let toml_input = r##"
            transparent_bg = true
            harmonize_semantic = true
            bg = "#123456"
            crit = "#EE4444"
            clean = "#44EE88"
        "##;

        let theme = Theme::from_toml_str(toml_input);

        assert_eq!(theme.bg, Color::Reset);
        assert_eq!(theme.crit, Color::Rgb(0xEE, 0x44, 0x44));
        assert_eq!(theme.clean, Color::Rgb(0x44, 0xEE, 0x88));
    }

    #[test]
    fn parse_hex_color_handles_unicode_and_bad_lengths_without_panicking() {
        assert_eq!(
            parse_hex_color("#a2d2df"),
            Some(Color::Rgb(0xA2, 0xD2, 0xDF))
        );
        assert_eq!(
            parse_hex_color("A2D2DF"),
            Some(Color::Rgb(0xA2, 0xD2, 0xDF))
        );
        assert_eq!(parse_hex_color("#123"), None);
        assert_eq!(parse_hex_color("💎💎"), None);
    }
}
