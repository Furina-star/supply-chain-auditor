//! Integration tests for Matugen theme fallback and headless CI exit codes (0, 1, 2).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use auditor_core::model::{AuditMode, AuditReport, RiskBand};

// Path to the compiled supply-chain-auditor binary built by Cargo.
const BIN: &str = env!("CARGO_BIN_EXE_supply-chain-auditor");

// RAII temp dir that cleans itself up on drop even if a test panics.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supply-chain-auditor-cli-it-{}-{seq}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create CLI integration test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    // Isolated XDG config directory for supply-chain-auditor.
    fn app_config_dir(&self) -> PathBuf {
        self.0.join("xdg-config").join("supply-chain-auditor")
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Builds a Command for supply-chain-auditor with isolated XDG paths and no NO_COLOR.
fn isolated_cmd(temp: &TempDirGuard) -> Command {
    let xdg_config = temp.path().join("xdg-config");
    let xdg_data = temp.path().join("xdg-data");
    fs::create_dir_all(&xdg_config).expect("create isolated XDG config root");
    fs::create_dir_all(&xdg_data).expect("create isolated XDG data root");

    let mut cmd = Command::new(BIN);
    cmd.env("XDG_CONFIG_HOME", xdg_config)
        .env("XDG_DATA_HOME", xdg_data)
        .env_remove("NO_COLOR");
    cmd
}

// Writes a minimal zero-dependency Cargo package and matching Cargo.lock into root.
fn write_clean_cargo_project(root: &Path) -> PathBuf {
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).expect("create temp crate src dir");

    let manifest_path = root.join("Cargo.toml");
    fs::write(
        &manifest_path,
        "[package]\nname = \"clean-ci-fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write temp Cargo.toml");
    fs::write(src_dir.join("lib.rs"), "pub fn ok() {}\n").expect("write temp src/lib.rs");
    fs::write(
        root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"clean-ci-fixture\"\nversion = \"0.1.0\"\n",
    )
    .expect("write temp Cargo.lock");

    manifest_path
}

// Parses stdout from a headless --json invocation into an AuditReport.
fn parse_json_report(output: &Output) -> AuditReport {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "expected valid AuditReport JSON on stdout ({err}):\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn headless_clean_cargo_project_and_bare_invocation_exit_zero() {
    let temp = TempDirGuard::new("exit-zero");

    // Bare invocation prints CLI help and exits 0.
    let help_out = isolated_cmd(&temp).output().expect("run bare CLI");
    assert_eq!(help_out.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_text.contains("supply-chain-auditor"));
    assert!(help_text.contains("audit"));

    // Clean Cargo project with no external dependencies exits 0 and emits a CLEAN JSON report.
    let project_dir = temp.path().join("clean-app");
    let manifest_path = write_clean_cargo_project(&project_dir);

    let audit_out = isolated_cmd(&temp)
        .args(["audit", "cargo", "--manifest-path"])
        .arg(&manifest_path)
        .args(["--no-fetch", "--dry-run", "--json"])
        .output()
        .expect("run headless clean cargo audit");

    assert_eq!(
        audit_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    assert!(audit_out.stderr.is_empty());

    let report = parse_json_report(&audit_out);
    assert_eq!(report.mode, AuditMode::Cargo);
    assert!(report.dry_run);
    assert_eq!(report.risk_score, 0);
    assert_eq!(report.risk_band, RiskBand::Clean);
    assert!(report.packages.is_empty());
    assert!(!report.has_critical());
}

#[test]
fn headless_missing_manifest_exits_one_with_error_on_stderr() {
    let temp = TempDirGuard::new("exit-one");
    let missing = temp.path().join("does-not-exist").join("Cargo.toml");

    let output = isolated_cmd(&temp)
        .args(["audit", "cargo", "--manifest-path"])
        .arg(&missing)
        .args(["--no-fetch", "--json"])
        .output()
        .expect("run cargo audit with missing manifest");

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error:"),
        "expected formatted error on stderr, got:\n{stderr}"
    );
}

#[test]
fn headless_demo_cargo_and_aur_exit_two_with_critical_json_reports() {
    let temp = TempDirGuard::new("exit-two");

    let cargo_out = isolated_cmd(&temp)
        .args(["--demo", "cargo", "--dry-run", "--json"])
        .output()
        .expect("run cargo demo json");
    assert_eq!(cargo_out.status.code(), Some(2));
    assert!(cargo_out.stderr.is_empty());

    let cargo_report = parse_json_report(&cargo_out);
    assert_eq!(cargo_report.mode, AuditMode::Cargo);
    assert!(cargo_report.dry_run);
    assert_eq!(cargo_report.risk_score, 100);
    assert_eq!(cargo_report.risk_band, RiskBand::High);
    assert!(cargo_report.has_critical());

    let aur_out = isolated_cmd(&temp)
        .args(["--demo", "aur", "--dry-run", "--json"])
        .output()
        .expect("run aur demo json");
    assert_eq!(aur_out.status.code(), Some(2));
    assert!(aur_out.stderr.is_empty());

    let aur_report = parse_json_report(&aur_out);
    assert_eq!(aur_report.mode, AuditMode::Aur);
    assert!(aur_report.dry_run);
    assert!(aur_report.risk_score > 0);
    assert!(aur_report.has_critical());
}

#[test]
fn matugen_theme_missing_malformed_and_no_color_fall_back_silently() {
    let temp = TempDirGuard::new("theme-fallback");
    let app_cfg = temp.app_config_dir();
    fs::create_dir_all(&app_cfg).expect("create app config dir");

    // Missing `theme.toml` with `--theme matugen` falls back silently without stderr noise.
    let missing_out = isolated_cmd(&temp)
        .args(["--demo", "cargo", "--theme", "matugen", "--json"])
        .output()
        .expect("run with missing theme.toml");
    assert_eq!(missing_out.status.code(), Some(2));
    assert!(missing_out.stderr.is_empty());
    assert_eq!(parse_json_report(&missing_out).mode, AuditMode::Cargo);

    // Malformed `theme.toml` with `--theme matugen` and `--theme auto` falls back silently.
    fs::write(app_cfg.join("theme.toml"), "accent = [unclosed\n").expect("write broken theme.toml");
    for choice in ["matugen", "auto"] {
        let broken_out = isolated_cmd(&temp)
            .args(["--demo", "cargo", "--theme", choice, "--json"])
            .output()
            .expect("run with malformed theme.toml");
        assert_eq!(broken_out.status.code(), Some(2));
        assert!(broken_out.stderr.is_empty());
        assert_eq!(parse_json_report(&broken_out).mode, AuditMode::Cargo);
    }

    // Valid `config.toml` (`theme = "matugen"`) + partially invalid hex values in `theme.toml`.
    fs::write(app_cfg.join("config.toml"), "theme = \"matugen\"\n").expect("write config.toml");
    fs::write(
        app_cfg.join("theme.toml"),
        "transparent_bg = true\naccent = \"#A2D2DF\"\nborder = \"not-a-hex\"\n",
    )
    .expect("write partial theme.toml");
    let partial_out = isolated_cmd(&temp)
        .args(["--demo", "cargo", "--json"])
        .output()
        .expect("run with config.toml matugen theme");
    assert_eq!(partial_out.status.code(), Some(2));
    assert!(partial_out.stderr.is_empty());
    assert_eq!(parse_json_report(&partial_out).mode, AuditMode::Cargo);

    // `NO_COLOR=1` and `--no-color` cleanly short-circuit theme loading.
    let no_color_env = isolated_cmd(&temp)
        .env("NO_COLOR", "1")
        .args(["--demo", "cargo", "--theme", "matugen", "--json"])
        .output()
        .expect("run with NO_COLOR=1");
    assert_eq!(no_color_env.status.code(), Some(2));
    assert!(no_color_env.stderr.is_empty());

    let no_color_flag = isolated_cmd(&temp)
        .args([
            "--demo",
            "cargo",
            "--theme",
            "matugen",
            "--no-color",
            "--json",
        ])
        .output()
        .expect("run with --no-color");
    assert_eq!(no_color_flag.status.code(), Some(2));
    assert!(no_color_flag.stderr.is_empty());
}

// `directories::ProjectDirs` honors `XDG_CONFIG_HOME` directly on Linux.
#[cfg(target_os = "linux")]
#[test]
fn malformed_config_toml_warns_and_falls_back_to_defaults() {
    let temp = TempDirGuard::new("bad-config");
    let app_cfg = temp.app_config_dir();
    fs::create_dir_all(&app_cfg).expect("create app config dir");
    fs::write(app_cfg.join("config.toml"), "theme = \"nonexistent\"\n")
        .expect("write invalid config.toml");

    let output = isolated_cmd(&temp)
        .args(["--demo", "cargo", "--json"])
        .output()
        .expect("run with malformed config.toml");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning:") && stderr.contains("config.toml"),
        "expected config fallback warning on stderr, got:\n{stderr}"
    );
    assert_eq!(parse_json_report(&output).mode, AuditMode::Cargo);
}

// `directories::ProjectDirs` honors `XDG_CONFIG_HOME` directly on Linux.
#[cfg(target_os = "linux")]
#[test]
fn invalid_custom_rules_in_xdg_config_exits_one() {
    let temp = TempDirGuard::new("bad-rules");
    let app_cfg = temp.app_config_dir();
    fs::create_dir_all(&app_cfg).expect("create app config dir");
    fs::write(
        app_cfg.join("rules.toml"),
        "[[rule]]\nid = \"R-BAD\"\nseverity = \"critical\"\npattern = \"[unclosed\"\nmessage = \"broken\"\n",
    )
    .expect("write invalid rules.toml");

    let project_dir = temp.path().join("clean-app");
    let manifest_path = write_clean_cargo_project(&project_dir);

    let output = isolated_cmd(&temp)
        .args(["audit", "cargo", "--manifest-path"])
        .arg(&manifest_path)
        .args(["--no-fetch", "--json"])
        .output()
        .expect("run cargo audit with invalid rules.toml");

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error:") && stderr.contains("R-BAD"),
        "expected custom rule validation error on stderr, got:\n{stderr}"
    );
}
