//! Integration tests for Cargo and AUR audit pipelines against malicious fixtures and custom rules.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use auditor_core::config::{ConfigError, RuleMode, load_rules_from_path};
use auditor_core::diff::findings_for_line;
use auditor_core::engines::aur::{
    AurFetchedFiles, AurInstallScript, AurPackageInfo, AurTarget, CachedAurRevision,
    audit_aur_package, extract_install_script_name, load_cached_revision, save_cached_revision,
};
use auditor_core::engines::cargo::{
    CrateDelta, CrateGraphInfo, audit_crate_files, extract_crate_files,
};
use auditor_core::export::{export_report_json, export_report_markdown};
use auditor_core::model::{
    AnalyzerKind, AuditMode, AuditReport, Decision, FileAudit, RiskBand, Severity,
};
use auditor_core::rules::CustomRuleRunner;
use auditor_core::scoring::{
    MAX_RISK_SCORE, apply_report_score, can_auto_approve, sort_packages_by_risk,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, Header};

// RAII temp dir that deletes itself on drop even if a test panics.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supply-chain-auditor-core-it-{}-{seq}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create integration test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Resolves a fixture path inside crates/auditor-core/tests/fixtures/.
fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

// Reads a UTF-8 fixture file from crates/auditor-core/tests/fixtures/.
fn read_fixture(name: &str) -> String {
    let path = fixture_path(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

// Loads and compiles the shared integration test rules.toml fixture.
fn load_fixture_runner() -> CustomRuleRunner {
    let rules =
        load_rules_from_path(&fixture_path("rules.toml")).expect("rules.toml fixture loads");
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].mode, RuleMode::All);
    assert_eq!(rules[1].mode, RuleMode::Cargo);
    assert_eq!(rules[2].mode, RuleMode::Aur);
    CustomRuleRunner::compile(&rules).expect("rules.toml fixture compiles")
}

// Writes a real .crate (.tar.gz) archive containing entries to dest.
fn write_crate_archive(dest: &Path, entries: &[(&str, &str)]) {
    let file = fs::File::create(dest).expect("create temp .crate archive");
    let encoder = GzEncoder::new(file, Compression::fast());
    let mut builder = Builder::new(encoder);

    for (path, content) in entries {
        let bytes = content.as_bytes();
        let mut header = Header::new_gnu();
        header.set_size(u64::try_from(bytes.len()).expect("fixture length fits u64"));
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, bytes)
            .expect("append tar entry");
    }

    let encoder = builder.into_inner().expect("finish tar stream");
    encoder.finish().expect("finish gzip stream");
}

// Asserts that every line-anchored finding in file appears inside at least one hunk.
fn assert_all_findings_anchored_in_hunks(file: &FileAudit) {
    for finding in &file.findings {
        let Some(target_line) = finding.line else {
            continue;
        };
        let covered = file
            .hunks
            .iter()
            .flat_map(|hunk| hunk.lines.iter())
            .any(|line| {
                line.new_line == Some(target_line)
                    && findings_for_line(&file.findings, line.new_line)
                        .any(|hit| hit.rule_id == finding.rule_id)
            });
        assert!(
            covered,
            "finding {} at line {target_line} in {} was not covered by any diff hunk",
            finding.rule_id, file.path
        );
    }
}

#[test]
fn malicious_cargo_crate_fixture_triggers_ast_custom_rules_scoring_and_export() {
    let temp = TempDirGuard::new("cargo-malicious");
    let runner = load_fixture_runner();

    let old_archive = temp.path().join("evil-serde-ext-0.4.1.crate");
    write_crate_archive(
        &old_archive,
        &[
            (
                "evil-serde-ext-0.4.1/Cargo.toml",
                "[package]\nname = \"evil-serde-ext\"\nversion = \"0.4.1\"\n",
            ),
            ("evil-serde-ext-0.4.1/src/lib.rs", "pub fn ok() {}\n"),
        ],
    );

    let malicious_build = read_fixture("malicious_build.rs");
    let new_archive = temp.path().join("evil-serde-ext-0.4.2.crate");
    write_crate_archive(
        &new_archive,
        &[
            (
                "evil-serde-ext-0.4.2/Cargo.toml",
                "[package]\nname = \"evil-serde-ext\"\nversion = \"0.4.2\"\n",
            ),
            ("evil-serde-ext-0.4.2/build.rs", &malicious_build),
            ("evil-serde-ext-0.4.2/src/lib.rs", "pub fn ok() {}\n"),
        ],
    );

    let old_files = extract_crate_files(&old_archive, false).expect("extract old .crate");
    let new_files = extract_crate_files(&new_archive, false).expect("extract new .crate");

    let delta = CrateDelta {
        name: "evil-serde-ext".to_string(),
        old_version: Some("0.4.1".to_string()),
        new_version: "0.4.2".to_string(),
    };
    let graph_info = CrateGraphInfo {
        dependency_path: vec!["my-app".to_string(), "hyper-util".to_string()],
        has_build_script: true,
        is_proc_macro: false,
        ..Default::default()
    };

    let audited = audit_crate_files(
        &delta,
        Some(&graph_info),
        Some(&old_files),
        &new_files,
        true,
        &runner,
    );

    assert_eq!(audited.files.len(), 2);
    let build_file = &audited.files[0];
    assert_eq!(build_file.path, "build.rs");
    assert!(build_file.is_new);
    assert_all_findings_anchored_in_hunks(build_file);

    let rule_ids: HashSet<&str> = build_file
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    for expected in [
        "R-RS01", "R-RS02", "R-RS03", "R-RS04", "R-RS05", "R-USER01", "R-USER02",
    ] {
        assert!(
            rule_ids.contains(expected),
            "missing {expected} in findings: {:?}",
            build_file.findings
        );
    }
    assert!(
        !rule_ids.contains("R-USER03"),
        "AUR-only custom rule should not fire in Cargo mode"
    );

    let mut report = AuditReport {
        mode: AuditMode::Cargo,
        command: "audit cargo --dry-run".to_string(),
        dry_run: true,
        risk_score: 0,
        risk_band: RiskBand::Clean,
        decision: Decision::Pending,
        packages: vec![audited],
    };
    apply_report_score(&mut report);

    assert_eq!(report.risk_score, MAX_RISK_SCORE);
    assert_eq!(report.risk_band, RiskBand::High);
    assert!(report.has_critical());
    assert!(!can_auto_approve(report.all_findings()));

    let json = export_report_json(&report).expect("export Cargo JSON report");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid exported JSON");
    assert_eq!(parsed["mode"], "cargo");
    assert_eq!(parsed["risk_score"], 100);
    assert_eq!(parsed["packages"][0]["name"], "evil-serde-ext");

    let md = export_report_markdown(&report);
    assert!(md.contains("### evil-serde-ext (0.4.1 -> 0.4.2)"));
    assert!(md.contains("[R-RS01 CRITICAL]"));
    assert!(md.contains("[R-RS02 CRITICAL]"));
    assert!(md.contains("[R-USER01 HIGH]"));
    assert!(md.contains("[R-USER02 WARN]"));
}

#[test]
fn clean_cargo_crate_fixture_scores_clean_and_allows_auto_approve() {
    let temp = TempDirGuard::new("cargo-clean");
    let runner = load_fixture_runner();

    let clean_build = read_fixture("clean_build.rs");
    let archive = temp.path().join("clean-crate-1.0.0.crate");
    write_crate_archive(
        &archive,
        &[
            (
                "clean-crate-1.0.0/Cargo.toml",
                "[package]\nname = \"clean-crate\"\nversion = \"1.0.0\"\n",
            ),
            ("clean-crate-1.0.0/build.rs", &clean_build),
        ],
    );

    let extracted = extract_crate_files(&archive, false).expect("extract clean .crate");
    let delta = CrateDelta {
        name: "clean-crate".to_string(),
        old_version: None,
        new_version: "1.0.0".to_string(),
    };

    let audited = audit_crate_files(&delta, None, None, &extracted, false, &runner);
    assert_eq!(audited.finding_count(), 0);

    let mut report = AuditReport {
        mode: AuditMode::Cargo,
        command: "audit cargo --dry-run".to_string(),
        dry_run: true,
        risk_score: 0,
        risk_band: RiskBand::Clean,
        decision: Decision::Pending,
        packages: vec![audited],
    };
    apply_report_score(&mut report);

    assert_eq!(report.risk_score, 0);
    assert_eq!(report.risk_band, RiskBand::Clean);
    assert!(!report.has_critical());
    assert!(can_auto_approve(report.all_findings()));
}

#[test]
fn malicious_aur_pkgbuild_and_install_fixtures_detect_all_rules_against_cache() {
    let cache_dir = TempDirGuard::new("aur-malicious");
    let runner = load_fixture_runner();

    let cached_pkgbuild = read_fixture("cached_pkgbuild");
    let cached_rev = CachedAurRevision {
        version: "1.0.0-1".to_string(),
        maintainer: Some("alice".to_string()),
        files: AurFetchedFiles {
            pkgbuild: cached_pkgbuild,
            install_script: None,
        },
    };
    save_cached_revision(cache_dir.path(), "sketchy-helper", &cached_rev)
        .expect("save cached AUR revision");
    let loaded_cached = load_cached_revision(cache_dir.path(), "sketchy-helper")
        .expect("load cached AUR revision")
        .expect("cached revision must exist");

    let malicious_pkgbuild = read_fixture("malicious_pkgbuild");
    let install_name =
        extract_install_script_name(&malicious_pkgbuild, "sketchy-helper", "sketchy-helper")
            .expect("PKGBUILD declares an install script");
    assert_eq!(install_name, "sketchy-helper.install");

    let fetched = AurFetchedFiles {
        pkgbuild: malicious_pkgbuild,
        install_script: Some(AurInstallScript {
            filename: install_name,
            content: read_fixture("malicious.install"),
        }),
    };

    let target = AurTarget {
        name: "sketchy-helper".to_string(),
        installed_version: Some("1.0.0-1".to_string()),
    };
    let info = AurPackageInfo {
        name: "sketchy-helper".to_string(),
        package_base: "sketchy-helper".to_string(),
        version: "1.1.0-1".to_string(),
        maintainer: Some("mallory".to_string()),
        last_modified: Some(1_735_000_000),
        out_of_date: None,
        ..Default::default()
    };

    let audited = audit_aur_package(&target, &info, Some(&loaded_cached), &fetched, &runner);
    assert_eq!(audited.old_version.as_deref(), Some("1.0.0-1"));
    assert_eq!(audited.new_version, "1.1.0-1");
    assert_eq!(audited.files.len(), 2);

    let pkgbuild_file = &audited.files[0];
    assert_eq!(pkgbuild_file.path, "PKGBUILD");
    assert!(!pkgbuild_file.is_new);
    assert_all_findings_anchored_in_hunks(pkgbuild_file);

    let pkgbuild_rules: HashSet<&str> = pkgbuild_file
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    for expected in [
        "R-SH01", "R-SH02", "R-AUR02", "R-AUR03", "R-USER01", "R-USER03",
    ] {
        assert!(
            pkgbuild_rules.contains(expected),
            "missing {expected} in PKGBUILD findings: {:?}",
            pkgbuild_file.findings
        );
    }
    assert!(
        !pkgbuild_rules.contains("R-USER02"),
        "Cargo-only custom rule should not fire in AUR mode"
    );

    let install_file = &audited.files[1];
    assert_eq!(install_file.path, "sketchy-helper.install");
    assert!(install_file.is_new);
    assert_all_findings_anchored_in_hunks(install_file);

    let install_rules: HashSet<&str> = install_file
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    for expected in ["R-SH01", "R-AUR04", "R-USER01"] {
        assert!(
            install_rules.contains(expected),
            "missing {expected} in .install findings: {:?}",
            install_file.findings
        );
    }

    let mut packages = vec![audited];
    sort_packages_by_risk(&mut packages);
    let mut report = AuditReport {
        mode: AuditMode::Aur,
        command: "audit aur --dry-run".to_string(),
        dry_run: true,
        risk_score: 0,
        risk_band: RiskBand::Clean,
        decision: Decision::Pending,
        packages,
    };
    apply_report_score(&mut report);

    assert_eq!(report.risk_score, MAX_RISK_SCORE);
    assert_eq!(report.risk_band, RiskBand::High);
    assert!(report.has_critical());
    assert!(!can_auto_approve(report.all_findings()));

    let md = export_report_markdown(&report);
    assert!(md.contains("- **Mode:** AUR"));
    assert!(md.contains("### sketchy-helper (1.0.0-1 -> 1.1.0-1)"));
    assert!(md.contains("[R-SH01 CRITICAL]"));
    assert!(md.contains("[R-AUR04 HIGH]"));
    assert!(md.contains("[R-USER03 WARN]"));
}

#[test]
fn custom_rules_loader_rejects_invalid_regex_and_preserves_regex_analyzer_tag() {
    let temp = TempDirGuard::new("invalid-rules");
    let bad_path = temp.path().join("rules.toml");
    fs::write(
        &bad_path,
        r#"
[[rule]]
id = "R-BROKEN"
severity = "critical"
mode = "all"
pattern = "[unclosed"
message = "Invalid regex"
"#,
    )
    .expect("write invalid rules.toml");

    let err = load_rules_from_path(&bad_path).expect_err("invalid regex must fail validation");
    assert!(matches!(
        err,
        ConfigError::InvalidRule { rule_id, .. } if rule_id == "R-BROKEN"
    ));

    let runner = load_fixture_runner();
    let hits = runner.scan("line1\nEXFIL_MARKER\n", AuditMode::Cargo);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "R-USER01");
    assert_eq!(hits[0].severity, Severity::High);
    assert_eq!(hits[0].analyzer, AnalyzerKind::Regex);
    assert_eq!(hits[0].line, Some(2));
}
