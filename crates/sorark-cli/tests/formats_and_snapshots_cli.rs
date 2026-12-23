//! Integration tests for output formatters (SARIF, GitLab, JSON snapshots, `--output`, `--no-color`).

mod common;

use common::{minimal_wasm_no_sections, sorark_bin, workspace_root};
use std::path::PathBuf;
use std::process::Command;

#[test]
fn cli_diff_json_snapshot_for_ark_diff_004() {
    let root = workspace_root();
    let output = Command::new(sorark_bin())
        .current_dir(&root)
        .args([
            "diff",
            "--old",
            "examples/upgrade-v1",
            "--new",
            "examples/upgrade-v2-broken",
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["tool"], "sorark");
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));

    let diagnostics = report["diagnostics"].as_array().unwrap();
    let diff_004: Vec<&serde_json::Value> = diagnostics
        .iter()
        .filter(|d| d["rule_id"] == "ARK-DIFF-004")
        .collect();
    assert_eq!(
        diff_004.len(),
        2,
        "expected two ARK-DIFF-004 diagnostics, got: {diff_004:#?}"
    );

    let actual = serde_json::to_string_pretty(&diff_004).unwrap() + "\n";
    let expected = include_str!("snapshots/ark-diff-004.json");
    assert_eq!(
        actual, expected,
        "ARK-DIFF-004 JSON diagnostic output changed; update the snapshot if the change is intended"
    );
}

#[test]
fn cli_lint_wasm_sarif_reports_ark_wasm_001() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("tiny.wasm");
    std::fs::write(&wasm_path, minimal_wasm_no_sections()).unwrap();

    // config to force size error deterministically
    let cfg_path = tmp.path().join("sorark.toml");
    std::fs::write(&cfg_path, "wasm_max_bytes = 1\nwasm_warn_bytes = 0\n").unwrap();

    let out = Command::new(sorark_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "lint",
            wasm_path.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let wasm001: Vec<_> = results
        .iter()
        .filter(|r| r["ruleId"] == "ARK-WASM-001")
        .collect();
    assert!(!wasm001.is_empty(), "results: {results:?}");
    // level/message/location present
    let first = &wasm001[0];
    assert!(first["level"].is_string());
    assert!(
        first["message"]["text"]
            .as_str()
            .unwrap()
            .contains("Remediation:")
    );
    let loc = &first["locations"][0]["physicalLocation"];
    assert!(
        loc["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("tiny.wasm")
    );
    assert_eq!(loc["region"]["startLine"], 1);
    assert_eq!(loc["region"]["startColumn"], 1);
    // rule descriptor present in driver
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(rules.iter().any(|r| r["id"] == "ARK-WASM-001"));
}

#[test]
fn cli_lint_wasm_json_snapshot_for_ark_wasm_001() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("tiny.wasm");
    std::fs::write(&wasm_path, minimal_wasm_no_sections()).unwrap();
    let cfg_path = tmp.path().join("sorark.toml");
    std::fs::write(&cfg_path, "wasm_max_bytes = 1\nwasm_warn_bytes = 0\n").unwrap();

    let out = Command::new(sorark_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "lint",
            wasm_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["tool"], "sorark");

    let diagnostics = report["diagnostics"].as_array().unwrap();
    let mut wasm001: Vec<serde_json::Value> = diagnostics
        .iter()
        .filter(|d| d["rule_id"] == "ARK-WASM-001")
        .cloned()
        .collect();
    // normalize path to basename for stable snapshot
    for d in &mut wasm001 {
        let file = d
            .get("span")
            .and_then(|s| s.get("file"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if let Some(file) = file {
            let base = std::path::Path::new(&file)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            if let Some(span) = d.get_mut("span") {
                span["file"] = serde_json::Value::String(base.clone());
            }
            if let Some(msg) = d
                .get("message")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
            {
                d["message"] = serde_json::Value::String(msg.replace(&file, &base));
            }
        }
    }
    // stable order by title then message
    wasm001.sort_by(|a, b| {
        let ka = (
            a["title"].as_str().unwrap_or(""),
            a["message"].as_str().unwrap_or(""),
        );
        let kb = (
            b["title"].as_str().unwrap_or(""),
            b["message"].as_str().unwrap_or(""),
        );
        ka.cmp(&kb)
    });

    let actual = serde_json::to_string_pretty(&wasm001).unwrap() + "\n";
    let expected = include_str!("snapshots/ark-wasm-001.json");
    assert_eq!(
        actual, expected,
        "ARK-WASM-001 JSON snapshot changed; update if intended"
    );
}

// Issue #189: snapshot of the JSON diagnostic produced by ARK-DIFF-001
#[test]
fn cli_diff_json_snapshot_for_ark_diff_001() {
    let tmp = tempfile::tempdir().unwrap();
    let v1 = tmp.path().join("v1");
    let v2 = tmp.path().join("v2");
    std::fs::create_dir_all(&v1).unwrap();
    std::fs::create_dir_all(&v2).unwrap();

    std::fs::write(
        v1.join("lib.rs"),
        r#"#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype};

#[contracttype]
pub struct State {
    pub count: u32,
}

#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn noop() {}
}
"#,
    )
    .unwrap();
    std::fs::write(
        v2.join("lib.rs"),
        r#"#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype};

#[contracttype]
pub struct State {
    pub count: u64,
}

#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn noop() {}
}
"#,
    )
    .unwrap();

    let output = Command::new(sorark_bin())
        .args([
            "diff",
            "--old",
            v1.to_str().unwrap(),
            "--new",
            v2.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let mut diff_001: Vec<serde_json::Value> = diagnostics
        .iter()
        .filter(|d| d["rule_id"] == "ARK-DIFF-001")
        .cloned()
        .collect();
    assert_eq!(
        diff_001.len(),
        1,
        "expected one ARK-DIFF-001 diagnostic, got: {diff_001:#?}"
    );

    // Normalize absolute temp paths to basenames for a stable snapshot.
    for d in &mut diff_001 {
        let file = d
            .get("span")
            .and_then(|s| s.get("file"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if let Some(file) = file {
            let base = std::path::Path::new(&file)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            if let Some(span) = d.get_mut("span") {
                span["file"] = serde_json::Value::String(base);
            }
        }
    }

    let actual = serde_json::to_string_pretty(&diff_001).unwrap() + "\n";
    let expected = include_str!("snapshots/ark-diff-001.json");
    assert_eq!(
        actual, expected,
        "ARK-DIFF-001 JSON diagnostic output changed; update the snapshot if the change is intended"
    );
}

#[test]
fn cli_lint_sep41_sarif_reports_rule_id_level_message_and_location() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("lib.rs"),
        r#"
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Token;
#[contractimpl]
impl Token {
    pub fn balance(env: Env, id: Address) -> u64 {
        0
    }
}
"#,
    )
    .unwrap();

    let out = Command::new(sorark_bin())
        .args([
            "lint",
            tmp.path().to_str().unwrap(),
            "--sep41",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let sep41: Vec<_> = results
        .iter()
        .filter(|r| r["ruleId"] == "ARK-SEP-041")
        .collect();
    // `balance` is mistyped and the other 9 entrypoints are missing (errors);
    // the transfer, approve and burn events are missing (warnings).
    let errors: Vec<_> = sep41.iter().filter(|r| r["level"] == "error").collect();
    let warnings: Vec<_> = sep41.iter().filter(|r| r["level"] == "warning").collect();
    assert_eq!(errors.len(), 10, "results: {sep41:?}");
    assert_eq!(warnings.len(), 3, "results: {sep41:?}");
    assert!(sep41.iter().all(|r| {
        r["message"]["text"]
            .as_str()
            .unwrap()
            .contains("Remediation:")
    }));

    // Mistyped entrypoint: message names the mismatch and the location points at the source file.
    let mismatch = errors
        .iter()
        .find(|r| {
            r["message"]["text"]
                .as_str()
                .unwrap()
                .contains("does not match the SEP-41 specification")
        })
        .unwrap_or_else(|| panic!("no mismatch result in {errors:?}"));
    let loc = &mismatch["locations"][0]["physicalLocation"];
    assert!(
        loc["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("lib.rs")
    );
    assert!(loc["region"]["startLine"].as_u64().unwrap() >= 1);
    assert!(loc["region"]["startColumn"].as_u64().unwrap() >= 1);

    // Missing entrypoint and missing event messages.
    assert!(errors.iter().any(|r| {
        r["message"]["text"]
            .as_str()
            .unwrap()
            .contains("missing required Stellar SEP-41 token entrypoint `transfer(")
    }));
    assert!(warnings.iter().any(|r| {
        r["message"]["text"]
            .as_str()
            .unwrap()
            .contains("required SEP-41 `transfer` event")
    }));

    // The driver advertises the rule with its default level.
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let descriptor = rules.iter().find(|r| r["id"] == "ARK-SEP-041").unwrap();
    assert_eq!(descriptor["defaultConfiguration"]["level"], "error");
}

#[test]
fn cli_lint_sarif_validates_footprint_rule_output() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");
    let output = Command::new(sorark_bin())
        .args(["lint", "--format", "sarif", example_dir.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let sarif: serde_json::Value = serde_json::from_str(&stdout).expect("Invalid SARIF JSON");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty(), "SARIF should contain results");
    for result in results {
        assert!(
            result.get("ruleId").is_some(),
            "Missing ruleId in SARIF result"
        );
        assert!(
            result.get("level").is_some(),
            "Missing level in SARIF result"
        );
        assert!(
            result.get("message").is_some(),
            "Missing message in SARIF result"
        );
        if result["ruleId"].as_str().unwrap() == "ARK-FOOT-001" {
            assert!(
                result.get("locations").is_some(),
                "Missing locations for ARK-FOOT-001"
            );
        }
    }
}

#[test]
fn cli_lint_output_flag_writes_sarif_report_to_file_and_keeps_exit_code() {
    let tmp = tempfile::tempdir().unwrap();
    let report_path = tmp.path().join("out").join("report.sarif");
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    let output = Command::new(sorark_bin())
        .args([
            "lint",
            example_dir.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "report should go to the file, not stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let contents = std::fs::read_to_string(report_path).unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&contents).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "ARK-STOR-001"));
}

#[test]
fn cli_lint_short_output_flag_returns_zero_when_clean() {
    let tmp = tempfile::tempdir().unwrap();
    let report_path = tmp.path().join("clean.txt");
    let example_dir = workspace_root().join("examples/upgrade-v1");

    let output = Command::new(sorark_bin())
        .args([
            "lint",
            example_dir.to_str().unwrap(),
            "-o",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    let report = std::fs::read_to_string(report_path).unwrap();
    assert!(report.contains("0 error(s)"), "report: {report}");
}

#[test]
fn cli_text_output_has_no_ansi_codes_when_piped_or_color_disabled() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");
    let example = example_dir.to_str().unwrap();

    let piped = Command::new(sorark_bin())
        .args(["lint", example])
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    let no_color_flag = Command::new(sorark_bin())
        .args(["--no-color", "lint", example])
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    let no_color_env = Command::new(sorark_bin())
        .args(["lint", example])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();

    for output in [&piped, &no_color_flag, &no_color_env] {
        assert_eq!(output.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("error[ARK-STOR-001]"), "stdout: {stdout}");
        assert!(!stdout.contains("\x1b["), "stdout: {stdout:?}");
    }
}

/// Runs `sorark rules --format json` with extra args and returns the listed rules.
#[test]
fn cli_lint_gitlab_format_emits_code_quality_json() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");
    let example = example_dir.to_str().unwrap();
    let output = Command::new(sorark_bin())
        .args(["lint", example, "--format", "gitlab"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));

    let report: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!report.is_empty());
    for issue in &report {
        let mut keys: Vec<&str> = issue
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "check_name",
                "description",
                "fingerprint",
                "location",
                "severity"
            ],
            "issue: {issue}"
        );
        assert!(issue["check_name"].as_str().unwrap().starts_with("ARK-"));
        assert!(!issue["description"].as_str().unwrap().is_empty());
        let severity = issue["severity"].as_str().unwrap();
        assert!(
            ["critical", "major", "minor", "info"].contains(&severity),
            "issue: {issue}"
        );
        assert!(
            std::path::Path::new(issue["location"]["path"].as_str().unwrap())
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        );
        assert!(issue["location"]["lines"]["begin"].as_u64().unwrap() >= 1);
        assert_eq!(issue["fingerprint"].as_str().unwrap().len(), 32);
    }
    assert!(report.iter().any(|i| i["check_name"] == "ARK-STOR-001"));

    let fingerprints: std::collections::HashSet<&str> = report
        .iter()
        .map(|i| i["fingerprint"].as_str().unwrap())
        .collect();
    assert_eq!(
        fingerprints.len(),
        report.len(),
        "fingerprints must be unique"
    );

    let again = Command::new(sorark_bin())
        .args(["lint", example, "--format", "gitlab"])
        .output()
        .unwrap();
    assert_eq!(again.stdout, output.stdout, "output must be deterministic");
}

#[test]
fn cli_diff_gitlab_format_emits_code_quality_json() {
    let v1_dir = workspace_root().join("examples/upgrade-v1");
    let v2_dir = workspace_root().join("examples/upgrade-v2-broken");
    let output = Command::new(sorark_bin())
        .args([
            "diff",
            "--old",
            v1_dir.to_str().unwrap(),
            "--new",
            v2_dir.to_str().unwrap(),
            "--format",
            "gitlab",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!report.is_empty());
    for issue in &report {
        let rule = issue["check_name"].as_str().unwrap();
        assert!(rule.starts_with("ARK-DIFF-"), "issue: {issue}");
    }
}

/// Writes a token contract with a mistyped `balance` and no other SEP-41 entrypoints or events
/// into `<tmp>/token`, so the module name (and diagnostic messages) are stable.
fn write_sep41_token_fixture(tmp: &std::path::Path) -> PathBuf {
    let dir = tmp.join("token");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("lib.rs"),
        r#"use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Token;
#[contractimpl]
impl Token {
    pub fn balance(env: Env, id: Address) -> u64 {
        0
    }
}
"#,
    )
    .unwrap();
    dir
}

fn lint_sep41_json(
    path: &std::path::Path,
    config: Option<&std::path::Path>,
) -> (i32, Vec<serde_json::Value>) {
    let mut cmd = Command::new(sorark_bin());
    if let Some(cfg) = config {
        cmd.args(["--config", cfg.to_str().unwrap()]);
    }
    let out = cmd
        .args([
            "lint",
            path.to_str().unwrap(),
            "--sep41",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let sep41 = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["rule_id"] == "ARK-SEP-041")
        .cloned()
        .collect();
    (out.status.code().unwrap(), sep41)
}

// Issue #180: sorark.toml can disable ARK-SEP-041 and override its severity.
#[test]
fn cli_lint_json_snapshot_for_ark_sep_041() {
    let tmp = tempfile::tempdir().unwrap();
    let token = write_sep41_token_fixture(tmp.path());

    let (code, mut diags) = lint_sep41_json(&token, None);
    assert_eq!(code, 1);

    // Normalize absolute temp paths to basenames for a stable snapshot.
    for d in &mut diags {
        let file = d["span"]["file"].as_str().map(str::to_string);
        if let Some(file) = file {
            let base = std::path::Path::new(&file)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            d["span"]["file"] = serde_json::Value::String(base);
        }
    }

    let actual = serde_json::to_string_pretty(&diags).unwrap() + "\n";
    let expected = include_str!("snapshots/ark-sep-041.json");
    assert_eq!(
        actual, expected,
        "ARK-SEP-041 JSON diagnostic output changed; update the snapshot if the change is intended"
    );
}
