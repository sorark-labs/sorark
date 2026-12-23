//! Integration tests for `sorark rules` (`--explain`, `--category`) and `sorark init` (`--profile`).

mod common;

use common::sorark_bin;
use std::process::Command;

#[test]
fn cli_init_profile_balanced_emits_default_template() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("sorark.toml");

    let status = Command::new(sorark_bin())
        .args([
            "init",
            "--output",
            out_path.to_str().unwrap(),
            "--profile",
            "balanced",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let content = std::fs::read_to_string(&out_path).unwrap();
    assert!(
        content.contains("fail_on_warnings = false"),
        "balanced template should have fail_on_warnings = false: {content}"
    );
    assert!(
        !content.contains("fail_on_warnings = true"),
        "balanced template should not have fail_on_warnings = true: {content}"
    );
}

#[test]
fn cli_init_profile_strict_emits_strict_template() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("sorark.toml");

    let status = Command::new(sorark_bin())
        .args([
            "init",
            "--output",
            out_path.to_str().unwrap(),
            "--profile",
            "strict",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let content = std::fs::read_to_string(&out_path).unwrap();
    assert!(
        content.contains("fail_on_warnings = true"),
        "strict template should have fail_on_warnings = true: {content}"
    );
    assert!(
        content.contains("[rules.ARK-STOR-002]"),
        "strict template should contain ARK-STOR-002 rule override: {content}"
    );
    assert!(
        content.contains("[rules.ARK-STOR-006]"),
        "strict template should contain ARK-STOR-006 rule override: {content}"
    );
}

// Issue #25: --exclude flag for `sorark lint`
#[test]
fn rules_explain_ark_diff_006_output_is_accurate() {
    let out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-DIFF-006"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0), "rules --explain should exit 0");

    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        stdout.contains("ARK-DIFF-006"),
        "explain output must include the rule ID: {stdout}"
    );
    assert!(
        stdout.contains("Vulnerable Example:"),
        "explain output must include a Vulnerable Example section: {stdout}"
    );
    assert!(
        stdout.contains("Remediated Example:"),
        "explain output must include a Remediated Example section: {stdout}"
    );
    assert!(
        stdout.contains("contractevent"),
        "explain output must reference #[contractevent] from the rule description: {stdout}"
    );
    assert!(
        stdout.contains("DepositEvent"),
        "explain output must include the DepositEvent example from the catalog: {stdout}"
    );
}

#[test]
fn cli_rules_explain_ark_wasm_001_matches_implementation() {
    let out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-WASM-001"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // must match catalog/implementation facts
    assert!(stdout.contains("ARK-WASM-001"), "{stdout}");
    assert!(
        stdout.contains("WASM Binary Ledger Size Budget & SEP-0048 Metadata Check"),
        "{stdout}"
    );
    assert!(stdout.contains("64 KiB"), "{stdout}");
    assert!(stdout.contains("48 KiB"), "{stdout}");
    assert!(stdout.contains("contractspecv0"), "{stdout}");
    assert!(stdout.contains("contractenvmetav0"), "{stdout}");
    assert!(stdout.contains("opt-level = \"z\""), "{stdout}");
    assert!(stdout.contains("lto = true"), "{stdout}");
    assert!(stdout.contains("strip = \"symbols\""), "{stdout}");
    // remediation aligned with budget.rs help
    assert!(stdout.contains("stellar contract build"), "{stdout}");
}

#[test]
fn rules_explain_ark_sep_041_output_matches_implementation() {
    let out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-SEP-041"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "rules --explain should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(stdout.contains("ARK-SEP-041"), "{stdout}");
    assert!(stdout.contains("SEP-41"), "{stdout}");
    // All 10 TokenInterface entrypoints enforced by the checker are listed.
    for method in [
        "allowance",
        "approve",
        "balance",
        "transfer",
        "transfer_from",
        "burn",
        "burn_from",
        "decimals",
        "name",
        "symbol",
    ] {
        assert!(
            stdout.contains(method),
            "explain output must list the `{method}` entrypoint: {stdout}"
        );
    }
    // The warning-level event check and the recommended fix are described.
    assert!(stdout.contains("#[contractevent]"), "{stdout}");
    assert!(stdout.contains("TokenInterface"), "{stdout}");
    // Examples come from the catalog: a mistyped `balance` and a conformant one.
    assert!(stdout.contains("Vulnerable Example:"), "{stdout}");
    assert!(stdout.contains("Remediated Example:"), "{stdout}");
    assert!(stdout.contains("-> u64"), "{stdout}");
    assert!(stdout.contains("-> i128"), "{stdout}");
}

#[test]
fn cli_rules_explain_ark_foot_001_is_accurate() {
    let output = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-FOOT-001"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ARK-FOOT-001"), "stdout: {stdout}");
    assert!(stdout.contains("4 KiB"), "stdout: {stdout}");
}

#[test]
fn cli_rules_explain_ark_wasm_001_is_accurate() {
    let output = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-WASM-001"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ARK-WASM-001"), "stdout: {stdout}");
    assert!(stdout.contains("64 KiB"), "stdout: {stdout}");
    assert!(stdout.contains("contractspecv0"), "stdout: {stdout}");
}

fn rules_json(extra: &[&str]) -> Vec<serde_json::Value> {
    let output = Command::new(sorark_bin())
        .args(["rules", "--format", "json"])
        .args(extra)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn cli_rules_category_filters_the_catalog() {
    let all = rules_json(&[]);
    for category in ["storage-safety", "abi-compatibility", "state-archival"] {
        // JSON serializes categories in snake_case (`storage_safety`).
        let json_name = category.replace('-', "_");
        let filtered = rules_json(&["--category", category]);
        let expected = all.iter().filter(|r| r["category"] == *json_name).count();
        assert!(!filtered.is_empty(), "no rules for {category}");
        assert_eq!(filtered.len(), expected, "{category}");
        assert!(
            filtered.iter().all(|r| r["category"] == *json_name),
            "{category}"
        );
    }

    let text = Command::new(sorark_bin())
        .args(["rules", "--category", "state-archival"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("(state-archival)"), "stdout: {stdout}");
    assert!(!stdout.contains("(storage-safety)"), "stdout: {stdout}");

    let markdown = Command::new(sorark_bin())
        .args([
            "rules",
            "--category",
            "abi-compatibility",
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&markdown.stdout);
    assert!(stdout.contains("abi-compatibility"), "stdout: {stdout}");
    assert!(!stdout.contains("storage-safety"), "stdout: {stdout}");
}

#[test]
fn cli_rules_rejects_unknown_category_with_valid_values() {
    let output = Command::new(sorark_bin())
        .args(["rules", "--category", "gas"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    for category in [
        "storage-safety",
        "state-archival",
        "upgrade-auth",
        "storage-compatibility",
        "abi-compatibility",
        "resource-budget",
    ] {
        assert!(stderr.contains(category), "stderr: {stderr}");
    }
}
