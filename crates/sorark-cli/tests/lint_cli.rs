//! Integration tests for `sorark lint`, config overrides, exclusions, and severity thresholds.

mod common;

use common::{minimal_wasm_no_sections, sorark_bin, workspace_root};
use std::path::PathBuf;
use std::process::Command;

#[test]
fn cli_lint_catches_all_hazards_in_vulnerable_vault_example() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");
    let output = Command::new(sorark_bin())
        .args(["lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ARK-STOR-001"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-STOR-002"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-STOR-003"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-STOR-004"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-UPG-001"), "stdout: {stdout}");
}

#[test]
fn cli_lint_passes_cleanly_on_upgrade_v1_example() {
    let example_dir = workspace_root().join("examples/upgrade-v1");
    let output = Command::new(sorark_bin())
        .args(["--deny-warnings", "lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("0 error(s), 0 warning(s)"),
        "stdout: {stdout}"
    );
}

#[test]
fn cli_supports_min_severity_filter_github_format_and_rule_explain() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    // 1. `--min-severity error` filters out warning ARK-STOR-002
    let min_sev_out = Command::new(sorark_bin())
        .args([
            "lint",
            example_dir.to_str().unwrap(),
            "--min-severity",
            "error",
        ])
        .output()
        .unwrap();
    assert_eq!(min_sev_out.status.code(), Some(1));
    let min_sev_stdout = String::from_utf8_lossy(&min_sev_out.stdout);
    assert!(min_sev_stdout.contains("ARK-STOR-001"));
    assert!(
        !min_sev_stdout.contains("ARK-STOR-002"),
        "Expected warning ARK-STOR-002 to be filtered out: {min_sev_stdout}"
    );

    // 2. `--format github` emits GitHub Actions workflow commands
    let gh_out = Command::new(sorark_bin())
        .args(["lint", example_dir.to_str().unwrap(), "--format", "github"])
        .output()
        .unwrap();
    let gh_stdout = String::from_utf8_lossy(&gh_out.stdout);
    assert!(
        gh_stdout.contains("::error file="),
        "Expected ::error workflow command, got: {gh_stdout}"
    );
    assert!(
        gh_stdout.contains("ARK-STOR-001"),
        "Expected ARK-STOR-001 in github output, got: {gh_stdout}"
    );

    // 3. `sorark rules --explain ARK-STOR-005` prints vulnerable and remediated examples
    let explain_out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-STOR-005"])
        .output()
        .unwrap();
    assert_eq!(explain_out.status.code(), Some(0));
    let explain_stdout = String::from_utf8_lossy(&explain_out.stdout);
    assert!(explain_stdout.contains("ARK-STOR-005"));
    assert!(explain_stdout.contains("Vulnerable Example:"));
    assert!(explain_stdout.contains("Remediated Example:"));

    // 4. `sorark lint --sep41` flags missing SEP-41 token interface entrypoints on a non-token contract
    let sep41_out = Command::new(sorark_bin())
        .args([
            "lint",
            workspace_root()
                .join("examples/upgrade-v1")
                .to_str()
                .unwrap(),
            "--sep41",
        ])
        .output()
        .unwrap();
    assert_eq!(sep41_out.status.code(), Some(1));
    let sep41_stdout = String::from_utf8_lossy(&sep41_out.stdout);
    assert!(
        sep41_stdout.contains("ARK-SEP-041"),
        "Expected ARK-SEP-041 diagnostics, got: {sep41_stdout}"
    );

    // 5. `sorark --deny-warnings lint examples/sep41-token --sep41` passes with 0 errors and 0 warnings
    let sep41_pass = Command::new(sorark_bin())
        .args([
            "--deny-warnings",
            "lint",
            workspace_root()
                .join("examples/sep41-token")
                .to_str()
                .unwrap(),
            "--sep41",
        ])
        .output()
        .unwrap();
    let sep41_pass_stdout = String::from_utf8_lossy(&sep41_pass.stdout);
    assert_eq!(
        sep41_pass.status.code(),
        Some(0),
        "sep41-token failed lint: {sep41_pass_stdout}"
    );

    // 6. `sorark lint --suggest-patch` emits a unified diff patch for ARK-STOR-002
    let patch_out = Command::new(sorark_bin())
        .args(["lint", example_dir.to_str().unwrap(), "--suggest-patch"])
        .output()
        .unwrap();
    let patch_stdout = String::from_utf8_lossy(&patch_out.stdout);
    assert!(
        patch_stdout.contains("+++ b/") && patch_stdout.contains("+env.storage()."),
        "Expected unified diff patch in stdout, got: {patch_stdout}"
    );

    // 7. `sorark lint --suggest-patch` on a file with ARK-UPG-001 emits a require_auth guard patch
    let tmp_upg = tempfile::tempdir().unwrap();
    let upg_src = tmp_upg.path().join("lib.rs");
    std::fs::write(
        &upg_src,
        r#"
use soroban_sdk::{contract, contractimpl, Env, BytesN};
#[contract]
pub struct UpgContract;
#[contractimpl]
impl UpgContract {
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
"#,
    )
    .unwrap();
    let upg_patch_out = Command::new(sorark_bin())
        .args(["lint", tmp_upg.path().to_str().unwrap(), "--suggest-patch"])
        .output()
        .unwrap();
    let upg_patch_stdout = String::from_utf8_lossy(&upg_patch_out.stdout);
    assert!(
        upg_patch_stdout.contains("require_auth"),
        "Expected require_auth guard in ARK-UPG-001 patch, got: {upg_patch_stdout}"
    );
}

#[test]
fn cli_lint_exclude_skips_matching_subdirectory() {
    let tmp = tempfile::tempdir().unwrap();

    // Create a subdir with a file containing a known bad pattern
    let excluded_dir = tmp.path().join("bad_subdir");
    std::fs::create_dir_all(&excluded_dir).unwrap();
    std::fs::write(
        excluded_dir.join("lib.rs"),
        r#"
        use soroban_sdk::{contracttype, Env};
        #[contracttype]
        pub enum DataKey { Counter }
        pub fn store(env: Env) {
            env.storage().instance().set(&DataKey::Counter, &0u64);
        }
        "#,
    )
    .unwrap();

    // Without --exclude the scan includes the subdir and may produce diagnostics;
    // with --exclude bad_subdir it should return 0 (the subdir is skipped).
    let excl_out = Command::new(sorark_bin())
        .args([
            "lint",
            tmp.path().to_str().unwrap(),
            "--exclude",
            "bad_subdir",
        ])
        .output()
        .unwrap();
    // Exit 0 because the offending directory was excluded
    assert_eq!(
        excl_out.status.code(),
        Some(0),
        "expected clean exit when offending dir is excluded: {}",
        String::from_utf8_lossy(&excl_out.stdout)
    );
}

// Issue #26: --fail-on-severity global flag
#[test]
fn cli_fail_on_severity_info_exits_nonzero_on_any_diagnostic() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    let out = Command::new(sorark_bin())
        .args([
            "--fail-on-severity",
            "info",
            "lint",
            example_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "--fail-on-severity info should exit 1 when diagnostics exist: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn cli_fail_on_severity_warning_behaves_like_deny_warnings() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    let deny_out = Command::new(sorark_bin())
        .args(["--deny-warnings", "lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();

    let sev_out = Command::new(sorark_bin())
        .args([
            "--fail-on-severity",
            "warning",
            "lint",
            example_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(
        deny_out.status.code(),
        sev_out.status.code(),
        "--fail-on-severity warning and --deny-warnings should produce the same exit code"
    );
}

#[test]
fn cli_deny_warnings_flag_still_works() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    let out = Command::new(sorark_bin())
        .args(["--deny-warnings", "lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "--deny-warnings should exit 1 when warnings exist: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

// Issue #27: WASM metrics in `sorark inspect --format markdown`
#[test]
fn cli_lint_wasm_respects_disabled_rules_and_severity_override_for_ark_wasm_001() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("tiny.wasm");
    std::fs::write(&wasm_path, minimal_wasm_no_sections()).unwrap();

    // disabled
    let cfg_disabled = tmp.path().join("disabled.toml");
    std::fs::write(
        &cfg_disabled,
        "wasm_max_bytes = 1\nwasm_warn_bytes = 0\ndisabled_rules = [\"ARK-WASM-001\"]\n",
    )
    .unwrap();
    let out = Command::new(sorark_bin())
        .args([
            "--config",
            cfg_disabled.to_str().unwrap(),
            "lint",
            wasm_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    // no ARK-WASM-001 diagnostics => success (no other rules fire on this wasm)
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let diags = json["diagnostics"].as_array().unwrap();
    assert!(
        diags.iter().all(|d| d["rule_id"] != "ARK-WASM-001"),
        "diags: {diags:?}"
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // severity override: missing sections become errors (size under thresholds)
    let cfg_override = tmp.path().join("override.toml");
    std::fs::write(
        &cfg_override,
        "wasm_max_bytes = 100000\nwasm_warn_bytes = 100000\n[rules.ARK-WASM-001]\nseverity = \"error\"\n",
    )
    .unwrap();
    let out2 = Command::new(sorark_bin())
        .args([
            "--config",
            cfg_override.to_str().unwrap(),
            "lint",
            wasm_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(1));
    let json2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    let diags2: Vec<_> = json2["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["rule_id"] == "ARK-WASM-001")
        .collect();
    assert!(!diags2.is_empty());
    assert!(
        diags2.iter().all(|d| d["severity"] == "error"),
        "diags2: {diags2:?}"
    );
}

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
fn cli_lint_sep41_respects_disabled_rules_and_severity_overrides() {
    let tmp = tempfile::tempdir().unwrap();
    let token = write_sep41_token_fixture(tmp.path());

    let (code, diags) = lint_sep41_json(&token, None);
    assert_eq!(code, 1);
    assert_eq!(diags.len(), 13, "diags: {diags:#?}");

    for (name, toml) in [
        ("disabled.toml", "disabled_rules = [\"ARK-SEP-041\"]\n"),
        (
            "disabled_lower.toml",
            "disabled_rules = [\"ark-sep-041\"]\n",
        ),
        (
            "enabled_false.toml",
            "[rules.ARK-SEP-041]\nenabled = false\n",
        ),
    ] {
        let cfg = tmp.path().join(name);
        std::fs::write(&cfg, toml).unwrap();
        let (code, diags) = lint_sep41_json(&token, Some(&cfg));
        assert!(diags.is_empty(), "{name}: {diags:#?}");
        assert_eq!(code, 0, "{name} should exit 0 once ARK-SEP-041 is disabled");
    }

    // Downgrade: every finding (10 errors + 3 warnings) becomes a warning, so lint passes.
    let cfg_warn = tmp.path().join("warning.toml");
    std::fs::write(&cfg_warn, "[rules.ARK-SEP-041]\nseverity = \"warning\"\n").unwrap();
    let (code, diags) = lint_sep41_json(&token, Some(&cfg_warn));
    assert_eq!(diags.len(), 13, "diags: {diags:#?}");
    assert!(
        diags.iter().all(|d| d["severity"] == "warning"),
        "diags: {diags:#?}"
    );
    assert_eq!(code, 0);

    // Upgrade: the 3 missing-event warnings become errors.
    let cfg_err = tmp.path().join("error.toml");
    std::fs::write(&cfg_err, "[rules.ARK-SEP-041]\nseverity = \"error\"\n").unwrap();
    let (code, diags) = lint_sep41_json(&token, Some(&cfg_err));
    assert_eq!(diags.len(), 13, "diags: {diags:#?}");
    assert!(
        diags.iter().all(|d| d["severity"] == "error"),
        "diags: {diags:#?}"
    );
    assert_eq!(code, 1);
}

// Issue #181: snapshot of the JSON diagnostics produced by ARK-SEP-041.

#[test]
fn cli_respects_config_fail_on_warnings_and_flag_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let contract_path = dir.path().join("warn_only.rs");
    std::fs::write(
        &contract_path,
        r#"
        use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

        #[contracttype]
        pub enum DataKey {
            Balance(Address),
        }

        #[contract]
        pub struct WarnVault;

        #[contractimpl]
        impl WarnVault {
            pub fn deposit(env: Env, user: Address, amount: i128) {
                user.require_auth();
                env.storage().persistent().set(&DataKey::Balance(user), &amount);
            }
        }
        "#,
    )
    .unwrap();

    let strict_cfg = dir.path().join("strict.toml");
    std::fs::write(&strict_cfg, "fail_on_warnings = true\n").unwrap();

    // 1. Without --deny-warnings or --fail-on-severity, fail_on_warnings = true must exit 1.
    let out_strict = Command::new(sorark_bin())
        .args([
            "--config",
            strict_cfg.to_str().unwrap(),
            "lint",
            contract_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_strict.status.code(),
        Some(1),
        "fail_on_warnings = true in sorark.toml should exit 1 on warnings"
    );

    // 2. Explicit --fail-on-severity error overrides fail_on_warnings = true.
    let out_override = Command::new(sorark_bin())
        .args([
            "--config",
            strict_cfg.to_str().unwrap(),
            "--fail-on-severity",
            "error",
            "lint",
            contract_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_override.status.code(),
        Some(0),
        "--fail-on-severity error should override fail_on_warnings = true"
    );

    // 3. --fail-on-severity info with --deny-warnings still fails on Info-only contracts.
    let info_only_path = dir.path().join("info_only.rs");
    std::fs::write(
        &info_only_path,
        r#"
        use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

        #[contracttype]
        pub enum DataKey {
            Admin,
        }

        #[contract]
        pub struct InfoOnly;

        #[contractimpl]
        impl InfoOnly {
            pub fn initialize(env: Env, admin: Address) {
                if env.storage().instance().has(&DataKey::Admin) {
                    panic!("already init");
                }
                env.storage().instance().set(&DataKey::Admin, &admin);
                env.storage().instance().extend_ttl(17_280, 518_400);
            }
        }
        "#,
    )
    .unwrap();

    let out_info = Command::new(sorark_bin())
        .args([
            "--deny-warnings",
            "--fail-on-severity",
            "info",
            "lint",
            info_only_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_info.status.code(),
        Some(1),
        "--fail-on-severity info should fail on Info findings even when --deny-warnings is also set"
    );
}
