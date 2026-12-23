//! Integration tests for `sorark diff` (source, WASM, git-rev) and `sorark inspect`.

mod common;

use common::{sorark_bin, workspace_root};
use sorark_wasm::encode_soroban_wasm_with_specs;
use std::process::Command;
use stellar_xdr::{
    ScSpecEntry, ScSpecTypeDef, ScSpecUdtStructFieldV0, ScSpecUdtStructV0, StringM, VecM,
};

#[test]
fn cli_diff_catches_storage_and_abi_breakages_between_v1_and_v2_examples() {
    let v1_dir = workspace_root().join("examples/upgrade-v1");
    let v2_dir = workspace_root().join("examples/upgrade-v2-broken");

    let output = Command::new(sorark_bin())
        .args([
            "diff",
            "--old",
            v1_dir.to_str().unwrap(),
            "--new",
            v2_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-001"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-002"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-003"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-004"), "stdout: {stdout}");
}

// Issue #213: snapshot of the JSON diagnostic produced by ARK-DIFF-004
#[test]
fn cli_sarif_and_wasm_binary_diff_work_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let v1_wasm_path = tmp.path().join("v1.wasm");
    let v2_wasm_path = tmp.path().join("v2.wasm");

    let v1_struct = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Position").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("shares").unwrap(),
            type_: ScSpecTypeDef::I128,
        }])
        .unwrap(),
    });

    let v2_struct = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Position").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("shares").unwrap(),
            type_: ScSpecTypeDef::U64,
        }])
        .unwrap(),
    });

    std::fs::write(
        &v1_wasm_path,
        encode_soroban_wasm_with_specs(22, &[v1_struct]).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &v2_wasm_path,
        encode_soroban_wasm_with_specs(22, &[v2_struct]).unwrap(),
    )
    .unwrap();

    // 1. Inspect v1.wasm (text and markdown formats)
    let inspect_out = Command::new(sorark_bin())
        .args(["inspect", v1_wasm_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    let inspect_text = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(
        inspect_text.contains("Protocol 22"),
        "inspect: {inspect_text}"
    );
    assert!(
        inspect_text.contains("struct Position"),
        "inspect: {inspect_text}"
    );

    let inspect_md_out = Command::new(sorark_bin())
        .args([
            "inspect",
            v1_wasm_path.to_str().unwrap(),
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(inspect_md_out.status.code(), Some(0));
    let inspect_md = String::from_utf8_lossy(&inspect_md_out.stdout);
    assert!(
        inspect_md.contains("### Summary Statistics")
            && inspect_md.contains("| Struct | Fields |")
            && inspect_md.contains("| `Position` | `shares: i128` |"),
        "inspect markdown: {inspect_md}"
    );

    // 2. Diff v1.wasm vs v2.wasm in SARIF format
    let diff_out = Command::new(sorark_bin())
        .args([
            "diff",
            "--old",
            v1_wasm_path.to_str().unwrap(),
            "--new",
            v2_wasm_path.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(1));
    let sarif_json: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    let result = &sarif_json["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], "ARK-DIFF-001");
    assert_eq!(result["level"], "error");
    // Binaries carry no line information, so the location is the start of the v2 `.wasm`.
    let loc = &result["locations"][0]["physicalLocation"];
    assert_eq!(
        loc["artifactLocation"]["uri"],
        v2_wasm_path.to_str().unwrap()
    );
    assert_eq!(loc["region"]["startLine"], 1);
    assert_eq!(loc["region"]["startColumn"], 1);
}

#[test]
fn cli_diff_supports_git_revisions_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();

    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(repo)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&["init"]);
    run_git(&["config", "user.email", "test@sorark.dev"]);
    run_git(&["config", "user.name", "SORARK Test"]);

    std::fs::write(
        repo.join("lib.rs"),
        r#"
        use soroban_sdk::{contracttype, Address};
        #[contracttype]
        pub struct Position {
            pub owner: Address,
            pub shares: i128,
        }
        "#,
    )
    .unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-m", "v1 baseline"]);

    std::fs::write(
        repo.join("lib.rs"),
        r#"
        use soroban_sdk::{contracttype, Address};
        #[contracttype]
        pub struct Position {
            pub owner: Address,
            pub locked_shares: u64,
        }
        "#,
    )
    .unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-m", "v2 breaking storage change"]);

    let diff_out = Command::new(sorark_bin())
        .args([
            "diff",
            "--old-rev",
            "HEAD~1",
            "--new-rev",
            "HEAD",
            "--path",
            repo.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert_eq!(diff_out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("ARK-DIFF-001"),
        "Expected ARK-DIFF-001 from git revision diff, got: {stdout}"
    );
}

// Issue #24: --profile flag for `sorark init`
#[test]
fn cli_inspect_markdown_surfaces_wasm_metrics() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("test.wasm");

    let spec_entry = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Vault").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("balance").unwrap(),
            type_: ScSpecTypeDef::I128,
        }])
        .unwrap(),
    });

    std::fs::write(
        &wasm_path,
        encode_soroban_wasm_with_specs(22, &[spec_entry]).unwrap(),
    )
    .unwrap();

    let md_out = Command::new(sorark_bin())
        .args([
            "inspect",
            wasm_path.to_str().unwrap(),
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(0));
    let md = String::from_utf8_lossy(&md_out.stdout);

    assert!(
        md.contains("Initial Memory Pages"),
        "markdown inspect should contain 'Initial Memory Pages': {md}"
    );
    assert!(
        md.contains("**Exports**"),
        "markdown inspect should contain '**Exports**': {md}"
    );
    assert!(
        md.contains("**Host Imports**"),
        "markdown inspect should contain '**Host Imports**': {md}"
    );
}

#[test]
fn cli_inspect_text_surfaces_wasm_metrics() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("test2.wasm");

    let spec_entry = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Token").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("amount").unwrap(),
            type_: ScSpecTypeDef::U64,
        }])
        .unwrap(),
    });

    std::fs::write(
        &wasm_path,
        encode_soroban_wasm_with_specs(22, &[spec_entry]).unwrap(),
    )
    .unwrap();

    let txt_out = Command::new(sorark_bin())
        .args(["inspect", wasm_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(txt_out.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&txt_out.stdout);

    assert!(
        txt.contains("Initial Memory Pages:"),
        "text inspect should contain 'Initial Memory Pages:': {txt}"
    );
    assert!(
        txt.contains("Exports:"),
        "text inspect should contain 'Exports:': {txt}"
    );
    assert!(
        txt.contains("Host Imports:"),
        "text inspect should contain 'Host Imports:': {txt}"
    );
}

#[test]
fn cli_diff_output_flag_writes_report_to_file() {
    let tmp = tempfile::tempdir().unwrap();
    let report_path = tmp.path().join("nested/dir/diff.json");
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
            "json",
            "--output",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let contents = std::fs::read_to_string(report_path).unwrap();
    let report: serde_json::Value = serde_json::from_str(&contents).unwrap();
    assert!(report.is_object(), "report: {report}");
}

#[test]
fn cli_inspect_output_flag_writes_report_to_file() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("test.wasm");
    let report_path = tmp.path().join("reports").join("inspect.md");
    let wasm = encode_soroban_wasm_with_specs(22, &[]).unwrap();
    std::fs::write(&wasm_path, wasm).unwrap();

    let output = Command::new(sorark_bin())
        .args([
            "inspect",
            wasm_path.to_str().unwrap(),
            "--format",
            "markdown",
            "--output",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    let report = std::fs::read_to_string(report_path).unwrap();
    assert!(report.contains("Initial Memory Pages"), "report: {report}");
}
