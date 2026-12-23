//! Soroban WebAssembly SEP-0048 custom section XDR decoder and ledger size analyzer (`sorark-wasm`).
//!
//! Parses compiled Soroban `.wasm` binaries using `wasmparser` and decodes the embedded
//! `contractspecv0` (`ScSpecEntry`), `contractenvmetav0` (`ScEnvMetaEntry`), and
//! `contractmetav0` (`ScMetaEntry`) streams using official `stellar-xdr`.

pub mod budget;
pub mod convert;
pub mod error;
pub mod fixture;
pub mod metrics;
pub mod sections;

pub use budget::WASM_RULE_IDS;
pub use convert::xdr_typedef_to_typeref;
pub use error::WasmEngineError;
pub use fixture::encode_soroban_wasm_with_specs;
pub use metrics::{WasmInspectionReport, WasmMetrics};

use budget::evaluate_wasm_diagnostics;
use convert::populate_module_from_spec_entry;
use sections::parse_wasm_sections;
use sorark_ir::{ContractModule, SorarkConfig, SourceOrigin};
use std::path::Path;

/// Reads and inspects a compiled Soroban `.wasm` file from disk.
///
/// # Errors
///
/// Returns [`WasmEngineError`] if the file cannot be read, is not valid WebAssembly,
/// or contains malformed SEP-0048 XDR custom sections.
pub fn inspect_wasm_file(
    path: impl AsRef<Path>,
    config: &SorarkConfig,
) -> Result<WasmInspectionReport, WasmEngineError> {
    let path_ref = path.as_ref();
    let label = path_ref.display().to_string();
    let bytes = std::fs::read(path_ref).map_err(|source| WasmEngineError::Io {
        path: label.clone(),
        source,
    })?;
    let module_name = path_ref
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("soroban_wasm")
        .to_string();
    inspect_wasm_bytes(&module_name, &label, &bytes, config)
}

/// Parses a raw `.wasm` byte slice, extracting SEP-0048 XDR specs into a [`ContractModule`]
/// and evaluating `ARK-WASM-001` resource budget checks.
///
/// # Errors
///
/// Returns [`WasmEngineError`] if `bytes` is not valid WebAssembly or contains malformed
/// SEP-0048 XDR entries.
pub fn inspect_wasm_bytes(
    module_name: &str,
    path_label: &str,
    bytes: &[u8],
    config: &SorarkConfig,
) -> Result<WasmInspectionReport, WasmEngineError> {
    let mut metrics = WasmMetrics::with_byte_size(bytes.len());
    let spec_entries = parse_wasm_sections(path_label, bytes, &mut metrics)?;

    let origin = SourceOrigin::WasmBinary {
        path: path_label.to_string(),
        byte_size: metrics.byte_size,
        protocol_version: metrics.protocol_version,
        pre_release_version: metrics.pre_release_version,
        rs_soroban_env_version: metrics.rs_soroban_env_version.clone(),
        rustc_version: metrics.rustc_version.clone(),
    };

    let mut module = ContractModule::new(module_name, origin);
    for entry in &spec_entries {
        populate_module_from_spec_entry(path_label, entry, &mut module);
    }

    let diagnostics = evaluate_wasm_diagnostics(path_label, &metrics, config);
    Ok(WasmInspectionReport {
        module,
        metrics,
        diagnostics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{
        ScSpecEntry, ScSpecFunctionInputV0, ScSpecFunctionV0, ScSpecTypeDef,
        ScSpecUdtStructFieldV0, ScSpecUdtStructV0, ScSpecUdtUnionCaseTupleV0, ScSpecUdtUnionCaseV0,
        ScSpecUdtUnionCaseVoidV0, ScSpecUdtUnionV0, ScSymbol, StringM, VecM,
    };

    #[test]
    fn decodes_xdr_contractspecv0_and_contractenvmetav0_from_wasm() {
        let struct_entry = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
            doc: StringM::default(),
            lib: StringM::default(),
            name: StringM::try_from("VaultConfig").unwrap(),
            fields: VecM::try_from(vec![
                ScSpecUdtStructFieldV0 {
                    doc: StringM::default(),
                    name: StringM::try_from("admin").unwrap(),
                    type_: ScSpecTypeDef::Address,
                },
                ScSpecUdtStructFieldV0 {
                    doc: StringM::default(),
                    name: StringM::try_from("fee_bps").unwrap(),
                    type_: ScSpecTypeDef::U32,
                },
            ])
            .unwrap(),
        });

        let union_entry = ScSpecEntry::UdtUnionV0(ScSpecUdtUnionV0 {
            doc: StringM::default(),
            lib: StringM::default(),
            name: StringM::try_from("DataKey").unwrap(),
            cases: VecM::try_from(vec![
                ScSpecUdtUnionCaseV0::VoidV0(ScSpecUdtUnionCaseVoidV0 {
                    doc: StringM::default(),
                    name: StringM::try_from("Admin").unwrap(),
                }),
                ScSpecUdtUnionCaseV0::TupleV0(ScSpecUdtUnionCaseTupleV0 {
                    doc: StringM::default(),
                    name: StringM::try_from("Balance").unwrap(),
                    type_: VecM::try_from(vec![ScSpecTypeDef::Address]).unwrap(),
                }),
            ])
            .unwrap(),
        });

        let fn_entry = ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
            doc: StringM::default(),
            name: ScSymbol::try_from("deposit").unwrap(),
            inputs: VecM::try_from(vec![
                ScSpecFunctionInputV0 {
                    doc: StringM::default(),
                    name: StringM::try_from("user").unwrap(),
                    type_: ScSpecTypeDef::Address,
                },
                ScSpecFunctionInputV0 {
                    doc: StringM::default(),
                    name: StringM::try_from("amount").unwrap(),
                    type_: ScSpecTypeDef::I128,
                },
            ])
            .unwrap(),
            outputs: VecM::try_from(vec![ScSpecTypeDef::I128]).unwrap(),
        });

        let wasm_bytes =
            encode_soroban_wasm_with_specs(22, &[struct_entry, union_entry, fn_entry]).unwrap();
        let report =
            inspect_wasm_bytes("vault", "vault.wasm", &wasm_bytes, &SorarkConfig::default())
                .unwrap();

        assert_eq!(report.metrics.protocol_version, Some(22));
        assert!(report.metrics.has_contractspecv0);
        assert!(report.metrics.has_contractenvmetav0);
        assert_eq!(report.module.structs.len(), 1);
        assert_eq!(report.module.structs[0].name, "VaultConfig");
        assert_eq!(report.module.unions.len(), 1);
        assert_eq!(report.module.unions[0].name, "DataKey");
        assert_eq!(report.module.functions.len(), 1);
        assert_eq!(report.module.functions[0].name, "deposit");
        assert!(report.diagnostics.is_empty());
    }

    #[test]
    fn ark_wasm_001_reports_each_missing_sep_0048_section() {
        let wasm = b"\0asm\x01\0\0\0";
        let report =
            inspect_wasm_bytes("empty_mod", "empty.wasm", wasm, &SorarkConfig::default()).unwrap();
        let missing_sections: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.rule_id == "ARK-WASM-001")
            .collect();

        assert_eq!(missing_sections.len(), 2);
        assert!(missing_sections.iter().any(|diagnostic| {
            diagnostic
                .title
                .contains("Missing SEP-0048 `contractspecv0`")
        }));
        assert!(missing_sections.iter().any(|diagnostic| {
            diagnostic
                .title
                .contains("Missing SEP-0048 `contractenvmetav0`")
        }));
    }

    #[test]
    fn ark_wasm_001_handles_size_threshold_boundaries() {
        let wasm = encode_soroban_wasm_with_specs(22, &[]).unwrap();
        let byte_size = wasm.len();

        let mut cfg = SorarkConfig {
            wasm_warn_bytes: byte_size,
            wasm_max_bytes: byte_size + 1,
            ..Default::default()
        };
        let at_warning_threshold =
            inspect_wasm_bytes("boundary_mod", "boundary.wasm", &wasm, &cfg).unwrap();
        assert!(at_warning_threshold.diagnostics.iter().all(|diagnostic| {
            diagnostic.title != "WASM Binary Approaching Stellar Ledger Size Limit"
                && diagnostic.title != "WASM Binary Exceeds Stellar Ledger Entry Size Limit"
        }));

        cfg.wasm_warn_bytes = byte_size - 1;
        cfg.wasm_max_bytes = byte_size;
        let above_warning_threshold =
            inspect_wasm_bytes("boundary_mod", "boundary.wasm", &wasm, &cfg).unwrap();
        assert!(
            above_warning_threshold
                .diagnostics
                .iter()
                .any(|diagnostic| {
                    diagnostic.title == "WASM Binary Approaching Stellar Ledger Size Limit"
                        && diagnostic.severity == sorark_ir::Severity::Warning
                })
        );
        assert!(
            !above_warning_threshold
                .diagnostics
                .iter()
                .any(|diagnostic| {
                    diagnostic.title == "WASM Binary Exceeds Stellar Ledger Entry Size Limit"
                })
        );

        cfg.wasm_max_bytes = byte_size - 1;
        let above_maximum =
            inspect_wasm_bytes("boundary_mod", "boundary.wasm", &wasm, &cfg).unwrap();
        assert!(above_maximum.diagnostics.iter().any(|diagnostic| {
            diagnostic.title == "WASM Binary Exceeds Stellar Ledger Entry Size Limit"
                && diagnostic.severity == sorark_ir::Severity::Error
        }));
        assert!(!above_maximum.diagnostics.iter().any(|diagnostic| {
            diagnostic.title == "WASM Binary Approaching Stellar Ledger Size Limit"
        }));
    }

    fn wasm_with_code_body(type_bytes: &[u8], body_bytes: &[u8]) -> Vec<u8> {
        let mut wasm = encode_soroban_wasm_with_specs(22, &[]).unwrap();
        // Type section (id = 1): 1 function type
        wasm.push(0x01);
        wasm.push((1 + type_bytes.len()) as u8);
        wasm.push(0x01);
        wasm.extend_from_slice(type_bytes);
        // Function section (id = 3): 1 function of type 0
        wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        // Code section (id = 10): 1 body
        wasm.push(0x0a);
        wasm.push((2 + body_bytes.len()) as u8);
        wasm.push(0x01);
        wasm.push(body_bytes.len() as u8);
        wasm.extend_from_slice(body_bytes);
        wasm
    }

    #[test]
    fn detects_float_instructions_in_wasm_code_section() {
        // () -> f64: f64.const 1.0; f64.const 2.0; f64.add; end
        let type_sig = [0x60, 0x00, 0x01, 0x7c];
        let body = [
            0x00, // 0 locals
            0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, // f64.const 1.0
            0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, // f64.const 2.0
            0xa0, // f64.add
            0x0b, // end
        ];
        let wasm = wasm_with_code_body(&type_sig, &body);
        let report =
            inspect_wasm_bytes("float_mod", "float.wasm", &wasm, &SorarkConfig::default()).unwrap();

        assert_eq!(report.metrics.float_instruction_count, 3);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-WASM-003")
        );

        let mut disabled_cfg = SorarkConfig::default();
        disabled_cfg.disabled_rules.push("ARK-WASM-003".to_string());
        let suppressed =
            inspect_wasm_bytes("float_mod", "float.wasm", &wasm, &disabled_cfg).unwrap();
        assert!(
            !suppressed
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-WASM-003")
        );
    }

    #[test]
    fn ignores_integer_only_wasm_code_section() {
        // () -> i64: i64.const 1; i64.const 2; i64.add; end
        let type_sig = [0x60, 0x00, 0x01, 0x7e];
        let body = [0x00, 0x42, 0x01, 0x42, 0x02, 0x7c, 0x0b];
        let wasm = wasm_with_code_body(&type_sig, &body);
        let report =
            inspect_wasm_bytes("int_mod", "int.wasm", &wasm, &SorarkConfig::default()).unwrap();

        assert_eq!(report.metrics.float_instruction_count, 0);
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-WASM-003")
        );
    }

    fn wasm_with_n_imports(n: usize) -> Vec<u8> {
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section: 1 type, func () -> void
        wasm.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
        // Import section: n imports from "env"
        let mut import_body: Vec<u8> = Vec::new();
        import_body.push(n as u8);
        for i in 0..n {
            let name = format!("f{i}");
            let name_bytes = name.as_bytes();
            import_body.push(0x03); // "env" length
            import_body.extend_from_slice(b"env");
            import_body.push(name_bytes.len() as u8);
            import_body.extend_from_slice(name_bytes);
            import_body.push(0x00); // func kind
            import_body.push(0x00); // type index 0
        }
        wasm.push(0x02); // import section id
        wasm.push(import_body.len() as u8);
        wasm.extend_from_slice(&import_body);
        wasm
    }

    #[test]
    fn ark_wasm_005_fires_when_imports_exceed_budget() {
        let wasm = wasm_with_n_imports(3);
        let cfg = SorarkConfig {
            wasm_max_host_imports: 2,
            ..Default::default()
        };
        let report = inspect_wasm_bytes("budget_mod", "budget.wasm", &wasm, &cfg).unwrap();
        assert_eq!(report.metrics.import_count, 3);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-WASM-005"),
            "expected ARK-WASM-005 when import_count(3) > budget(2)"
        );
    }

    #[test]
    fn ark_wasm_005_silent_when_imports_within_budget() {
        let wasm = wasm_with_n_imports(2);
        let cfg = SorarkConfig {
            wasm_max_host_imports: 2,
            ..Default::default()
        };
        let report = inspect_wasm_bytes("budget_mod", "budget.wasm", &wasm, &cfg).unwrap();
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-WASM-005"),
            "expected no ARK-WASM-005 when import_count(2) <= budget(2)"
        );
    }

    #[test]
    fn ark_wasm_005_suppressed_via_disabled_rules() {
        let wasm = wasm_with_n_imports(5);
        let cfg = SorarkConfig {
            wasm_max_host_imports: 1,
            disabled_rules: vec!["ARK-WASM-005".to_string()],
            ..Default::default()
        };
        let report = inspect_wasm_bytes("budget_mod", "budget.wasm", &wasm, &cfg).unwrap();
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-WASM-005"),
            "expected ARK-WASM-005 to be suppressed via disabled_rules"
        );
    }

    fn wasm_minimal_no_specs() -> Vec<u8> {
        vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
    }

    fn wasm_with_only_envmeta(protocol: u32) -> Vec<u8> {
        use stellar_xdr::{Limits, ScEnvMetaEntry, ScEnvMetaEntryInterfaceVersion, WriteXdr};
        let mut wasm = wasm_minimal_no_specs();
        let env_entry =
            ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(ScEnvMetaEntryInterfaceVersion {
                protocol,
                pre_release: 0,
            });
        let env_xdr = env_entry.to_xdr(Limits::none()).unwrap();
        // custom section
        let name = b"contractenvmetav0";
        let mut section_body = Vec::new();
        section_body.push(name.len() as u8);
        section_body.extend_from_slice(name);
        section_body.extend_from_slice(&env_xdr);
        wasm.push(0x00);
        wasm.push(section_body.len() as u8);
        wasm.extend_from_slice(&section_body);
        wasm
    }

    #[test]
    fn ark_wasm_001_reports_missing_sep48_sections_and_size_thresholds() {
        let wasm = wasm_minimal_no_specs();
        let cfg = SorarkConfig {
            wasm_warn_bytes: 1,
            wasm_max_bytes: 2,
            ..Default::default()
        };
        let report = inspect_wasm_bytes("tiny", "tiny.wasm", &wasm, &cfg).unwrap();

        let msgs: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "ARK-WASM-001")
            .collect();
        assert!(
            msgs.iter()
                .any(|d| d.severity == sorark_ir::Severity::Error && d.title.contains("Exceeds"))
        );
        assert!(msgs.iter().any(|d| d.title.contains("contractspecv0")));
        assert!(msgs.iter().any(|d| d.title.contains("contractenvmetav0")));
        // location should be present
        assert!(msgs.iter().all(|d| {
            d.span
                .as_ref()
                .is_some_and(|s| s.file == "tiny.wasm" && s.line == 1 && s.column == 1)
        }));

        // warn branch (between warn and max)
        let cfg2 = SorarkConfig {
            wasm_warn_bytes: 1,
            wasm_max_bytes: 10_000,
            ..Default::default()
        };
        let report2 =
            inspect_wasm_bytes("tiny", "tiny.wasm", &wasm_minimal_no_specs(), &cfg2).unwrap();
        let warns: Vec<_> = report2
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "ARK-WASM-001" && d.title.contains("Approaching"))
            .collect();
        assert_eq!(warns.len(), 1);
        assert_eq!(warns[0].severity, sorark_ir::Severity::Warning);
    }

    #[test]
    fn ark_wasm_001_respects_disabled_rules_and_severity_override() {
        let wasm = wasm_minimal_no_specs();
        let cfg = SorarkConfig {
            wasm_warn_bytes: 1,
            wasm_max_bytes: 2,
            disabled_rules: vec!["ARK-WASM-001".to_string()],
            ..Default::default()
        };
        let report = inspect_wasm_bytes("tiny", "tiny.wasm", &wasm, &cfg).unwrap();
        assert!(
            report
                .diagnostics
                .iter()
                .all(|d| d.rule_id != "ARK-WASM-001")
        );

        // severity override on missing-section warning (use a wasm that is small enough to avoid size but missing sections)
        let wasm2 = wasm_with_only_envmeta(22);
        let mut cfg2 = SorarkConfig {
            wasm_max_bytes: 10_000,
            wasm_warn_bytes: 10_000,
            ..Default::default()
        };
        cfg2.rules.insert(
            "ARK-WASM-001".to_string(),
            sorark_ir::RuleOverride {
                severity: Some(sorark_ir::Severity::Error),
                enabled: None,
            },
        );
        let report2 = inspect_wasm_bytes("onlyenv", "onlyenv.wasm", &wasm2, &cfg2).unwrap();
        let msgs: Vec<_> = report2
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "ARK-WASM-001")
            .collect();
        assert!(!msgs.is_empty());
        assert!(
            msgs.iter()
                .all(|d| d.severity == sorark_ir::Severity::Error)
        );
        // contractspecv0 missing should be reported, envmeta present so no envmeta diagnostic
        assert!(msgs.iter().any(|d| d.title.contains("contractspecv0")));
        assert!(!msgs.iter().any(|d| d.title.contains("contractenvmetav0")));
    }
}
