//! `ARK-DIFF-005`: Soroban environment protocol version mismatch in `contractenvmetav0`.

use crate::rule::DiffRule;
use sorark_ir::{
    Confidence, ContractModule, Diagnostic, RuleCategory, Severity, SorarkConfig, SourceOrigin,
    SourceSpan,
};

/// Compares the `contractenvmetav0` Stellar protocol version between two compiled `.wasm`
/// binaries, flagging protocol downgrades as errors and protocol advances as informational notes.
pub struct ProtocolVersionDiffRule;

impl DiffRule for ProtocolVersionDiffRule {
    fn id(&self) -> &'static str {
        "ARK-DIFF-005"
    }

    fn title(&self) -> &'static str {
        "Soroban Environment Protocol Version Mismatch"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::AbiCompatibility
    }

    fn default_severity(&self) -> Severity {
        Severity::Warning
    }

    fn check_diff(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        _config: &SorarkConfig,
    ) -> Vec<Diagnostic> {
        let (
            SourceOrigin::WasmBinary {
                protocol_version: Some(old_proto),
                ..
            },
            SourceOrigin::WasmBinary {
                path: new_path,
                protocol_version: Some(new_proto),
                ..
            },
        ) = (&old.origin, &new.origin)
        else {
            return Vec::new();
        };

        if new_proto < old_proto {
            vec![
                Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                    .confidence(Confidence::High)
                    .message(format!(
                        "WASM upgrade downgrades Soroban environment protocol version from Protocol {old_proto} (v1) to Protocol {new_proto} (v2)."
                    ))
                    .help("Compile the v2 contract with a `soroban-sdk` version targeting at least the v1 protocol version.")
                    .span(SourceSpan::new(new_path, 1, 1))
                    .build(),
            ]
        } else if new_proto > old_proto {
            vec![
                Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Info)
                    .confidence(Confidence::High)
                    .message(format!(
                        "WASM upgrade advances Soroban environment protocol requirement from Protocol {old_proto} (v1) to Protocol {new_proto} (v2)."
                    ))
                    .help(format!(
                        "Verify that the target Stellar network has upgraded to Protocol {new_proto} before executing `update_current_contract_wasm`."
                    ))
                    .span(SourceSpan::new(new_path, 1, 1))
                    .build(),
            ]
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProtocolVersionDiffRule;
    use crate::rule::DiffRule;
    use sorark_ir::{ContractModule, SorarkConfig, SourceOrigin};

    fn wasm_module(name: &str, protocol: u32) -> ContractModule {
        ContractModule::new(
            name,
            SourceOrigin::WasmBinary {
                path: format!("{name}.wasm"),
                byte_size: 256,
                protocol_version: Some(protocol),
                pre_release_version: None,
                rs_soroban_env_version: None,
                rustc_version: None,
            },
        )
    }

    #[test]
    fn triggers_on_protocol_downgrade() {
        let v1 = wasm_module("contract_v1", 21);
        let v2 = wasm_module("contract_v2", 20); // downgrade

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-DIFF-005"),
            "expected ARK-DIFF-005 for protocol downgrade, got: {diags:#?}"
        );
    }

    #[test]
    fn passes_when_protocol_matches() {
        let v1 = wasm_module("contract_v1", 21);
        let v2 = wasm_module("contract_v2", 21);

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "expected no diagnostics when protocol version is unchanged, got: {diags:#?}"
        );
    }

    #[test]
    fn passes_for_rust_source_inputs() {
        // ARK-DIFF-005 only applies to WASM binaries; Rust source modules produce no diagnostic.
        let v1 = ContractModule::new(
            "v1",
            SourceOrigin::RustSource {
                path: "v1/lib.rs".to_string(),
            },
        );
        let v2 = ContractModule::new(
            "v2",
            SourceOrigin::RustSource {
                path: "v2/lib.rs".to_string(),
            },
        );

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "expected no diagnostics for Rust source inputs, got: {diags:#?}"
        );
    }

    // --- edge cases / false-positive guards (issues #214, #216) ---

    fn wasm_module_full(
        name: &str,
        path: &str,
        protocol: Option<u32>,
        pre_release_version: Option<u32>,
        rs_soroban_env_version: Option<String>,
        rustc_version: Option<String>,
    ) -> ContractModule {
        ContractModule::new(
            name,
            SourceOrigin::WasmBinary {
                path: path.to_string(),
                byte_size: 256,
                protocol_version: protocol,
                pre_release_version,
                rs_soroban_env_version,
                rustc_version,
            },
        )
    }

    #[test]
    fn triggers_info_on_protocol_advance_edge_case() {
        let v1 = wasm_module("contract_v1", 21);
        let v2 = wasm_module("contract_v2", 22); // advance

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert_eq!(
            diags.len(),
            1,
            "expected exactly one diagnostic, got: {diags:#?}"
        );
        let d = &diags[0];
        assert_eq!(d.rule_id, "ARK-DIFF-005");
        assert_eq!(d.severity, sorark_ir::Severity::Info);
        assert!(
            d.message.contains("advances") && d.message.contains("21") && d.message.contains("22"),
            "unexpected message: {}",
            d.message
        );
    }

    #[test]
    fn no_false_positive_when_only_non_protocol_metadata_changes() {
        let v1 = wasm_module_full(
            "contract_v1",
            "a/v1.wasm",
            Some(21),
            Some(0),
            Some("21.0.0".to_string()),
            Some("1.80.0".to_string()),
        );
        let v2 = wasm_module_full(
            "contract_v2",
            "b/v2.wasm",
            Some(21), // same protocol
            Some(7),
            Some("21.0.1".to_string()),
            Some("1.81.0".to_string()),
        );

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "metadata-only changes must not trigger ARK-DIFF-005: {diags:#?}"
        );
    }

    #[test]
    fn no_false_positive_when_old_protocol_version_missing() {
        let v1 = wasm_module_full("contract_v1", "v1.wasm", None, None, None, None);
        let v2 = wasm_module("contract_v2", 21);

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "missing old protocol version must not trigger: {diags:#?}"
        );
    }

    #[test]
    fn no_false_positive_when_new_protocol_version_missing() {
        let v1 = wasm_module("contract_v1", 21);
        let v2 = wasm_module_full("contract_v2", "v2.wasm", None, None, None, None);

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "missing new protocol version must not trigger: {diags:#?}"
        );
    }

    #[test]
    fn no_false_positive_when_one_side_is_rust_source() {
        let wasm = wasm_module("contract_v1", 21);
        let rust = ContractModule::new(
            "contract_v2",
            SourceOrigin::RustSource {
                path: "v2/lib.rs".to_string(),
            },
        );

        let diags_old_wasm =
            ProtocolVersionDiffRule.check_diff(&wasm, &rust, &SorarkConfig::default());
        let diags_new_wasm =
            ProtocolVersionDiffRule.check_diff(&rust, &wasm, &SorarkConfig::default());
        assert!(
            diags_old_wasm.is_empty(),
            "mixed wasm/rust input must not trigger: {diags_old_wasm:#?}"
        );
        assert!(
            diags_new_wasm.is_empty(),
            "mixed rust/wasm input must not trigger: {diags_new_wasm:#?}"
        );
    }

    #[test]
    fn no_false_positive_when_path_or_size_differs_but_protocol_matches() {
        let v1 = ContractModule::new(
            "contract_v1",
            SourceOrigin::WasmBinary {
                path: "build/old/contract.wasm".to_string(),
                byte_size: 111,
                protocol_version: Some(21),
                pre_release_version: None,
                rs_soroban_env_version: None,
                rustc_version: None,
            },
        );
        let v2 = ContractModule::new(
            "contract_v2",
            SourceOrigin::WasmBinary {
                path: "dist/new/contract.optimized.wasm".to_string(),
                byte_size: 999,
                protocol_version: Some(21),
                pre_release_version: None,
                rs_soroban_env_version: None,
                rustc_version: None,
            },
        );

        let diags = ProtocolVersionDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "path/size differences must not trigger ARK-DIFF-005: {diags:#?}"
        );
    }
}
