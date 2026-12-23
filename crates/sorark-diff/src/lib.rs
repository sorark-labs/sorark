//! Soroban contract storage-layout (`ScVal`/`ScMap`/`ScVec`) and ABI upgrade compatibility
//! diff engine (`sorark-diff`).
//!
//! Compares two normalized [`ContractModule`](sorark_ir::ContractModule) snapshots (`v1` vs `v2`,
//! whether parsed from Rust source or decoded from `.wasm` `contractspecv0` sections) to detect
//! state-corrupting storage mutations and breaking interface changes prior to calling
//! `update_current_contract_wasm`.

pub mod report;
pub mod rule;
pub mod rules;

pub use report::{DiffReport, compare_contract_modules};
pub use rule::{DiffRule, default_diff_rules};
pub use rules::{
    AuthRegressionDiffRule, ConstructorMigrationDiffRule, EnumAndUnionLayoutDiffRule,
    ErrorEnumDiffRule, EventSchemaDiffRule, FunctionAbiDiffRule, ProtocolVersionDiffRule,
    StructLayoutDiffRule,
};

#[cfg(test)]
mod tests {
    use super::*;
    use sorark_ir::{
        ContractModule, EnumVariantSpec, ErrorEnumSpec, EventParamSpec, EventSpec,
        FunctionParamSpec, FunctionSpec, Severity, SorarkConfig, SourceOrigin, StructFieldSpec,
        StructSpec, TypeRef, UnionCaseSpec, UnionSpec,
    };

    #[test]
    fn catches_struct_field_rename_type_change_union_mutation_and_abi_breakage() {
        let mut v1 = ContractModule::new(
            "vault_v1",
            SourceOrigin::RustSource {
                path: "v1/lib.rs".to_string(),
            },
        );
        v1.structs.push(StructSpec {
            name: "UserVault".to_string(),
            fields: vec![
                StructFieldSpec {
                    name: "owner".to_string(),
                    ty: TypeRef::Address,
                    line: Some(10),
                },
                StructFieldSpec {
                    name: "collateral".to_string(),
                    ty: TypeRef::I128,
                    line: Some(11),
                },
            ],
            file: Some("v1/lib.rs".to_string()),
            line: Some(9),
        });
        v1.unions.push(UnionSpec {
            name: "DataKey".to_string(),
            cases: vec![
                UnionCaseSpec {
                    name: "Admin".to_string(),
                    payload: vec![],
                    line: Some(20),
                },
                UnionCaseSpec {
                    name: "Vault".to_string(),
                    payload: vec![TypeRef::Address],
                    line: Some(21),
                },
            ],
            file: Some("v1/lib.rs".to_string()),
            line: Some(19),
        });
        v1.error_enums.push(ErrorEnumSpec {
            name: "VaultError".to_string(),
            variants: vec![EnumVariantSpec {
                name: "InsufficientFunds".to_string(),
                discriminant: 1,
                line: Some(30),
            }],
            file: Some("v1/lib.rs".to_string()),
            line: Some(29),
        });
        v1.functions.push(FunctionSpec {
            name: "withdraw".to_string(),
            params: vec![FunctionParamSpec {
                name: "amount".to_string(),
                ty: TypeRef::I128,
            }],
            return_type: TypeRef::I128,
            file: Some("v1/lib.rs".to_string()),
            line: Some(40),
            requires_auth: None,
        });

        let mut v2 = ContractModule::new(
            "vault_v2",
            SourceOrigin::RustSource {
                path: "v2/lib.rs".to_string(),
            },
        );
        v2.structs.push(StructSpec {
            name: "UserVault".to_string(),
            fields: vec![
                StructFieldSpec {
                    name: "owner".to_string(),
                    ty: TypeRef::Symbol,
                    line: Some(10),
                },
                StructFieldSpec {
                    name: "amount".to_string(),
                    ty: TypeRef::I128,
                    line: Some(11),
                },
            ],
            file: Some("v2/lib.rs".to_string()),
            line: Some(9),
        });
        v2.unions.push(UnionSpec {
            name: "DataKey".to_string(),
            cases: vec![
                UnionCaseSpec {
                    name: "Admin".to_string(),
                    payload: vec![],
                    line: Some(20),
                },
                UnionCaseSpec {
                    name: "Vault".to_string(),
                    payload: vec![TypeRef::Address, TypeRef::U32],
                    line: Some(21),
                },
            ],
            file: Some("v2/lib.rs".to_string()),
            line: Some(19),
        });
        v2.error_enums.push(ErrorEnumSpec {
            name: "VaultError".to_string(),
            variants: vec![EnumVariantSpec {
                name: "InsufficientFunds".to_string(),
                discriminant: 2,
                line: Some(30),
            }],
            file: Some("v2/lib.rs".to_string()),
            line: Some(29),
        });
        v2.functions.push(FunctionSpec {
            name: "withdraw".to_string(),
            params: vec![FunctionParamSpec {
                name: "amount".to_string(),
                ty: TypeRef::U64,
            }],
            return_type: TypeRef::I128,
            file: Some("v2/lib.rs".to_string()),
            line: Some(40),
            requires_auth: None,
        });

        let report = compare_contract_modules(&v1, &v2, &SorarkConfig::default());
        assert!(!report.is_upgrade_safe);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-001")
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-002")
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-003")
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-004")
        );
    }

    #[test]
    fn catches_event_schema_breakage_and_constructor_change_without_migrate() {
        let mut v1 = ContractModule::new(
            "token_v1",
            SourceOrigin::RustSource {
                path: "v1/lib.rs".to_string(),
            },
        );
        v1.functions.push(FunctionSpec {
            name: "__constructor".to_string(),
            params: vec![FunctionParamSpec {
                name: "admin".to_string(),
                ty: TypeRef::Address,
            }],
            return_type: TypeRef::Void,
            file: Some("v1/lib.rs".to_string()),
            line: Some(10),
            requires_auth: None,
        });
        v1.events.push(EventSpec {
            name: "TransferEvent".to_string(),
            prefix_topics: vec!["transfer_event".to_string()],
            params: vec![
                EventParamSpec {
                    name: "from".to_string(),
                    ty: TypeRef::Address,
                    is_topic: true,
                },
                EventParamSpec {
                    name: "amount".to_string(),
                    ty: TypeRef::I128,
                    is_topic: false,
                },
            ],
            file: Some("v1/lib.rs".to_string()),
            line: Some(20),
        });

        let mut v2 = ContractModule::new(
            "token_v2",
            SourceOrigin::RustSource {
                path: "v2/lib.rs".to_string(),
            },
        );
        v2.functions.push(FunctionSpec {
            name: "__constructor".to_string(),
            params: vec![
                FunctionParamSpec {
                    name: "admin".to_string(),
                    ty: TypeRef::Address,
                },
                FunctionParamSpec {
                    name: "fee_bps".to_string(),
                    ty: TypeRef::U32,
                },
            ],
            return_type: TypeRef::Void,
            file: Some("v2/lib.rs".to_string()),
            line: Some(10),
            requires_auth: None,
        });
        v2.events.push(EventSpec {
            name: "TransferEvent".to_string(),
            prefix_topics: vec!["transfer_event".to_string()],
            params: vec![
                EventParamSpec {
                    name: "from".to_string(),
                    ty: TypeRef::Address,
                    is_topic: false,
                },
                EventParamSpec {
                    name: "amount".to_string(),
                    ty: TypeRef::I128,
                    is_topic: false,
                },
            ],
            file: Some("v2/lib.rs".to_string()),
            line: Some(20),
        });

        let report = compare_contract_modules(&v1, &v2, &SorarkConfig::default());
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-006"),
            "Expected ARK-DIFF-006, got: {:#?}",
            report.diagnostics
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-UPG-003"),
            "Expected ARK-UPG-003, got: {:#?}",
            report.diagnostics
        );
    }

    /// Builds a minimal pair of contract modules where v2 removes a v1 event,
    /// triggering ARK-DIFF-006 under the default config.
    fn make_event_removal_pair() -> (ContractModule, ContractModule) {
        let mut v1 = ContractModule::new(
            "ev_v1",
            SourceOrigin::RustSource {
                path: "v1/lib.rs".to_string(),
            },
        );
        v1.events.push(EventSpec {
            name: "PaymentEvent".to_string(),
            prefix_topics: vec!["payment".to_string()],
            params: vec![EventParamSpec {
                name: "amount".to_string(),
                ty: TypeRef::I128,
                is_topic: false,
            }],
            file: Some("v1/lib.rs".to_string()),
            line: Some(5),
        });
        let v2 = ContractModule::new(
            "ev_v2",
            SourceOrigin::RustSource {
                path: "v2/lib.rs".to_string(),
            },
        );
        (v1, v2)
    }

    #[test]
    fn ark_diff_006_disabled_via_disabled_rules_suppresses_diagnostic() {
        let (v1, v2) = make_event_removal_pair();

        // With default config the diagnostic fires.
        let default_report = compare_contract_modules(&v1, &v2, &SorarkConfig::default());
        assert!(
            default_report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-006"),
            "Expected ARK-DIFF-006 with default config, got: {:#?}",
            default_report.diagnostics
        );

        // Disable ARK-DIFF-006 via disabled_rules.
        let toml = r#"disabled_rules = ["ARK-DIFF-006"]"#;
        let config = SorarkConfig::from_toml_str(toml, "<test>").unwrap();
        let suppressed = compare_contract_modules(&v1, &v2, &config);
        assert!(
            !suppressed
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-006"),
            "ARK-DIFF-006 should be suppressed by disabled_rules, got: {:#?}",
            suppressed.diagnostics
        );
    }

    #[test]
    fn ark_diff_006_disabled_via_rules_enabled_false_suppresses_diagnostic() {
        let (v1, v2) = make_event_removal_pair();

        let toml = r#"
[rules.ARK-DIFF-006]
enabled = false
"#;
        let config = SorarkConfig::from_toml_str(toml, "<test>").unwrap();
        let report = compare_contract_modules(&v1, &v2, &config);
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-006"),
            "ARK-DIFF-006 should be suppressed by [rules] enabled = false, got: {:#?}",
            report.diagnostics
        );
    }

    #[test]
    fn ark_diff_006_severity_overridden_to_error_via_rules() {
        let (v1, v2) = make_event_removal_pair();

        // Default severity is Warning.
        let default_report = compare_contract_modules(&v1, &v2, &SorarkConfig::default());
        let default_diag = default_report
            .diagnostics
            .iter()
            .find(|d| d.rule_id == "ARK-DIFF-006")
            .expect("ARK-DIFF-006 should fire");
        assert_eq!(
            default_diag.severity,
            Severity::Warning,
            "Default severity should be Warning"
        );

        // Override severity to Error.
        let toml = r#"
[rules.ARK-DIFF-006]
severity = "error"
"#;
        let config = SorarkConfig::from_toml_str(toml, "<test>").unwrap();
        let overridden = compare_contract_modules(&v1, &v2, &config);
        let diag = overridden
            .diagnostics
            .iter()
            .find(|d| d.rule_id == "ARK-DIFF-006")
            .expect("ARK-DIFF-006 should still fire after severity override");
        assert_eq!(
            diag.severity,
            Severity::Error,
            "Severity should be overridden to Error"
        );
        // With fail_on_warnings = false (default), an Error-severity finding makes
        // is_upgrade_safe = false.
        assert!(
            !overridden.is_upgrade_safe,
            "is_upgrade_safe should be false when ARK-DIFF-006 is elevated to Error"
        );
    }

    #[test]
    fn ark_diff_006_severity_overridden_to_info_does_not_block_upgrade() {
        let (v1, v2) = make_event_removal_pair();

        let toml = r#"
[rules.ARK-DIFF-006]
severity = "info"
"#;
        let config = SorarkConfig::from_toml_str(toml, "<test>").unwrap();
        let report = compare_contract_modules(&v1, &v2, &config);
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.rule_id == "ARK-DIFF-006")
            .expect("ARK-DIFF-006 should fire");
        assert_eq!(diag.severity, Severity::Info);
        assert!(
            report.is_upgrade_safe,
            "Info-severity finding should not block upgrade"
        );
    }

    /// Builds a minimal pair where v2 renames a struct field, triggering ARK-DIFF-001.
    fn make_struct_layout_break_pair() -> (ContractModule, ContractModule) {
        let mut v1 = ContractModule::new(
            "vault_v1",
            SourceOrigin::RustSource {
                path: "v1/lib.rs".to_string(),
            },
        );
        v1.structs.push(StructSpec {
            name: "UserPosition".to_string(),
            fields: vec![
                StructFieldSpec {
                    name: "owner".to_string(),
                    ty: TypeRef::Address,
                    line: Some(10),
                },
                StructFieldSpec {
                    name: "shares".to_string(),
                    ty: TypeRef::I128,
                    line: Some(11),
                },
            ],
            file: Some("v1/lib.rs".to_string()),
            line: Some(9),
        });

        let mut v2 = ContractModule::new(
            "vault_v2",
            SourceOrigin::RustSource {
                path: "v2/lib.rs".to_string(),
            },
        );
        v2.structs.push(StructSpec {
            name: "UserPosition".to_string(),
            fields: vec![
                StructFieldSpec {
                    name: "owner".to_string(),
                    ty: TypeRef::Address,
                    line: Some(10),
                },
                StructFieldSpec {
                    name: "balance".to_string(),
                    ty: TypeRef::I128,
                    line: Some(11),
                },
            ],
            file: Some("v2/lib.rs".to_string()),
            line: Some(9),
        });
        (v1, v2)
    }

    #[test]
    fn ark_diff_001_disabled_via_disabled_rules_suppresses_diagnostic() {
        let (v1, v2) = make_struct_layout_break_pair();

        let default_report = compare_contract_modules(&v1, &v2, &SorarkConfig::default());
        assert!(
            default_report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-001"),
            "Expected ARK-DIFF-001 with default config, got: {:#?}",
            default_report.diagnostics
        );

        let config =
            SorarkConfig::from_toml_str(r#"disabled_rules = ["ARK-DIFF-001"]"#, "<test>").unwrap();
        let suppressed = compare_contract_modules(&v1, &v2, &config);
        assert!(
            !suppressed
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-001"),
            "ARK-DIFF-001 should be suppressed by disabled_rules, got: {:#?}",
            suppressed.diagnostics
        );
    }

    #[test]
    fn ark_diff_001_disabled_via_rules_enabled_false_suppresses_diagnostic() {
        let (v1, v2) = make_struct_layout_break_pair();

        let config = SorarkConfig::from_toml_str(
            r#"
[rules.ARK-DIFF-001]
enabled = false
"#,
            "<test>",
        )
        .unwrap();
        let report = compare_contract_modules(&v1, &v2, &config);
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.rule_id == "ARK-DIFF-001"),
            "ARK-DIFF-001 should be suppressed by [rules] enabled = false, got: {:#?}",
            report.diagnostics
        );
    }

    #[test]
    fn ark_diff_001_severity_override_is_applied() {
        let (v1, v2) = make_struct_layout_break_pair();

        let default_report = compare_contract_modules(&v1, &v2, &SorarkConfig::default());
        let default_diag = default_report
            .diagnostics
            .iter()
            .find(|d| d.rule_id == "ARK-DIFF-001")
            .expect("ARK-DIFF-001 should fire");
        assert_eq!(default_diag.severity, Severity::Error);

        let config = SorarkConfig::from_toml_str(
            r#"
[rules.ARK-DIFF-001]
severity = "warning"
"#,
            "<test>",
        )
        .unwrap();
        let report = compare_contract_modules(&v1, &v2, &config);
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.rule_id == "ARK-DIFF-001")
            .expect("ARK-DIFF-001 should still fire after severity override");
        assert_eq!(diag.severity, Severity::Warning);
        assert!(
            report.is_upgrade_safe,
            "Warning-severity ARK-DIFF-001 should not block upgrade when fail_on_warnings is false"
        );
    }
}
