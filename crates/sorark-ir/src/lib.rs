//! Normalized Soroban Contract Intermediate Representation (`sorark-ir`).
//!
//! This crate defines the source-agnostic data structures shared across SORARK's
//! Rust AST analyzer (`sorark-ast`), WebAssembly SEP-0048 XDR decoder (`sorark-wasm`),
//! and upgrade compatibility diff engine (`sorark-diff`).

pub mod config;
pub mod diagnostic;
pub mod model;
pub mod quick_fix;

pub use config::{
    ConfigError, DEFAULT_WASM_WARN_BYTES, MAINNET_LEDGER_ENTRY_MAX_BYTES, MAINNET_MAX_ENTRY_TTL,
    MAINNET_MIN_PERSISTENT_ENTRY_TTL, MAINNET_MIN_TEMP_ENTRY_TTL, RuleOverride, SorarkConfig,
};
pub use diagnostic::{
    Confidence, Diagnostic, DiagnosticBuilder, RuleCategory, RuleDescriptor, Severity, SourceSpan,
    builtin_rule_catalog, find_rule_descriptor,
};
pub use model::{
    ContractModule, EnumSpec, EnumVariantSpec, ErrorEnumSpec, EventParamSpec, EventSpec,
    FootprintEstimator, FunctionParamSpec, FunctionSpec, SEP_RULE_IDS, SepEntrypoint,
    SepInterfaceSpec, SourceOrigin, StorageTier, StructFieldSpec, StructSpec, TupleStructSpec,
    TypeRef, UnionCaseSpec, UnionSpec, check_sep_interface, check_sep40_conformance,
    check_sep41_conformance, check_sep050_conformance, estimate_sc_symbol_xdr_bytes,
};
pub use quick_fix::{
    QuickFix, extend_ttl_quick_fix, quick_fixes_for, remediation_quick_fix,
    render_suggested_patches, require_auth_upgrade_quick_fix, sorark_ignore_quick_fix,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_and_transitive_unbounded_type_detection_works() {
        let mut module = ContractModule::new(
            "vault",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );

        module.structs.push(StructSpec {
            name: "UserPosition".to_string(),
            fields: vec![
                StructFieldSpec {
                    name: "owner".to_string(),
                    ty: TypeRef::Address,
                    line: Some(10),
                },
                StructFieldSpec {
                    name: "history".to_string(),
                    ty: TypeRef::Vec(Box::new(TypeRef::I128)),
                    line: Some(11),
                },
            ],
            file: None,
            line: Some(9),
        });

        module.structs.push(StructSpec {
            name: "VaultState".to_string(),
            fields: vec![StructFieldSpec {
                name: "featured_position".to_string(),
                ty: TypeRef::Custom("UserPosition".to_string()),
                line: Some(20),
            }],
            file: None,
            line: Some(19),
        });

        module.structs.push(StructSpec {
            name: "FixedConfig".to_string(),
            fields: vec![
                StructFieldSpec {
                    name: "admin".to_string(),
                    ty: TypeRef::Address,
                    line: Some(30),
                },
                StructFieldSpec {
                    name: "fee_bps".to_string(),
                    ty: TypeRef::U32,
                    line: Some(31),
                },
            ],
            file: None,
            line: Some(29),
        });

        assert!(module.is_type_transitively_unbounded(&TypeRef::Custom("VaultState".to_string())));
        let reason = module
            .unbounded_reason_chain(&TypeRef::Custom("VaultState".to_string()))
            .unwrap();
        assert!(reason.contains("VaultState"));
        assert!(reason.contains("UserPosition"));
        assert!(reason.contains("Vec<i128>"));

        assert!(
            !module.is_type_transitively_unbounded(&TypeRef::Custom("FixedConfig".to_string()))
        );
    }

    #[test]
    fn config_parses_default_template_and_rule_filters() {
        let cfg = SorarkConfig::from_toml_str(SorarkConfig::default_toml_template(), "sorark.toml")
            .unwrap();
        assert_eq!(cfg.max_entry_ttl, 3_110_400);
        assert!(cfg.is_rule_enabled("ARK-STOR-001"));
    }

    #[test]
    fn config_supports_per_rule_severity_and_enabled_overrides() {
        let toml_raw = r#"
            [rules.ARK-STOR-002]
            severity = "error"

            [rules.ARK-UPG-002]
            enabled = false
        "#;
        let cfg = SorarkConfig::from_toml_str(toml_raw, "sorark.toml").unwrap();
        assert!(!cfg.is_rule_enabled("ARK-UPG-002"));
        assert_eq!(
            cfg.effective_severity("ARK-STOR-002", Severity::Warning),
            Severity::Error
        );
        assert!(find_rule_descriptor("ARK-STOR-005").is_some());
        assert_eq!(builtin_rule_catalog().len(), 33);
    }

    #[test]
    fn xdr_footprint_estimator_calculates_exact_struct_byte_size() {
        let mut module = ContractModule::new(
            "oracle",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        module.structs.push(StructSpec {
            name: "PriceFeed".to_string(),
            fields: vec![
                StructFieldSpec {
                    name: "admin".to_string(),
                    ty: TypeRef::Address,
                    line: Some(10),
                },
                StructFieldSpec {
                    name: "price".to_string(),
                    ty: TypeRef::I128,
                    line: Some(11),
                },
                StructFieldSpec {
                    name: "blob".to_string(),
                    ty: TypeRef::BytesN(1024),
                    line: Some(12),
                },
            ],
            file: Some("src/lib.rs".to_string()),
            line: Some(9),
        });

        let estimated = module
            .estimate_type_xdr_bytes(&TypeRef::Custom("PriceFeed".to_string()))
            .unwrap();
        // ScMap header (12) + ScSymbol("admin" -> 16) + ScSymbol("price" -> 16) + ScSymbol("blob" -> 12) + Address(40) + I128(20) + BytesN(1024 -> 1032) = 1148
        assert_eq!(estimated, 1148);
    }

    #[test]
    fn sep41_conformance_checker_flags_missing_and_mistyped_token_methods() {
        let mut module = ContractModule::new(
            "partial_token",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        // `balance` returning `U64` instead of required `I128`
        module.functions.push(FunctionSpec {
            name: "balance".to_string(),
            params: vec![FunctionParamSpec {
                name: "id".to_string(),
                ty: TypeRef::Address,
            }],
            return_type: TypeRef::U64,
            file: Some("src/lib.rs".to_string()),
            line: Some(15),
            requires_auth: None,
        });

        let diags = check_sep41_conformance(&module, &SorarkConfig::default());
        assert_eq!(diags.len(), 13);
        assert!(diags.iter().all(|d| d.rule_id == "ARK-SEP-041"));
        assert!(diags.iter().any(|d| {
            d.message
                .contains("does not match the SEP-41 specification")
        }));
    }

    #[test]
    fn sep41_event_checker_flags_missing_token_events() {
        use crate::model::FunctionSpec;

        // Module with all 10 SEP-41 methods but NO events.
        let mut module = ContractModule::new(
            "token_no_events",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        // Add minimal correct SEP-41 functions so only event diagnostics fire.
        for name in &[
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
            module.functions.push(FunctionSpec {
                name: name.to_string(),
                params: vec![],
                return_type: TypeRef::Void,
                file: None,
                line: None,
                requires_auth: None,
            });
        }

        let diags = check_sep41_conformance(&module, &SorarkConfig::default());
        let event_diags: Vec<_> = diags
            .iter()
            .filter(|d| d.message.contains("event"))
            .collect();
        assert_eq!(
            event_diags.len(),
            3,
            "Expected 3 missing-event warnings, got: {diags:#?}"
        );
        assert!(event_diags.iter().any(|d| d.message.contains("transfer")));
        assert!(event_diags.iter().any(|d| d.message.contains("approve")));
        assert!(event_diags.iter().any(|d| d.message.contains("burn")));
    }

    #[test]
    fn sep41_event_checker_passes_when_events_declared() {
        use crate::model::{EventParamSpec, EventSpec, FunctionSpec};

        let mut module = ContractModule::new(
            "good_token",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        for name in &[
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
            module.functions.push(FunctionSpec {
                name: name.to_string(),
                params: vec![],
                return_type: TypeRef::Void,
                file: None,
                line: None,
                requires_auth: None,
            });
        }
        // Add the three required events via contractevent structs.
        for event_name in &["Transfer", "Approve", "Burn"] {
            module.events.push(EventSpec {
                name: event_name.to_string(),
                prefix_topics: vec![event_name.to_lowercase()],
                params: vec![EventParamSpec {
                    name: "amount".to_string(),
                    ty: TypeRef::I128,
                    is_topic: false,
                }],
                file: None,
                line: None,
            });
        }

        let diags = check_sep41_conformance(&module, &SorarkConfig::default());
        let event_diags: Vec<_> = diags
            .iter()
            .filter(|d| d.message.contains("event"))
            .collect();
        assert!(
            event_diags.is_empty(),
            "Expected no event warnings, got: {event_diags:#?}"
        );
    }

    // ---------------------------------------------------------------------
    // ARK-SEP-041 false-positive regression tests: safe inputs that resemble
    // violations and must not be reported.
    // ---------------------------------------------------------------------

    fn sep41_function(name: &str, params: &[(&str, TypeRef)], ret: TypeRef) -> FunctionSpec {
        FunctionSpec {
            name: name.to_string(),
            params: params
                .iter()
                .map(|(param_name, ty)| FunctionParamSpec {
                    name: (*param_name).to_string(),
                    ty: ty.clone(),
                })
                .collect(),
            return_type: ret,
            file: Some("src/lib.rs".to_string()),
            line: Some(1),
            requires_auth: None,
        }
    }

    /// The 10 SEP-41 entrypoints with the exact required types. `n` supplies the
    /// parameter names by position, so tests can vary names without changing types.
    fn conformant_sep41_functions(n: [&str; 4]) -> Vec<FunctionSpec> {
        use TypeRef::{Address, I128, String as Str, U32, Void};
        vec![
            sep41_function("allowance", &[(n[0], Address), (n[1], Address)], I128),
            sep41_function(
                "approve",
                &[(n[0], Address), (n[1], Address), (n[2], I128), (n[3], U32)],
                Void,
            ),
            sep41_function("balance", &[(n[0], Address)], I128),
            sep41_function(
                "transfer",
                &[(n[0], Address), (n[1], Address), (n[2], I128)],
                Void,
            ),
            sep41_function(
                "transfer_from",
                &[
                    (n[0], Address),
                    (n[1], Address),
                    (n[2], Address),
                    (n[3], I128),
                ],
                Void,
            ),
            sep41_function("burn", &[(n[0], Address), (n[1], I128)], Void),
            sep41_function(
                "burn_from",
                &[(n[0], Address), (n[1], Address), (n[2], I128)],
                Void,
            ),
            sep41_function("decimals", &[], U32),
            sep41_function("name", &[], Str),
            sep41_function("symbol", &[], Str),
        ]
    }

    fn sep41_event(name: &str, prefix_topics: &[&str]) -> EventSpec {
        EventSpec {
            name: name.to_string(),
            prefix_topics: prefix_topics.iter().map(|t| (*t).to_string()).collect(),
            params: vec![],
            file: None,
            line: None,
        }
    }

    fn sep41_module(functions: Vec<FunctionSpec>, events: Vec<EventSpec>) -> ContractModule {
        let mut module = ContractModule::new(
            "safe_token",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        module.functions = functions;
        module.events = events;
        module
    }

    #[test]
    fn sep41_fully_conformant_token_produces_no_diagnostics() {
        let module = sep41_module(
            conformant_sep41_functions(["from", "to", "amount", "expiration_ledger"]),
            vec![
                sep41_event("Transfer", &["transfer"]),
                sep41_event("Approve", &["approve"]),
                sep41_event("Burn", &["burn"]),
            ],
        );
        let diags = check_sep41_conformance(&module, &SorarkConfig::default());
        assert!(diags.is_empty(), "expected no diagnostics, got: {diags:#?}");
    }

    #[test]
    fn sep41_ignores_parameter_names_and_extra_entrypoints() {
        // Only types are compared, so renamed parameters are safe. Extra functions
        // with look-alike names (`mint`, `balance_of`, `burn_all`, ...) are not
        // SEP-41 entrypoints and must not be treated as mismatches.
        let mut functions = conformant_sep41_functions(["owner", "recipient", "value", "deadline"]);
        functions.push(sep41_function(
            "mint",
            &[("to", TypeRef::Address), ("amount", TypeRef::I128)],
            TypeRef::Void,
        ));
        functions.push(sep41_function(
            "balance_of",
            &[("id", TypeRef::Address)],
            TypeRef::U64,
        ));
        functions.push(sep41_function(
            "burn_all",
            &[("from", TypeRef::Address)],
            TypeRef::Void,
        ));
        functions.push(sep41_function("total_supply", &[], TypeRef::I128));
        let module = sep41_module(
            functions,
            vec![
                sep41_event("Transfer", &["transfer"]),
                sep41_event("Approve", &["approve"]),
                sep41_event("Burn", &["burn"]),
            ],
        );
        let diags = check_sep41_conformance(&module, &SorarkConfig::default());
        assert!(diags.is_empty(), "expected no diagnostics, got: {diags:#?}");
    }

    #[test]
    fn sep41_accepts_event_name_and_topic_variants() {
        // `TransferEvent` / `ApproveEvent` match by struct name, and `BURN` as a
        // prefix topic matches case-insensitively even with an unrelated struct name.
        let module = sep41_module(
            conformant_sep41_functions(["from", "to", "amount", "expiration_ledger"]),
            vec![
                sep41_event("TransferEvent", &[]),
                sep41_event("ApproveEvent", &[]),
                sep41_event("Destroyed", &["BURN"]),
            ],
        );
        let diags = check_sep41_conformance(&module, &SorarkConfig::default());
        assert!(diags.is_empty(), "expected no diagnostics, got: {diags:#?}");
    }

    #[test]
    fn diagnostic_builder_constructs_complete_finding() {
        let diag = Diagnostic::builder(
            "ARK-STOR-001",
            "Unbounded Collection",
            RuleCategory::StorageSafety,
            Severity::Error,
        )
        .message("Map in instance storage")
        .help("Move to persistent storage")
        .span(SourceSpan::new("src/lib.rs", 12, 5).with_snippet("env.storage().instance()"))
        .contract_item("init")
        .build();

        assert_eq!(diag.rule_id, "ARK-STOR-001");
        assert_eq!(diag.severity, Severity::Error);
        assert_eq!(diag.span.as_ref().unwrap().line, 12);
    }
}
