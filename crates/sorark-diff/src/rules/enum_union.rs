//! `ARK-DIFF-002`: Incompatible `#[contracttype]` enum (`ScSpecUdtEnumV0`) or tagged union
//! (`ScSpecUdtUnionV0`) mutation.

use crate::rule::DiffRule;
use sorark_ir::{
    Confidence, ContractModule, Diagnostic, EnumSpec, RuleCategory, Severity, SorarkConfig,
    SourceSpan, UnionSpec,
};

/// Detects variant removals, discriminant shifts, or payload layout mutations on
/// `#[contracttype]` unit enums and tagged unions (such as `DataKey`).
pub struct EnumAndUnionLayoutDiffRule;

impl DiffRule for EnumAndUnionLayoutDiffRule {
    fn id(&self) -> &'static str {
        "ARK-DIFF-002"
    }

    fn title(&self) -> &'static str {
        "Incompatible #[contracttype] Enum or Tagged Union Mutation"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::StorageCompatibility
    }

    fn default_severity(&self) -> Severity {
        Severity::Error
    }

    fn check_diff(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        _config: &SorarkConfig,
    ) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        self.check_unit_enums(old, new, &mut out);
        self.check_tagged_unions(old, new, &mut out);
        out
    }
}

impl EnumAndUnionLayoutDiffRule {
    /// Checks unit integer enums (`ScSpecUdtEnumV0` -> `ScVal::U32`) for variant removals or
    /// discriminant changes.
    fn check_unit_enums(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        out: &mut Vec<Diagnostic>,
    ) {
        for old_e in &old.enums {
            let Some(new_e) = new.enums.iter().find(|e| e.name == old_e.name) else {
                continue;
            };
            self.compare_single_enum(old_e, new_e, out);
        }
    }

    /// Compares all variants of a single unit enum between `old_e` and `new_e`.
    fn compare_single_enum(&self, old_e: &EnumSpec, new_e: &EnumSpec, out: &mut Vec<Diagnostic>) {
        for old_v in &old_e.variants {
            match new_e.variants.iter().find(|v| v.name == old_v.name) {
                None => {
                    out.push(
                        Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                            .confidence(Confidence::High)
                            .message(format!(
                                "Enum variant `{}::{}` (discriminant `{}`) was removed in v2. Historical ledger entries storing `{}` will trap.",
                                old_e.name, old_v.name, old_v.discriminant, old_v.discriminant
                            ))
                            .help("Never remove or rename existing enum variants; deprecate them in place.")
                            .maybe_span(SourceSpan::from_optional_file(new_e.file.as_deref(), new_e.line))
                            .contract_item(format!("{}::{}", old_e.name, old_v.name))
                            .build(),
                    );
                }
                Some(new_v) if new_v.discriminant != old_v.discriminant => {
                    out.push(
                        Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                            .confidence(Confidence::High)
                            .message(format!(
                                "Enum variant `{}::{}` changed integer discriminant from `{}` in v1 to `{}` in v2, silently corrupting persisted enum state.",
                                old_e.name, old_v.name, old_v.discriminant, new_v.discriminant
                            ))
                            .help("Append new variants only at the end of the enum and pin explicit integer discriminants.")
                            .maybe_span(SourceSpan::from_optional_file(
                                new_e.file.as_deref(),
                                new_v.line.or(new_e.line),
                            ))
                            .contract_item(format!("{}::{}", old_e.name, old_v.name))
                            .build(),
                    );
                }
                Some(_) => {}
            }
        }
    }

    /// Checks tagged unions / `DataKey` enums (`ScSpecUdtUnionV0` -> `ScVec([ScSymbol(tag), ...])`)
    /// for removed variants or mutated tuple payloads.
    fn check_tagged_unions(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        out: &mut Vec<Diagnostic>,
    ) {
        for old_u in &old.unions {
            let Some(new_u) = new.unions.iter().find(|u| u.name == old_u.name) else {
                continue;
            };
            self.compare_single_union(old_u, new_u, out);
        }
    }

    /// Compares all cases of a single tagged union between `old_u` and `new_u`.
    fn compare_single_union(
        &self,
        old_u: &UnionSpec,
        new_u: &UnionSpec,
        out: &mut Vec<Diagnostic>,
    ) {
        for old_c in &old_u.cases {
            match new_u.cases.iter().find(|c| c.name == old_c.name) {
                None => {
                    out.push(
                        Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                            .confidence(Confidence::High)
                            .message(format!(
                                "Union/DataKey variant `{}::{}` was removed or renamed in v2. Any ledger entry keyed or stored under `ScSymbol(\"{}\")` becomes permanently orphaned or unreadable.",
                                old_u.name, old_c.name, old_c.name
                            ))
                            .help(format!(
                                "Keep `{}::{}` intact in v2; append new storage key variants without removing historical ones.",
                                old_u.name, old_c.name
                            ))
                            .maybe_span(SourceSpan::from_optional_file(new_u.file.as_deref(), new_u.line))
                            .contract_item(format!("{}::{}", old_u.name, old_c.name))
                            .build(),
                    );
                }
                Some(new_c) if new_c.payload != old_c.payload => {
                    let old_sig: Vec<String> =
                        old_c.payload.iter().map(ToString::to_string).collect();
                    let new_sig: Vec<String> =
                        new_c.payload.iter().map(ToString::to_string).collect();
                    out.push(
                        Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                            .confidence(Confidence::High)
                            .message(format!(
                                "Union/DataKey variant `{}::{}` changed payload layout from `({})` in v1 to `({})` in v2, breaking ledger key lookup and deserialization.",
                                old_u.name,
                                old_c.name,
                                old_sig.join(", "),
                                new_sig.join(", ")
                            ))
                            .help(format!(
                                "Create a new variant (e.g. `{}::{}V2(...)`) rather than mutating `{}::{}` in place.",
                                old_u.name, old_c.name, old_u.name, old_c.name
                            ))
                            .maybe_span(SourceSpan::from_optional_file(
                                new_u.file.as_deref(),
                                new_c.line.or(new_u.line),
                            ))
                            .contract_item(format!("{}::{}", old_u.name, old_c.name))
                            .build(),
                    );
                }
                Some(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sorark_ir::{
        ContractModule, EnumSpec, EnumVariantSpec, SorarkConfig, SourceOrigin, TypeRef,
        UnionCaseSpec, UnionSpec,
    };

    fn module(name: &str) -> ContractModule {
        ContractModule::new(
            name,
            SourceOrigin::RustSource {
                path: format!("{name}/lib.rs"),
            },
        )
    }

    fn unit_enum(name: &str, variants: &[(&str, u32)]) -> EnumSpec {
        EnumSpec {
            name: name.to_string(),
            variants: variants
                .iter()
                .map(|&(n, d)| EnumVariantSpec {
                    name: n.to_string(),
                    discriminant: d,
                    line: None,
                })
                .collect(),
            file: None,
            line: None,
        }
    }

    fn tagged_union(name: &str, cases: &[(&str, Vec<TypeRef>)]) -> UnionSpec {
        UnionSpec {
            name: name.to_string(),
            cases: cases
                .iter()
                .map(|(n, payload)| UnionCaseSpec {
                    name: (*n).to_string(),
                    payload: payload.clone(),
                    line: None,
                })
                .collect(),
            file: None,
            line: None,
        }
    }

    // --- edge cases / missed detections (issue #190) ---

    #[test]
    fn reports_all_discriminant_shifts_in_unit_enum() {
        let mut v1 = module("v1");
        v1.enums.push(unit_enum(
            "Status",
            &[("Pending", 1), ("Active", 2), ("Closed", 3)],
        ));

        let mut v2 = module("v2");
        // Two variants shifted; Pending stays stable.
        v2.enums.push(unit_enum(
            "Status",
            &[("Pending", 1), ("Active", 20), ("Closed", 30)],
        ));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert_eq!(
            diags.len(),
            2,
            "expected one diagnostic per shifted variant: {diags:#?}"
        );
        assert!(diags.iter().all(|d| d.rule_id == "ARK-DIFF-002"));
        assert!(
            diags
                .iter()
                .any(|d| d.contract_item.as_deref() == Some("Status::Active"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.contract_item.as_deref() == Some("Status::Closed"))
        );
        assert!(
            diags
                .iter()
                .all(|d| d.message.contains("changed integer discriminant"))
        );
    }

    #[test]
    fn reports_removed_variant_and_discriminant_shift_together() {
        let mut v1 = module("v1");
        v1.enums
            .push(unit_enum("Kind", &[("A", 1), ("B", 2), ("C", 3)]));

        let mut v2 = module("v2");
        // B removed, C discriminant shifted.
        v2.enums.push(unit_enum("Kind", &[("A", 1), ("C", 99)]));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert_eq!(
            diags.len(),
            2,
            "expected removal + discriminant shift: {diags:#?}"
        );
        assert!(diags.iter().any(|d| {
            d.contract_item.as_deref() == Some("Kind::B") && d.message.contains("was removed in v2")
        }));
        assert!(diags.iter().any(|d| {
            d.contract_item.as_deref() == Some("Kind::C")
                && d.message.contains("changed integer discriminant")
        }));
    }

    #[test]
    fn detects_union_payload_reorder_as_layout_mutation() {
        let mut v1 = module("v1");
        v1.unions.push(tagged_union(
            "DataKey",
            &[("Position", vec![TypeRef::Address, TypeRef::U32])],
        ));

        let mut v2 = module("v2");
        // Same types but reordered tuple payload changes positional layout.
        v2.unions.push(tagged_union(
            "DataKey",
            &[("Position", vec![TypeRef::U32, TypeRef::Address])],
        ));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert_eq!(
            diags.len(),
            1,
            "payload reorder must be reported: {diags:#?}"
        );
        assert_eq!(diags[0].rule_id, "ARK-DIFF-002");
        assert_eq!(diags[0].contract_item.as_deref(), Some("DataKey::Position"));
        assert!(diags[0].message.contains("changed payload layout"));
    }

    #[test]
    fn reports_removed_union_case_and_payload_mutation_together() {
        let mut v1 = module("v1");
        v1.unions.push(tagged_union(
            "DataKey",
            &[
                ("Admin", vec![]),
                ("Balance", vec![TypeRef::Address]),
                ("Allowance", vec![TypeRef::Address, TypeRef::Address]),
            ],
        ));

        let mut v2 = module("v2");
        v2.unions.push(tagged_union(
            "DataKey",
            &[
                ("Admin", vec![]),
                // Balance payload mutated.
                ("Balance", vec![TypeRef::Address, TypeRef::U32]),
                // Allowance removed.
            ],
        ));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert_eq!(diags.len(), 2, "expected mutation + removal: {diags:#?}");
        assert!(diags.iter().any(|d| {
            d.contract_item.as_deref() == Some("DataKey::Balance")
                && d.message.contains("changed payload layout")
        }));
        assert!(diags.iter().any(|d| {
            d.contract_item.as_deref() == Some("DataKey::Allowance")
                && d.message.contains("removed or renamed")
        }));
    }

    // --- false-positive regressions (issue #191) ---

    #[test]
    fn appending_enum_variant_with_new_discriminant_is_safe() {
        let mut v1 = module("v1");
        v1.enums
            .push(unit_enum("Status", &[("Pending", 1), ("Active", 2)]));

        let mut v2 = module("v2");
        v2.enums.push(unit_enum(
            "Status",
            &[("Pending", 1), ("Active", 2), ("Archived", 3)],
        ));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "append-only enum variant must not trigger: {diags:#?}"
        );
    }

    #[test]
    fn appending_union_case_is_safe() {
        let mut v1 = module("v1");
        v1.unions.push(tagged_union(
            "DataKey",
            &[("Admin", vec![]), ("Balance", vec![TypeRef::Address])],
        ));

        let mut v2 = module("v2");
        v2.unions.push(tagged_union(
            "DataKey",
            &[
                ("Admin", vec![]),
                ("Balance", vec![TypeRef::Address]),
                ("Allowance", vec![TypeRef::Address, TypeRef::Address]),
            ],
        ));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "append-only union case must not trigger: {diags:#?}"
        );
    }

    #[test]
    fn reordering_variants_without_changing_name_or_discriminant_is_safe() {
        let mut v1 = module("v1");
        v1.enums
            .push(unit_enum("Status", &[("Pending", 1), ("Active", 2)]));

        let mut v2 = module("v2");
        // Source order differs, but names and discriminants are unchanged.
        v2.enums
            .push(unit_enum("Status", &[("Active", 2), ("Pending", 1)]));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "reordering same discriminants must not trigger: {diags:#?}"
        );
    }

    #[test]
    fn reordering_union_cases_without_payload_changes_is_safe() {
        let mut v1 = module("v1");
        v1.unions.push(tagged_union(
            "DataKey",
            &[("Admin", vec![]), ("Balance", vec![TypeRef::Address])],
        ));

        let mut v2 = module("v2");
        v2.unions.push(tagged_union(
            "DataKey",
            &[("Balance", vec![TypeRef::Address]), ("Admin", vec![])],
        ));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "reordering unchanged union cases must not trigger: {diags:#?}"
        );
    }

    #[test]
    fn unrelated_new_enum_does_not_trigger_for_existing_enum() {
        let mut v1 = module("v1");
        v1.enums.push(unit_enum("Status", &[("Pending", 1)]));

        let mut v2 = module("v2");
        v2.enums.push(unit_enum("Status", &[("Pending", 1)]));
        v2.enums.push(unit_enum("Other", &[("X", 9)]));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "unrelated added enum must not trigger: {diags:#?}"
        );
    }

    #[test]
    fn unchanged_enum_and_union_produce_no_diagnostics() {
        let mut v1 = module("v1");
        v1.enums
            .push(unit_enum("Status", &[("Pending", 1), ("Active", 2)]));
        v1.unions.push(tagged_union(
            "DataKey",
            &[("Admin", vec![]), ("Balance", vec![TypeRef::Address])],
        ));

        let mut v2 = module("v2");
        v2.enums
            .push(unit_enum("Status", &[("Pending", 1), ("Active", 2)]));
        v2.unions.push(tagged_union(
            "DataKey",
            &[("Admin", vec![]), ("Balance", vec![TypeRef::Address])],
        ));

        let diags = EnumAndUnionLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "identical layouts must not trigger: {diags:#?}"
        );
    }
}
