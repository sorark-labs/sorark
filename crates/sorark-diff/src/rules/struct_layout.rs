//! `ARK-DIFF-001`: Incompatible `#[contracttype]` struct (`ScMap`) or tuple struct (`ScVec`)
//! storage layout mutation.

use crate::rule::DiffRule;
use sorark_ir::{
    Confidence, ContractModule, Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan,
    StructSpec, TupleStructSpec,
};

/// Detects breaking field renames, removals, additions, type changes, or representation changes
/// on `#[contracttype]` structs and tuple structs across contract upgrades.
pub struct StructLayoutDiffRule;

impl DiffRule for StructLayoutDiffRule {
    fn id(&self) -> &'static str {
        "ARK-DIFF-001"
    }

    fn title(&self) -> &'static str {
        "Incompatible #[contracttype] Struct Storage Layout Mutation"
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
        self.check_named_structs(old, new, &mut out);
        self.check_tuple_structs(old, new, &mut out);
        out
    }
}

impl StructLayoutDiffRule {
    /// Compares named `#[contracttype]` structs (serialized on-chain as `ScMap` keyed by `ScSymbol`).
    fn check_named_structs(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        out: &mut Vec<Diagnostic>,
    ) {
        for old_s in &old.structs {
            let Some(new_s) = new.structs.iter().find(|s| s.name == old_s.name) else {
                self.check_struct_converted_to_tuple(old_s, new, out);
                continue;
            };

            self.check_removed_or_changed_fields(old_s, new_s, out);
            self.check_added_fields(old_s, new_s, out);
        }
    }

    /// Detects when a named struct (`ScMap`) in `v1` was converted into a positional tuple struct
    /// (`ScVec`) in `v2`.
    fn check_struct_converted_to_tuple(
        &self,
        old_s: &StructSpec,
        new: &ContractModule,
        out: &mut Vec<Diagnostic>,
    ) {
        let Some(new_ts) = new.tuple_structs.iter().find(|t| t.name == old_s.name) else {
            return;
        };

        out.push(
            Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                .confidence(Confidence::High)
                .message(format!(
                    "#[contracttype] struct `{}` changed representation from named struct (`ScMap`) in v1 to tuple struct (`ScVec`) in v2. Existing on-chain ledger entries will trap on deserialization.",
                    old_s.name
                ))
                .help("Keep the struct as a named-field struct or create a new versioned type (e.g. `StateV2`).")
                . maybe_span(SourceSpan::from_optional_file(new_ts.file.as_deref(), new_ts.line))
                .contract_item(old_s.name.clone())
                .build(),
        );
    }

    /// Checks whether any field from `old_s` was removed, renamed, or had its type mutated in `new_s`.
    fn check_removed_or_changed_fields(
        &self,
        old_s: &StructSpec,
        new_s: &StructSpec,
        out: &mut Vec<Diagnostic>,
    ) {
        for old_field in &old_s.fields {
            match new_s.fields.iter().find(|f| f.name == old_field.name) {
                None => {
                    out.push(
                        Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                            .confidence(Confidence::High)
                            .message(format!(
                                "Field `{}.{}` (type `{}`) was removed or renamed in v2. Because Soroban serializes named `#[contracttype]` structs as `ScMap` keyed by `ScSymbol(\"{}\")`, reading or migrating historical entries without this key breaks storage compatibility.",
                                old_s.name, old_field.name, old_field.ty, old_field.name
                            ))
                            .help(format!(
                                "Retain field `{}.{}: {}` or introduce a versioned struct (`{}V2`) and migrate state explicitly.",
                                old_s.name, old_field.name, old_field.ty, old_s.name
                            ))
                            .maybe_span(SourceSpan::from_optional_file(new_s.file.as_deref(), new_s.line))
                            .contract_item(format!("{}.{}", old_s.name, old_field.name))
                            .build(),
                    );
                }
                Some(new_field) if new_field.ty != old_field.ty => {
                    out.push(
                        Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                            .confidence(Confidence::High)
                            .message(format!(
                                "Field `{}.{}` changed type from `{}` in v1 to `{}` in v2. Deserializing existing `ScMap` ledger entries will trap due to `ScVal` type mismatch.",
                                old_s.name, old_field.name, old_field.ty, new_field.ty
                            ))
                            .help(format!(
                                "Restore `{}.{}` to `{}` or migrate storage entries via a versioned `DataKey`.",
                                old_s.name, old_field.name, old_field.ty
                            ))
                            .maybe_span(SourceSpan::from_optional_file(
                                new_s.file.as_deref(),
                                new_field.line.or(new_s.line),
                            ))
                            .contract_item(format!("{}.{}", old_s.name, old_field.name))
                            .build(),
                    );
                }
                Some(_) => {}
            }
        }
    }

    /// Checks whether any new fields were added to `new_s` that did not exist in `old_s`.
    fn check_added_fields(
        &self,
        old_s: &StructSpec,
        new_s: &StructSpec,
        out: &mut Vec<Diagnostic>,
    ) {
        for new_field in &new_s.fields {
            if !old_s.fields.iter().any(|f| f.name == new_field.name) {
                out.push(
                    Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                        .confidence(Confidence::High)
                        .message(format!(
                            "Struct `{}` added new field `{}` (`{}`) in v2. Historical on-chain `ScMap` entries persisted by v1 do not contain key `ScSymbol(\"{}\")` and will fail deserialization unless migrated.",
                            new_s.name, new_field.name, new_field.ty, new_field.name
                        ))
                        .help(format!(
                            "Wrap state in a versioned `DataKey` variant (e.g. `StateV2({}V2)`) and migrate v1 entries cleanly.",
                            new_s.name
                        ))
                        .maybe_span(SourceSpan::from_optional_file(
                            new_s.file.as_deref(),
                            new_field.line.or(new_s.line),
                        ))
                        .contract_item(format!("{}.{}", new_s.name, new_field.name))
                        .build(),
                );
            }
        }
    }

    /// Compares positional `#[contracttype]` tuple structs (serialized on-chain as `ScVec`).
    fn check_tuple_structs(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        out: &mut Vec<Diagnostic>,
    ) {
        for old_ts in &old.tuple_structs {
            let Some(new_ts) = new.tuple_structs.iter().find(|t| t.name == old_ts.name) else {
                self.check_tuple_converted_to_struct(old_ts, new, out);
                continue;
            };
            self.compare_single_tuple_struct(old_ts, new_ts, out);
        }
    }

    /// Detects when a tuple struct (`ScVec`) in `v1` was converted into a named struct (`ScMap`)
    /// in `v2`.
    fn check_tuple_converted_to_struct(
        &self,
        old_ts: &TupleStructSpec,
        new: &ContractModule,
        out: &mut Vec<Diagnostic>,
    ) {
        let Some(new_s) = new.structs.iter().find(|s| s.name == old_ts.name) else {
            return;
        };

        out.push(
            Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                .confidence(Confidence::High)
                .message(format!(
                    "#[contracttype] struct `{}` changed representation from tuple struct (`ScVec`) in v1 to named struct (`ScMap`) in v2. Existing on-chain ledger entries will trap on deserialization.",
                    old_ts.name
                ))
                .help("Keep the struct as a tuple struct or create a new versioned type (e.g. `StateV2`).")
                .maybe_span(SourceSpan::from_optional_file(new_s.file.as_deref(), new_s.line))
                .contract_item(old_ts.name.clone())
                .build(),
        );
    }

    /// Checks a single tuple struct pair for element count or positional type changes.
    fn compare_single_tuple_struct(
        &self,
        old_ts: &TupleStructSpec,
        new_ts: &TupleStructSpec,
        out: &mut Vec<Diagnostic>,
    ) {
        if old_ts.fields.len() != new_ts.fields.len() {
            out.push(
                Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                    .confidence(Confidence::High)
                    .message(format!(
                        "Tuple struct `{}` changed element count from {} in v1 to {} in v2 (`ScVec` length mismatch).",
                        old_ts.name,
                        old_ts.fields.len(),
                        new_ts.fields.len()
                    ))
                    .help("Keep positional tuple struct arity identical across upgrades.")
                    .maybe_span(SourceSpan::from_optional_file(new_ts.file.as_deref(), new_ts.line))
                    .contract_item(old_ts.name.clone())
                    .build(),
            );
            return;
        }

        for (idx, (old_ty, new_ty)) in old_ts.fields.iter().zip(new_ts.fields.iter()).enumerate() {
            if old_ty != new_ty {
                out.push(
                    Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                        .confidence(Confidence::High)
                        .message(format!(
                            "Tuple struct `{}` element `.{idx}` changed type from `{old_ty}` in v1 to `{new_ty}` in v2.",
                            old_ts.name
                        ))
                        .help("Preserve positional element types in tuple structs stored on-chain.")
                        .maybe_span(SourceSpan::from_optional_file(new_ts.file.as_deref(), new_ts.line))
                        .contract_item(format!("{}.{idx}", old_ts.name))
                        .build(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::StructLayoutDiffRule;
    use crate::rule::DiffRule;
    use sorark_ir::{
        ContractModule, SorarkConfig, SourceOrigin, StructFieldSpec, StructSpec, TupleStructSpec,
        TypeRef,
    };

    fn rs_module(name: &str) -> ContractModule {
        ContractModule::new(
            name,
            SourceOrigin::RustSource {
                path: format!("{name}/lib.rs"),
            },
        )
    }

    fn named_struct(name: &str, fields: &[(&str, TypeRef)]) -> StructSpec {
        StructSpec {
            name: name.to_string(),
            fields: fields
                .iter()
                .enumerate()
                .map(|(i, (n, ty))| StructFieldSpec {
                    name: (*n).to_string(),
                    ty: ty.clone(),
                    line: Some(i + 10),
                })
                .collect(),
            file: Some("lib.rs".to_string()),
            line: Some(5),
        }
    }

    fn tuple_struct(name: &str, fields: &[TypeRef]) -> TupleStructSpec {
        TupleStructSpec {
            name: name.to_string(),
            fields: fields.to_vec(),
            file: Some("lib.rs".to_string()),
            line: Some(5),
        }
    }

    // --- minimal fixture pair (issue #185) ---

    #[test]
    fn triggers_on_named_struct_field_mutation() {
        let mut v1 = rs_module("vault_v1");
        v1.structs.push(named_struct(
            "UserVault",
            &[("owner", TypeRef::Address), ("collateral", TypeRef::I128)],
        ));

        let mut v2 = rs_module("vault_v2");
        // Vulnerable: field renamed + type changed + new field added.
        v2.structs.push(named_struct(
            "UserVault",
            &[
                ("owner", TypeRef::Symbol),
                ("amount", TypeRef::I128),
                ("bonus", TypeRef::I128),
            ],
        ));

        let diags = StructLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-DIFF-001"),
            "expected ARK-DIFF-001 for incompatible struct layout mutation, got: {diags:#?}"
        );
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("collateral")
                    && d.message.contains("removed or renamed")),
            "expected removed/renamed field diagnostic, got: {diags:#?}"
        );
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("owner") && d.message.contains("changed type")),
            "expected type-change diagnostic, got: {diags:#?}"
        );
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("bonus") && d.message.contains("added new field")),
            "expected added-field diagnostic, got: {diags:#?}"
        );
    }

    #[test]
    fn passes_when_struct_layout_is_unchanged() {
        let mut v1 = rs_module("vault_v1");
        v1.structs.push(named_struct(
            "UserVault",
            &[("owner", TypeRef::Address), ("collateral", TypeRef::I128)],
        ));

        let mut v2 = rs_module("vault_v2");
        v2.structs.push(named_struct(
            "UserVault",
            &[("owner", TypeRef::Address), ("collateral", TypeRef::I128)],
        ));

        let diags = StructLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "expected no diagnostics for unchanged struct layout, got: {diags:#?}"
        );
    }

    #[test]
    fn triggers_on_named_to_tuple_representation_change() {
        let mut v1 = rs_module("v1");
        v1.structs.push(named_struct(
            "State",
            &[("owner", TypeRef::Address), ("amount", TypeRef::I128)],
        ));

        let mut v2 = rs_module("v2");
        v2.tuple_structs
            .push(tuple_struct("State", &[TypeRef::Address, TypeRef::I128]));

        let diags = StructLayoutDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| {
                d.rule_id == "ARK-DIFF-001"
                    && d.message.contains("named struct (`ScMap`)")
                    && d.message.contains("tuple struct (`ScVec`)")
            }),
            "expected representation-change diagnostic, got: {diags:#?}"
        );
    }

    fn diff(v1: &ContractModule, v2: &ContractModule) -> Vec<sorark_ir::Diagnostic> {
        StructLayoutDiffRule.check_diff(v1, v2, &SorarkConfig::default())
    }

    fn single_field_pair(old_ty: TypeRef, new_ty: TypeRef) -> (ContractModule, ContractModule) {
        let mut v1 = rs_module("v1");
        v1.structs.push(named_struct("State", &[("value", old_ty)]));
        let mut v2 = rs_module("v2");
        v2.structs.push(named_struct("State", &[("value", new_ty)]));
        (v1, v2)
    }

    // --- edge-case detections (issue #182) ---

    #[test]
    fn triggers_on_tuple_to_named_representation_change() {
        let mut v1 = rs_module("v1");
        v1.tuple_structs
            .push(tuple_struct("State", &[TypeRef::Address, TypeRef::I128]));

        let mut v2 = rs_module("v2");
        v2.structs.push(named_struct(
            "State",
            &[("owner", TypeRef::Address), ("amount", TypeRef::I128)],
        ));

        let diags = diff(&v1, &v2);
        assert_eq!(diags.len(), 1, "got: {diags:#?}");
        assert!(
            diags[0].message.contains("tuple struct (`ScVec`) in v1")
                && diags[0].message.contains("named struct (`ScMap`) in v2"),
            "got: {diags:#?}"
        );
        assert_eq!(diags[0].contract_item.as_deref(), Some("State"));
    }

    #[test]
    fn triggers_on_tuple_struct_arity_change() {
        let mut v1 = rs_module("v1");
        v1.tuple_structs
            .push(tuple_struct("Pair", &[TypeRef::Address, TypeRef::I128]));
        let mut v2 = rs_module("v2");
        v2.tuple_structs.push(tuple_struct(
            "Pair",
            &[TypeRef::Address, TypeRef::I128, TypeRef::U32],
        ));

        let diags = diff(&v1, &v2);
        assert_eq!(diags.len(), 1, "got: {diags:#?}");
        assert!(
            diags[0]
                .message
                .contains("changed element count from 2 in v1 to 3 in v2"),
            "got: {diags:#?}"
        );
    }

    #[test]
    fn triggers_on_tuple_struct_positional_swap() {
        let mut v1 = rs_module("v1");
        v1.tuple_structs
            .push(tuple_struct("Pair", &[TypeRef::U32, TypeRef::I128]));
        let mut v2 = rs_module("v2");
        v2.tuple_structs
            .push(tuple_struct("Pair", &[TypeRef::I128, TypeRef::U32]));

        let diags = diff(&v1, &v2);
        assert_eq!(diags.len(), 2, "got: {diags:#?}");
        let items: Vec<_> = diags
            .iter()
            .filter_map(|d| d.contract_item.as_deref())
            .collect();
        assert_eq!(items, ["Pair.0", "Pair.1"]);
    }

    #[test]
    fn triggers_on_nested_generic_type_changes() {
        let cases = [
            (
                TypeRef::Vec(Box::new(TypeRef::U32)),
                TypeRef::Vec(Box::new(TypeRef::U64)),
            ),
            (TypeRef::Option(Box::new(TypeRef::I128)), TypeRef::I128),
            (
                TypeRef::Map {
                    key: Box::new(TypeRef::Address),
                    value: Box::new(TypeRef::I128),
                },
                TypeRef::Map {
                    key: Box::new(TypeRef::Address),
                    value: Box::new(TypeRef::U128),
                },
            ),
            (TypeRef::BytesN(32), TypeRef::BytesN(64)),
            (
                TypeRef::Custom("ConfigV1".into()),
                TypeRef::Custom("ConfigV2".into()),
            ),
        ];

        for (old_ty, new_ty) in cases {
            let (v1, v2) = single_field_pair(old_ty.clone(), new_ty.clone());
            let diags = diff(&v1, &v2);
            assert_eq!(
                diags.len(),
                1,
                "expected one diagnostic for `{old_ty}` -> `{new_ty}`, got: {diags:#?}"
            );
            assert!(diags[0].message.contains("changed type"), "got: {diags:#?}");
        }
    }

    #[test]
    fn triggers_on_rename_that_keeps_the_same_type() {
        let mut v1 = rs_module("v1");
        v1.structs
            .push(named_struct("State", &[("balance", TypeRef::I128)]));
        let mut v2 = rs_module("v2");
        v2.structs
            .push(named_struct("State", &[("amount", TypeRef::I128)]));

        let diags = diff(&v1, &v2);
        assert_eq!(diags.len(), 2, "got: {diags:#?}");
        assert!(
            diags
                .iter()
                .any(|d| d.contract_item.as_deref() == Some("State.balance")
                    && d.message.contains("removed or renamed"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.contract_item.as_deref() == Some("State.amount")
                    && d.message.contains("added new field"))
        );
    }

    // --- false-positive regressions (issue #183) ---

    #[test]
    fn passes_when_named_fields_are_reordered() {
        let mut v1 = rs_module("v1");
        v1.structs.push(named_struct(
            "State",
            &[("owner", TypeRef::Address), ("amount", TypeRef::I128)],
        ));
        let mut v2 = rs_module("v2");
        v2.structs.push(named_struct(
            "State",
            &[("amount", TypeRef::I128), ("owner", TypeRef::Address)],
        ));

        let diags = diff(&v1, &v2);
        assert!(diags.is_empty(), "ScMap is keyed by name; got: {diags:#?}");
    }

    #[test]
    fn passes_when_tuple_struct_is_unchanged() {
        let mut v1 = rs_module("v1");
        v1.tuple_structs
            .push(tuple_struct("Pair", &[TypeRef::Address, TypeRef::I128]));
        let v2 = v1.clone();

        let diags = diff(&v1, &v2);
        assert!(diags.is_empty(), "got: {diags:#?}");
    }

    #[test]
    fn passes_when_nested_types_are_identical() {
        let nested = TypeRef::Map {
            key: Box::new(TypeRef::Address),
            value: Box::new(TypeRef::Vec(Box::new(TypeRef::Option(Box::new(
                TypeRef::Custom("Entry".into()),
            ))))),
        };
        let (v1, v2) = single_field_pair(nested.clone(), nested);

        let diags = diff(&v1, &v2);
        assert!(diags.is_empty(), "got: {diags:#?}");
    }

    #[test]
    fn passes_when_v2_only_adds_a_new_struct() {
        let mut v1 = rs_module("v1");
        v1.structs
            .push(named_struct("State", &[("owner", TypeRef::Address)]));
        let mut v2 = v1.clone();
        v2.structs
            .push(named_struct("StateV2", &[("owner", TypeRef::Address)]));
        v2.tuple_structs.push(tuple_struct("Pair", &[TypeRef::U32]));

        let diags = diff(&v1, &v2);
        assert!(diags.is_empty(), "got: {diags:#?}");
    }

    #[test]
    fn does_not_report_struct_removed_entirely() {
        let mut v1 = rs_module("v1");
        v1.structs
            .push(named_struct("Legacy", &[("owner", TypeRef::Address)]));
        v1.tuple_structs
            .push(tuple_struct("LegacyPair", &[TypeRef::U32]));
        let v2 = rs_module("v2");

        let diags = diff(&v1, &v2);
        assert!(diags.is_empty(), "got: {diags:#?}");
    }

    #[test]
    fn reports_only_the_struct_that_changed() {
        let mut v1 = rs_module("v1");
        v1.structs
            .push(named_struct("Config", &[("admin", TypeRef::Address)]));
        v1.structs
            .push(named_struct("State", &[("count", TypeRef::U32)]));
        let mut v2 = rs_module("v2");
        v2.structs
            .push(named_struct("Config", &[("admin", TypeRef::Address)]));
        v2.structs
            .push(named_struct("State", &[("count", TypeRef::U64)]));

        let diags = diff(&v1, &v2);
        assert_eq!(diags.len(), 1, "got: {diags:#?}");
        assert_eq!(diags[0].contract_item.as_deref(), Some("State.count"));
    }

    #[test]
    fn passes_on_empty_modules() {
        let diags = diff(&rs_module("v1"), &rs_module("v2"));
        assert!(diags.is_empty(), "got: {diags:#?}");
    }
}
