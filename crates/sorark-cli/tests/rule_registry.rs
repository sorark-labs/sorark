//! Invariant tests guaranteeing every rule engine and the public rule catalog stay in sync.
//!
//! A rule that is implemented but not registered (or registered but not documented) silently
//! disappears from `sorark lint` or `sorark rules`. These tests make that a CI failure.

use sorark_ast::default_ast_rules;
use sorark_diff::default_diff_rules;
use sorark_ir::{SEP_RULE_IDS, builtin_rule_catalog, find_rule_descriptor};
use sorark_wasm::WASM_RULE_IDS;
use std::collections::BTreeSet;

fn engine_rule_ids() -> BTreeSet<String> {
    default_ast_rules()
        .iter()
        .map(|r| r.id().to_string())
        .chain(default_diff_rules().iter().map(|r| r.id().to_string()))
        .chain(WASM_RULE_IDS.iter().map(ToString::to_string))
        .chain(SEP_RULE_IDS.iter().map(ToString::to_string))
        .collect()
}

#[test]
fn every_catalog_entry_is_backed_by_a_registered_engine_rule() {
    let engines = engine_rule_ids();
    let orphaned: Vec<_> = builtin_rule_catalog()
        .into_iter()
        .map(|d| d.id)
        .filter(|id| !engines.contains(*id))
        .collect();
    assert!(
        orphaned.is_empty(),
        "catalog advertises rules that no engine runs: {orphaned:?}"
    );
}

#[test]
fn every_registered_engine_rule_is_documented_in_the_catalog() {
    let undocumented: Vec<_> = engine_rule_ids()
        .into_iter()
        .filter(|id| find_rule_descriptor(id).is_none())
        .collect();
    assert!(
        undocumented.is_empty(),
        "registered rules missing from the catalog: {undocumented:?}"
    );
}

#[test]
fn catalog_rule_ids_are_unique() {
    let catalog = builtin_rule_catalog();
    let unique: BTreeSet<_> = catalog.iter().map(|d| d.id).collect();
    assert_eq!(unique.len(), catalog.len(), "duplicate rule IDs in catalog");
}

#[test]
fn ast_rule_metadata_matches_catalog() {
    for rule in default_ast_rules() {
        let desc = find_rule_descriptor(rule.id()).expect("documented");
        assert_eq!(rule.category(), desc.category, "{} category", rule.id());
        assert_eq!(
            rule.default_severity(),
            desc.default_severity,
            "{} default severity",
            rule.id()
        );
    }
}

#[test]
fn diff_rule_metadata_matches_catalog() {
    for rule in default_diff_rules() {
        let desc = find_rule_descriptor(rule.id()).expect("documented");
        assert_eq!(rule.category(), desc.category, "{} category", rule.id());
        assert_eq!(
            rule.default_severity(),
            desc.default_severity,
            "{} default severity",
            rule.id()
        );
    }
}
