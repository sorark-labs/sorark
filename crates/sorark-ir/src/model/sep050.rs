//! Stellar SEP-0050 NFT Interface Conformance Checker (`ARK-SEP-050`).
//!
//! Verifies that a [`ContractModule`] (loaded from either Rust `.rs` source or a compiled
//! `.wasm` binary's `contractspecv0` section) implements the standard Stellar SEP-50 NFT
//! interface with exact parameter types and return types.

use super::sep_conformance::{SepEntrypoint, SepInterfaceSpec, check_sep_interface};
use super::{ContractModule, TypeRef};
use crate::config::SorarkConfig;
use crate::diagnostic::Diagnostic;

/// Rule ID for SEP-50 NFT interface conformance.
pub const SEP050_RULE_ID: &str = "ARK-SEP-050";

/// Returns the declarative SEP-50 NFT interface specification (11 entrypoints).
#[must_use]
pub fn sep050_interface() -> SepInterfaceSpec {
    use TypeRef::{Address, Bool, String, U64, Void};
    SepInterfaceSpec {
        rule_id: SEP050_RULE_ID,
        title: "Missing or Non-Conformant SEP-50 NFT Interface Entrypoint",
        standard: "SEP-50",
        kind: "NFT",
        missing_hint: None,
        entrypoints: vec![
            SepEntrypoint::new("name", vec![], String),
            SepEntrypoint::new("symbol", vec![], String),
            SepEntrypoint::new("total_supply", vec![], U64),
            SepEntrypoint::new("token_uri", vec![("token_id", U64)], String),
            SepEntrypoint::new("balance_of", vec![("owner", Address)], U64),
            SepEntrypoint::new("owner_of", vec![("token_id", U64)], Address),
            SepEntrypoint::new(
                "approve",
                vec![("spender", Address), ("token_id", U64)],
                Void,
            ),
            SepEntrypoint::new(
                "get_approved",
                vec![("token_id", U64)],
                TypeRef::Option(Box::new(Address)),
            ),
            SepEntrypoint::new(
                "set_approval_for_all",
                vec![("operator", Address), ("approved", Bool)],
                Void,
            ),
            SepEntrypoint::new(
                "is_approved_for_all",
                vec![("owner", Address), ("operator", Address)],
                Bool,
            ),
            SepEntrypoint::new(
                "transfer_from",
                vec![("from", Address), ("to", Address), ("token_id", U64)],
                Void,
            ),
        ],
    }
}

/// Checks a [`ContractModule`] against the Stellar SEP-50 NFT interface specification (`ARK-SEP-050`).
#[must_use]
pub fn check_sep050_conformance(module: &ContractModule, config: &SorarkConfig) -> Vec<Diagnostic> {
    if !config.is_rule_enabled(SEP050_RULE_ID) {
        return Vec::new();
    }
    let mut out = check_sep_interface(module, &sep050_interface());
    config.apply_severity_overrides(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostic::find_rule_descriptor;

    #[test]
    fn catalog_description_lists_every_checked_entrypoint() {
        let rule = find_rule_descriptor(SEP050_RULE_ID).expect("ARK-SEP-050 is in the catalog");
        let spec = sep050_interface();
        assert_eq!(spec.entrypoints.len(), 11);
        for ep in &spec.entrypoints {
            assert!(
                rule.description.contains(ep.name),
                "catalog description does not mention `{}`",
                ep.name
            );
        }
    }
}
