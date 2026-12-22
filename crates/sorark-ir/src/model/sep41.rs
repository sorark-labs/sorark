//! Stellar SEP-0041 Token Interface Conformance Checker (`ARK-SEP-041`).
//!
//! Verifies that a [`ContractModule`] (loaded from either Rust `.rs` source or a compiled
//! `.wasm` binary's `contractspecv0` section) implements the standard Stellar SEP-41 token
//! interface with exact parameter types and return types, and emits the required token events
//! (`transfer`, `approve`, `burn`).

use super::sep_conformance::{SepEntrypoint, SepInterfaceSpec, check_sep_interface};
use super::{ContractModule, TypeRef};
use crate::config::SorarkConfig;
use crate::diagnostic::{Confidence, Diagnostic, RuleCategory, Severity, SourceSpan};

/// Rule ID for SEP-41 token interface conformance.
pub const SEP41_RULE_ID: &str = "ARK-SEP-041";

/// Standard SEP-41 token events that every conformant token must declare or publish.
pub const SEP41_REQUIRED_EVENTS: &[&str] = &["transfer", "approve", "burn"];

/// Returns the declarative SEP-41 token interface specification (10 `TokenInterface` methods).
#[must_use]
pub fn sep41_interface() -> SepInterfaceSpec {
    use TypeRef::{Address, I128, String, U32, Void};
    SepInterfaceSpec {
        rule_id: SEP41_RULE_ID,
        title: "Missing or Non-Conformant SEP-41 Token Interface Entrypoint",
        standard: "SEP-41",
        kind: "token",
        missing_hint: Some(" (or implement `soroban_sdk::token::TokenInterface`)"),
        entrypoints: vec![
            SepEntrypoint::new(
                "allowance",
                vec![("from", Address), ("spender", Address)],
                I128,
            ),
            SepEntrypoint::new(
                "approve",
                vec![
                    ("from", Address),
                    ("spender", Address),
                    ("amount", I128),
                    ("expiration_ledger", U32),
                ],
                Void,
            ),
            SepEntrypoint::new("balance", vec![("id", Address)], I128),
            SepEntrypoint::new(
                "transfer",
                vec![("from", Address), ("to", Address), ("amount", I128)],
                Void,
            ),
            SepEntrypoint::new(
                "transfer_from",
                vec![
                    ("spender", Address),
                    ("from", Address),
                    ("to", Address),
                    ("amount", I128),
                ],
                Void,
            ),
            SepEntrypoint::new("burn", vec![("from", Address), ("amount", I128)], Void),
            SepEntrypoint::new(
                "burn_from",
                vec![("spender", Address), ("from", Address), ("amount", I128)],
                Void,
            ),
            SepEntrypoint::new("decimals", vec![], U32),
            SepEntrypoint::new("name", vec![], String),
            SepEntrypoint::new("symbol", vec![], String),
        ],
    }
}

/// Checks a [`ContractModule`] against the Stellar SEP-41 token interface specification (`ARK-SEP-041`).
#[must_use]
pub fn check_sep41_conformance(module: &ContractModule, config: &SorarkConfig) -> Vec<Diagnostic> {
    if !config.is_rule_enabled(SEP41_RULE_ID) {
        return Vec::new();
    }

    let mut out = check_sep_interface(module, &sep41_interface());
    out.extend(
        SEP41_REQUIRED_EVENTS
            .iter()
            .filter(|event| !module_emits_event(module, event))
            .map(|event| missing_event(module, event)),
    );
    config.apply_severity_overrides(&mut out);
    out
}

/// Builds the warning emitted when a required SEP-41 token event is missing.
fn missing_event(module: &ContractModule, event_name: &str) -> Diagnostic {
    Diagnostic::builder(
        SEP41_RULE_ID,
        "Missing Required SEP-41 Token Event",
        RuleCategory::AbiCompatibility,
        Severity::Warning,
    )
    .confidence(Confidence::High)
    .message(format!(
        "Contract `{}` does not declare or publish the required SEP-41 `{event_name}` event.",
        module.name
    ))
    .help(format!(
        "Add a `#[contractevent]` struct named `{}` (PascalCase) or publish it via `env.events().publish((symbol_short!(\"{event_name}\"), ...), ...)`.",
        to_pascal_case(event_name)
    ))
    .span(SourceSpan::new(module.origin.path(), 1, 1))
    .contract_item(event_name)
    .build()
}

/// Returns `true` if the module declares a `#[contractevent]` struct whose name (lowercased,
/// stripped of non-alphabetic characters) matches `event_name`, or if the event's
/// `prefix_topics` list contains `event_name`.
fn module_emits_event(module: &ContractModule, event_name: &str) -> bool {
    module.events.iter().any(|ev| {
        let normalized = ev.name.to_lowercase();
        // Match PascalCase struct names like "TransferEvent", "Transfer", "ApproveEvent"
        normalized == event_name
            || normalized == format!("{event_name}event")
            || ev
                .prefix_topics
                .iter()
                .any(|t| t.to_lowercase() == event_name)
    })
}

/// Converts a snake_case event name to PascalCase (e.g. `"transfer"` -> `"Transfer"`).
fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .map(|word| {
            let mut c = word.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostic::find_rule_descriptor;
    use crate::model::SourceOrigin;

    #[test]
    fn catalog_description_matches_the_checked_entrypoints_and_events() {
        // `sorark rules --explain ARK-SEP-041` prints this catalog entry, so it
        // must list exactly what the checker enforces.
        let rule = find_rule_descriptor("ARK-SEP-041").expect("ARK-SEP-041 is in the catalog");
        let entrypoints = sep41_interface().entrypoints;
        assert_eq!(entrypoints.len(), 10);
        assert!(rule.description.contains("10 required"));
        for ep in &entrypoints {
            assert!(
                rule.description.contains(ep.name),
                "catalog description does not mention `{}`: {}",
                ep.name,
                rule.description
            );
        }
        for event in SEP41_REQUIRED_EVENTS {
            assert!(
                rule.description.contains(event),
                "catalog description does not mention the `{event}` event"
            );
        }
        assert_eq!(rule.default_severity, Severity::Error);
    }

    #[test]
    fn catalog_examples_agree_with_the_required_balance_signature() {
        let rule = find_rule_descriptor("ARK-SEP-041").expect("ARK-SEP-041 is in the catalog");
        let balance = sep41_interface()
            .entrypoints
            .into_iter()
            .find(|ep| ep.name == "balance")
            .expect("balance is required");
        assert!(balance.return_type == TypeRef::I128);
        assert!(rule.bad_example.contains("-> u64"));
        assert!(rule.good_example.contains("-> i128"));
    }

    #[test]
    fn entrypoint_findings_are_errors_and_event_findings_are_warnings() {
        // An empty module is missing all 10 entrypoints and all 3 events.
        let module = ContractModule::new(
            "empty",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        let diags = check_sep41_conformance(&module, &SorarkConfig::default());
        let errors = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();
        let warnings = diags
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count();
        assert_eq!(errors, 10);
        assert_eq!(warnings, 3);
        assert_eq!(diags.len(), 13);
    }
}
