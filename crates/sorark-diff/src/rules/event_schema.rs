//! `ARK-DIFF-006`: Breaking contract event schema change (`#[contractevent]` / `ScSpecEventV0`).

use crate::rule::DiffRule;
use sorark_ir::{
    Confidence, ContractModule, Diagnostic, EventSpec, RuleCategory, Severity, SorarkConfig,
    SourceSpan,
};

/// Detects removed contract events, changed prefix topics, or mutated event topic/data fields
/// between `v1` and `v2`.
pub struct EventSchemaDiffRule;

impl DiffRule for EventSchemaDiffRule {
    fn id(&self) -> &'static str {
        "ARK-DIFF-006"
    }

    fn title(&self) -> &'static str {
        "Breaking Contract Event Schema Change (`#[contractevent]` / `EventV0`)"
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
        let mut out = Vec::new();
        let new_file = new.origin.path();

        for old_ev in &old.events {
            let Some(new_ev) = new.find_event(&old_ev.name) else {
                out.push(self.build_removed_event_diagnostic(old_ev, new_file));
                continue;
            };
            self.compare_event_specs(old_ev, new_ev, &mut out);
        }

        out
    }
}

impl EventSchemaDiffRule {
    /// Emits a diagnostic when a `v1` event definition is removed in `v2`.
    fn build_removed_event_diagnostic(&self, old_ev: &EventSpec, new_file: &str) -> Diagnostic {
        Diagnostic::builder(
            self.id(),
            self.title(),
            self.category(),
            self.default_severity(),
        )
        .confidence(Confidence::High)
        .message(format!(
            "Contract event `{}` (`{}`) was removed in v2, breaking off-chain Stellar indexers subscribed to this event topic.",
            old_ev.name,
            old_ev.signature()
        ))
        .help(format!(
            "Retain event `{}` or coordinate schema migration with downstream event indexers.",
            old_ev.name
        ))
        .span(SourceSpan::new(new_file, 1, 1))
        .contract_item(old_ev.name.clone())
        .build()
    }

    /// Compares prefix topics and topic/data parameters between `old_ev` and `new_ev`.
    fn compare_event_specs(
        &self,
        old_ev: &EventSpec,
        new_ev: &EventSpec,
        out: &mut Vec<Diagnostic>,
    ) {
        if old_ev.prefix_topics != new_ev.prefix_topics || old_ev.params != new_ev.params {
            out.push(
                Diagnostic::builder(
                    self.id(),
                    self.title(),
                    self.category(),
                    self.default_severity(),
                )
                .confidence(Confidence::High)
                .message(format!(
                    "Contract event `{}` changed schema from `{}` (topics: {:?}) in v1 to `{}` (topics: {:?}) in v2.",
                    old_ev.name,
                    old_ev.signature(),
                    old_ev.prefix_topics,
                    new_ev.signature(),
                    new_ev.prefix_topics
                ))
                .help(format!(
                    "Keep `{}` topic and data field layouts immutable across minor upgrades, or introduce a versioned event struct (e.g. `{}V2`).",
                    old_ev.name, old_ev.name
                ))
                .maybe_span(SourceSpan::from_optional_file(
                    new_ev.file.as_deref(),
                    new_ev.line,
                ))
                .contract_item(old_ev.name.clone())
                .build(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::EventSchemaDiffRule;
    use crate::rule::DiffRule;
    use sorark_ir::{
        ContractModule, EventParamSpec, EventSpec, SorarkConfig, SourceOrigin, TypeRef,
    };

    fn rs_module(name: &str) -> ContractModule {
        ContractModule::new(
            name,
            SourceOrigin::RustSource {
                path: format!("{name}/lib.rs"),
            },
        )
    }

    fn transfer_event(is_topic: bool) -> EventSpec {
        EventSpec {
            name: "TransferEvent".to_string(),
            prefix_topics: vec!["transfer".to_string()],
            params: vec![
                EventParamSpec {
                    name: "from".to_string(),
                    ty: TypeRef::Address,
                    is_topic,
                },
                EventParamSpec {
                    name: "amount".to_string(),
                    ty: TypeRef::I128,
                    is_topic: false,
                },
            ],
            file: Some("lib.rs".to_string()),
            line: Some(5),
        }
    }

    // --- minimal fixture pair (#226) ---

    #[test]
    fn triggers_on_removed_event() {
        let mut v1 = rs_module("token_v1");
        v1.events.push(transfer_event(true));
        let v2 = rs_module("token_v2"); // event dropped

        let diags = EventSchemaDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-DIFF-006"),
            "expected ARK-DIFF-006 for removed event, got: {diags:#?}"
        );
    }

    #[test]
    fn passes_when_events_match() {
        let mut v1 = rs_module("token_v1");
        v1.events.push(transfer_event(true));
        let mut v2 = rs_module("token_v2");
        v2.events.push(transfer_event(true));

        let diags = EventSchemaDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "expected no diagnostics for identical events, got: {diags:#?}"
        );
    }

    // --- edge cases (#223) ---

    #[test]
    fn triggers_on_prefix_topic_change() {
        let mut v1 = rs_module("token_v1");
        v1.events.push(EventSpec {
            name: "TransferEvent".to_string(),
            prefix_topics: vec!["transfer_v1".to_string()],
            params: vec![],
            file: None,
            line: None,
        });
        let mut v2 = rs_module("token_v2");
        v2.events.push(EventSpec {
            name: "TransferEvent".to_string(),
            prefix_topics: vec!["transfer_v2".to_string()], // changed prefix
            params: vec![],
            file: None,
            line: None,
        });

        let diags = EventSchemaDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-DIFF-006"),
            "expected ARK-DIFF-006 for changed prefix topic, got: {diags:#?}"
        );
    }

    #[test]
    fn triggers_on_param_type_change() {
        let mut v1 = rs_module("token_v1");
        v1.events.push(EventSpec {
            name: "MintEvent".to_string(),
            prefix_topics: vec!["mint".to_string()],
            params: vec![EventParamSpec {
                name: "amount".to_string(),
                ty: TypeRef::I128,
                is_topic: false,
            }],
            file: None,
            line: None,
        });
        let mut v2 = rs_module("token_v2");
        v2.events.push(EventSpec {
            name: "MintEvent".to_string(),
            prefix_topics: vec!["mint".to_string()],
            params: vec![EventParamSpec {
                name: "amount".to_string(),
                ty: TypeRef::U128,
                is_topic: false,
            }],
            file: None,
            line: None,
        });

        let diags = EventSchemaDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-DIFF-006"),
            "expected ARK-DIFF-006 for param type change, got: {diags:#?}"
        );
    }

    #[test]
    fn passes_when_new_event_added_in_v2() {
        let mut v1 = rs_module("token_v1");
        v1.events.push(transfer_event(true));
        let mut v2 = rs_module("token_v2");
        v2.events.push(transfer_event(true));
        v2.events.push(EventSpec {
            name: "BurnEvent".to_string(),
            prefix_topics: vec!["burn".to_string()],
            params: vec![],
            file: None,
            line: None,
        });

        let diags = EventSchemaDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "expected no diagnostics when v2 only adds new events, got: {diags:#?}"
        );
    }

    #[test]
    fn passes_when_no_events_in_either_version() {
        let v1 = rs_module("token_v1");
        let v2 = rs_module("token_v2");

        let diags = EventSchemaDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "expected no diagnostics for empty event lists, got: {diags:#?}"
        );
    }
}
