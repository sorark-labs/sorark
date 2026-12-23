//! `ARK-EVT-001`: Missing contract event on privileged state transitions.

use super::AstRule;
use crate::parser::AstAnalysisContext;
use sorark_ir::{Confidence, Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan};

const PRIVILEGED_NAMES: &[&str] = &[
    "upgrade",
    "set_admin",
    "transfer_admin",
    "pause",
    "unpause",
    "set_owner",
];

/// `ARK-EVT-001`: Flags privileged entrypoints mutating storage or upgrading WASM without emitting an event.
pub struct MissingPrivilegedEventRule;

impl AstRule for MissingPrivilegedEventRule {
    fn id(&self) -> &'static str {
        "ARK-EVT-001"
    }

    fn title(&self) -> &'static str {
        "Missing Contract Event on Privileged State Transition"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::UpgradeAuth
    }

    fn default_severity(&self) -> Severity {
        Severity::Info
    }

    fn check(&self, ctx: &AstAnalysisContext, _config: &SorarkConfig) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if !func.is_contract_entrypoint() {
                continue;
            }
            if !PRIVILEGED_NAMES.iter().any(|p| func.name.contains(p)) {
                continue;
            }
            let mutates = func.storage_ops.iter().any(|op| op.kind.is_mutation())
                || !func.wasm_upgrade_calls.is_empty();
            if !mutates
                || ctx.function_publishes_event(func)
                || ctx.is_suppressed(&func.file, func.line, self.id())
            {
                continue;
            }
            out.push(
                Diagnostic::builder(self.id(), self.title(), self.category(), self.default_severity())
                    .confidence(Confidence::Medium)
                    .message(format!(
                        "Privileged entrypoint `{}` mutates contract state without publishing an event.",
                        func.name
                    ))
                    .help("Emit an event via `env.events().publish(...)` or `#[contractevent]` `.publish(&env)`.")
                    .span(SourceSpan::new(&func.file, func.line, func.column))
                    .contract_item(&func.name)
                    .build(),
            );
        }
        out
    }
}
