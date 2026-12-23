//! `ARK-DIFF-007`: authorization guard removed from an existing entrypoint.
use crate::rule::DiffRule;
use sorark_ir::{
    Confidence, ContractModule, Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan,
};
pub struct AuthRegressionDiffRule;
impl DiffRule for AuthRegressionDiffRule {
    fn id(&self) -> &'static str {
        "ARK-DIFF-007"
    }
    fn title(&self) -> &'static str {
        "Authorization Regression"
    }
    fn category(&self) -> RuleCategory {
        RuleCategory::UpgradeAuth
    }
    fn default_severity(&self) -> Severity {
        Severity::Error
    }
    fn check_diff(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        config: &SorarkConfig,
    ) -> Vec<Diagnostic> {
        if !config.is_rule_enabled(self.id()) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for old_fn in &old.functions {
            let Some(new_fn) = new.functions.iter().find(|f| f.name == old_fn.name) else {
                continue;
            };
            if old_fn.requires_auth == Some(true) && new_fn.requires_auth == Some(false) {
                out.push(Diagnostic::builder(self.id(), self.title(), self.category(), Severity::Error)
                    .confidence(Confidence::High)
                    .message(format!("Entrypoint `{}` lost its require_auth guard in v2.", old_fn.name))
                    .help("Restore a direct or helper require_auth() check before changing protected state.")
                    .maybe_span(SourceSpan::from_optional_file(new_fn.file.as_deref(), new_fn.line))
                    .contract_item(old_fn.name.clone()).build());
            }
        }
        config.apply_severity_overrides(&mut out);
        out
    }
}
