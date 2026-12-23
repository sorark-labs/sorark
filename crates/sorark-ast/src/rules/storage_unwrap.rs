//! `ARK-PANIC-001`: `.unwrap()` / `.expect(...)` on `env.storage().<tier>().get(...)` in a public entrypoint.

use super::AstRule;
use crate::parser::AstAnalysisContext;
use sorark_ir::{Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan};

/// `ARK-PANIC-001`: a missing or archived storage key traps the contract with an opaque host
/// error when the read is unwrapped. Returning a `#[contracterror]` keeps the failure typed.
pub struct StorageGetUnwrapRule;

impl AstRule for StorageGetUnwrapRule {
    fn id(&self) -> &'static str {
        "ARK-PANIC-001"
    }

    fn title(&self) -> &'static str {
        "Unchecked Unwrap on Storage Get in Entrypoint"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::StorageSafety
    }

    fn default_severity(&self) -> Severity {
        Severity::Info
    }

    fn check(&self, ctx: &AstAnalysisContext, _config: &SorarkConfig) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        for func in ctx.functions.iter().filter(|f| f.is_contract_entrypoint()) {
            for site in &func.storage_unwraps {
                if ctx.is_suppressed(&func.file, site.line, self.id()) {
                    continue;
                }
                out.push(
                    Diagnostic::builder(self.id(), self.title(), self.category(), self.default_severity())
                        .message(format!(
                            "Entrypoint `{}` calls `.{}()` on `env.storage().{}().get(...)`. A missing or archived key traps the invocation with an untyped host error instead of a `#[contracterror]`.",
                            func.name, site.method, site.tier
                        ))
                        .help("Use `.ok_or(Error::NotFound)?`, `.unwrap_or(default)`, or `if let Some(value) = ...`.")
                        .span(SourceSpan::new(&func.file, site.line, site.column).with_snippet(&site.snippet))
                        .contract_item(&func.name)
                        .build(),
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_single_source;

    fn run(body: &str) -> Vec<Diagnostic> {
        let src = format!(
            "use soroban_sdk::{{contract, contractimpl, contracttype, Address, Env}};
            #[contracttype] pub enum DataKey {{ Balance(Address) }}
            #[contract] pub struct Vault;
            #[contractimpl] impl Vault {{ pub fn read(env: Env, user: Address) -> i128 {{ {body} }} }}"
        );
        let ctx = parse_single_source("vault", "src/lib.rs", &src).unwrap();
        StorageGetUnwrapRule.check(&ctx, &SorarkConfig::default())
    }

    #[test]
    fn flags_unwrap_and_expect_on_storage_get() {
        assert_eq!(
            run("env.storage().persistent().get(&DataKey::Balance(user)).unwrap()").len(),
            1
        );
        assert_eq!(
            run("env.storage().instance().get::<_, i128>(&DataKey::Balance(user)).expect(\"x\")")
                .len(),
            1
        );
    }

    #[test]
    fn allows_safe_alternatives() {
        assert!(
            run("env.storage().persistent().get(&DataKey::Balance(user)).unwrap_or(0)").is_empty()
        );
        assert!(
            run("env.storage().persistent().get(&DataKey::Balance(user)).unwrap_or_default()")
                .is_empty()
        );
        assert!(run("if let Some(v) = env.storage().persistent().get::<_, i128>(&DataKey::Balance(user)) { v } else { 0 }").is_empty());
    }
}
