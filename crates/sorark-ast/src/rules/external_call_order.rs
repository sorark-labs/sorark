//! `ARK-XCALL-001`: storage mutation after an external contract call (Checks-Effects-Interactions).

use super::AstRule;
use crate::parser::{AstAnalysisContext, StorageOpKind};
use sorark_ir::{Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan};

/// `ARK-XCALL-001`: flags `set`, `update`, or `remove` on contract storage that runs after
/// `env.invoke_contract` or a `*Client` method call in the same function body. A callee that
/// calls back into this contract would observe state that has not been updated yet.
pub struct StateMutationAfterExternalCallRule;

impl AstRule for StateMutationAfterExternalCallRule {
    fn id(&self) -> &'static str {
        "ARK-XCALL-001"
    }

    fn title(&self) -> &'static str {
        "State Mutation After External Contract Call (CEI)"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::StorageSafety
    }

    fn default_severity(&self) -> Severity {
        Severity::Warning
    }

    fn check(&self, ctx: &AstAnalysisContext, _config: &SorarkConfig) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            let Some(first_call) = func.external_calls.iter().map(|c| c.seq).min() else {
                continue;
            };
            for op in &func.storage_ops {
                let is_write = matches!(
                    op.kind,
                    StorageOpKind::Set | StorageOpKind::Update | StorageOpKind::Remove
                );
                if !is_write
                    || op.seq <= first_call
                    || ctx.is_suppressed(&func.file, op.line, self.id())
                {
                    continue;
                }
                out.push(
                    Diagnostic::builder(self.id(), self.title(), self.category(), self.default_severity())
                        .message(format!(
                            "Function `{}` writes `env.storage().{}()` after an external contract call. If the callee re-enters this contract, it observes state that has not been updated yet.",
                            func.name, op.tier
                        ))
                        .help("Follow Checks-Effects-Interactions: perform storage writes first, then make the external call.")
                        .span(SourceSpan::new(&func.file, op.line, op.column).with_snippet(&op.snippet))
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

    fn run(src: &str) -> Vec<Diagnostic> {
        let ctx = parse_single_source("vault", "src/lib.rs", src).unwrap();
        StateMutationAfterExternalCallRule.check(&ctx, &SorarkConfig::default())
    }

    const PRELUDE: &str = r#"
        use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};
        #[contracttype]
        pub enum DataKey { Balance(Address) }
        #[contract]
        pub struct Vault;
    "#;

    #[test]
    fn flags_write_after_invoke_contract() {
        let src = format!(
            "{PRELUDE}
            #[contractimpl]
            impl Vault {{
                pub fn withdraw(env: Env, user: Address, token: Address) {{
                    env.invoke_contract::<()>(&token, &soroban_sdk::Symbol::new(&env, \"transfer\"), soroban_sdk::vec![&env]);
                    env.storage().persistent().set(&DataKey::Balance(user), &0i128);
                }}
            }}"
        );
        let diags = run(&src);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "ARK-XCALL-001");
    }

    #[test]
    fn flags_write_after_client_method_call() {
        let src = format!(
            "{PRELUDE}
            #[contractimpl]
            impl Vault {{
                pub fn settle(env: Env, user: Address, token: Address) {{
                    let token_client = TokenClient::new(&env, &token);
                    token_client.transfer(&env.current_contract_address(), &user, &1i128);
                    env.storage().persistent().remove(&DataKey::Balance(user));
                }}
            }}"
        );
        assert_eq!(run(&src).len(), 1);
    }

    #[test]
    fn allows_checks_effects_then_interaction() {
        let src = format!(
            "{PRELUDE}
            #[contractimpl]
            impl Vault {{
                pub fn withdraw(env: Env, user: Address, token: Address) {{
                    env.storage().persistent().set(&DataKey::Balance(user.clone()), &0i128);
                    env.invoke_contract::<()>(&token, &soroban_sdk::Symbol::new(&env, \"transfer\"), soroban_sdk::vec![&env]);
                }}
            }}"
        );
        assert!(run(&src).is_empty());
    }

    #[test]
    fn respects_inline_suppression() {
        let src = format!(
            "{PRELUDE}
            #[contractimpl]
            impl Vault {{
                pub fn withdraw(env: Env, user: Address, token: Address) {{
                    env.invoke_contract::<()>(&token, &soroban_sdk::Symbol::new(&env, \"transfer\"), soroban_sdk::vec![&env]);
                    // sorark-ignore: ARK-XCALL-001
                    env.storage().persistent().set(&DataKey::Balance(user), &0i128);
                }}
            }}"
        );
        assert!(run(&src).is_empty());
    }
}
