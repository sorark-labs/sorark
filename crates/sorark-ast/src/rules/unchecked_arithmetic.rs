//! `ARK-ARITH-001`: unchecked `+`, `-`, `*` on 128-bit integer locals in public entrypoints.

use super::AstRule;
use crate::parser::AstAnalysisContext;
use sorark_ir::{Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan};

/// `ARK-ARITH-001`: flags operators on `i128` / `u128` locals. Overflow traps the invocation
/// with an untyped panic. `checked_*` and `saturating_*` methods are not binary expressions and
/// are never flagged. Loop counters of narrower types are not flagged.
pub struct UncheckedFinancialArithmeticRule;

impl AstRule for UncheckedFinancialArithmeticRule {
    fn id(&self) -> &'static str {
        "ARK-ARITH-001"
    }

    fn title(&self) -> &'static str {
        "Unchecked Arithmetic on 128-bit Financial Value"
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
            for site in &func.arithmetic_ops {
                if ctx.is_suppressed(&func.file, site.line, self.id()) {
                    continue;
                }
                out.push(
                    Diagnostic::builder(self.id(), self.title(), self.category(), self.default_severity())
                        .message(format!(
                            "Entrypoint `{}` applies unchecked `{}` to 128-bit value `{}`. Overflow traps the invocation with an untyped panic and can silently corrupt balances in contracts built without overflow checks.",
                            func.name, site.operator, site.operand
                        ))
                        .help("Use `checked_add` / `checked_sub` / `checked_mul` and return a `#[contracterror]` on `None`.")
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
            #[contractimpl] impl Vault {{ pub fn credit(env: Env, user: Address, amount: i128) {{ {body} }} }}"
        );
        let ctx = parse_single_source("vault", "src/lib.rs", &src).unwrap();
        UncheckedFinancialArithmeticRule.check(&ctx, &SorarkConfig::default())
    }

    #[test]
    fn flags_unchecked_balance_update() {
        assert_eq!(
            run("let new_balance: i128 = amount + 1; let _ = new_balance;").len(),
            1
        );
        assert_eq!(run("let mut total: i128 = 0; total += amount;").len(), 1);
    }

    #[test]
    fn allows_checked_arithmetic_and_narrow_counters() {
        assert!(run("let total: i128 = 0; let _ = total.checked_add(amount);").is_empty());
        assert!(run("let i: u32 = 0; let _ = i + 1;").is_empty());
    }
}
