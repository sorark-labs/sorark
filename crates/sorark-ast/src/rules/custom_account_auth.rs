//! `ARK-AUTH-003`: Soroban Custom Account `__check_auth` conformance and safety checker.
//!
//! Flags `__check_auth` implementations that:
//! 1. Have the wrong number of non-`Env` parameters (must be exactly 3).
//! 2. Do not invoke at least one cryptographic verification primitive.

use super::AstRule;
use crate::parser::AstAnalysisContext;
use sorark_ir::{Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan};

/// Soroban cryptographic verification primitives that constitute valid `__check_auth` auth.
const CRYPTO_VERIFY_METHODS: &[&str] = &[
    "ed25519_verify",
    "secp256r1_verify",
    "secp256k1_recover",
    "secp256k1_verify",
];

/// Required number of non-`Env` parameters in a conformant `__check_auth` signature.
const CHECK_AUTH_PARAM_COUNT: usize = 3;

/// `ARK-AUTH-003`: Flags `__check_auth` functions with incorrect arity or missing
/// cryptographic verification.
pub struct CustomAccountCheckAuthRule;

impl AstRule for CustomAccountCheckAuthRule {
    fn id(&self) -> &'static str {
        "ARK-AUTH-003"
    }

    fn title(&self) -> &'static str {
        "Unsafe or Non-Conformant Soroban Custom Account __check_auth"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::UpgradeAuth
    }

    fn default_severity(&self) -> Severity {
        Severity::Error
    }

    fn check(&self, ctx: &AstAnalysisContext, _config: &SorarkConfig) -> Vec<Diagnostic> {
        let mut out = Vec::new();

        for func in &ctx.functions {
            if func.name != "__check_auth" {
                continue;
            }
            if ctx.is_suppressed(&func.file, func.line, self.id()) {
                continue;
            }

            // Arity check: conformant CustomAccountInterface::__check_auth takes exactly
            // three non-`Env` parameters (signature_payload, signatures, auth_contexts).
            if let Some(spec) = ctx.module.find_function("__check_auth")
                && spec.params.len() != CHECK_AUTH_PARAM_COUNT
            {
                out.push(
                    Diagnostic::builder(
                        self.id(),
                        self.title(),
                        self.category(),
                        self.default_severity(),
                    )
                    .message(format!(
                        "`__check_auth` in `{}` takes {} non-`Env` parameter(s); the Soroban `CustomAccountInterface` signature requires exactly {CHECK_AUTH_PARAM_COUNT} (`signature_payload`, `signatures`, `auth_contexts`).",
                        func.file,
                        spec.params.len()
                    ))
                    .help("Update `__check_auth` to `fn __check_auth(env: Env, signature_payload: Hash<32>, signatures: Vec<Signature>, auth_contexts: Vec<Context>) -> Result<(), Error>`.")
                    .span(SourceSpan::new(&func.file, func.line, func.column))
                    .contract_item("__check_auth")
                    .build(),
                );
            }

            // Check whether any called function (direct or via call graph) is a crypto primitive.
            let has_crypto = func.called_functions.iter().any(|f| is_crypto_primitive(f))
                || ctx.function_calls_crypto_recursive(func);

            if !has_crypto {
                out.push(
                    Diagnostic::builder(
                        self.id(),
                        self.title(),
                        self.category(),
                        self.default_severity(),
                    )
                    .message(format!(
                        "`__check_auth` in `{}` does not invoke a cryptographic verification primitive (`ed25519_verify`, `secp256r1_verify`, `secp256k1_recover`, `bls12_381`). An implementation that returns `Ok(())` unconditionally allows any caller to impersonate the account.",
                        func.file
                    ))
                    .help("Call at least one Soroban cryptographic primitive—`env.crypto().ed25519_verify(...)`, `env.crypto().secp256r1_verify(...)`, or `bls12_381` functions—before returning from `__check_auth`.")
                    .span(SourceSpan::new(&func.file, func.line, func.column))
                    .contract_item("__check_auth")
                    .build(),
                );
            }
        }

        out
    }
}

/// Returns `true` if `fn_name` refers to a known Soroban cryptographic verification primitive.
fn is_crypto_primitive(fn_name: &str) -> bool {
    let last_segment = fn_name.rsplit("::").next().unwrap_or(fn_name);
    let lower = last_segment.to_lowercase();
    CRYPTO_VERIFY_METHODS.iter().any(|&prim| lower == prim)
        || lower.contains("bls12_381")
        || lower.starts_with("verify_sig")
}

impl AstAnalysisContext {
    /// Recursively walks the call graph to find any crypto primitive invocation.
    pub(crate) fn function_calls_crypto_recursive(
        &self,
        func: &crate::parser::ParsedFunction,
    ) -> bool {
        use std::collections::HashSet;
        let mut visited = HashSet::new();
        self.check_crypto_recursive(func, 0, &mut visited)
    }

    fn check_crypto_recursive(
        &self,
        func: &crate::parser::ParsedFunction,
        depth: usize,
        visited: &mut std::collections::HashSet<String>,
    ) -> bool {
        const MAX_DEPTH: usize = 4;
        if depth > MAX_DEPTH || !visited.insert(func.name.clone()) {
            return false;
        }
        if func.called_functions.iter().any(|f| is_crypto_primitive(f)) {
            return true;
        }
        func.called_functions.iter().any(|callee| {
            self.find_function(callee)
                .is_some_and(|target| self.check_crypto_recursive(target, depth + 1, visited))
        })
    }
}
