//! `ARK-INIT-001`: Detecting unprotected `initialize()` / `init()` re-initialization vulnerabilities.

use super::AstRule;
use crate::parser::{AstAnalysisContext, ParsedFunction, StorageOpKind};
use sorark_ir::{Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan, StorageTier};

/// `ARK-INIT-001`: Flags `initialize` or `init` entrypoints that overwrite instance() or persistent()
/// storage without first checking whether the contract is already initialized (via `has` or `get`).
pub struct UnprotectedInitializeRule;

impl AstRule for UnprotectedInitializeRule {
    fn id(&self) -> &'static str {
        "ARK-INIT-001"
    }

    fn title(&self) -> &'static str {
        "Unprotected Initialize Re-initialization Vulnerability"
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
            if !is_initialize_function(&func.name) {
                continue;
            }
            if !func.is_contract_entrypoint() {
                continue;
            }
            if ctx.is_suppressed(&func.file, func.line, self.id()) {
                continue;
            }

            // Check if function writes to instance() or persistent() storage
            let has_critical_writes = func.storage_ops.iter().any(|op| {
                matches!(op.tier, StorageTier::Instance | StorageTier::Persistent)
                    && op.kind.is_mutation()
            });

            if !has_critical_writes {
                continue;
            }

            // Check if function performs any storage reads (has or get) before writes
            let has_initialization_check =
                has_storage_read_check(func) || ctx.function_has_storage_check(func);

            if !has_initialization_check {
                out.push(
                    Diagnostic::builder(
                        self.id(),
                        self.title(),
                        self.category(),
                        self.default_severity(),
                    )
                    .message(format!(
                        "Entrypoint `{}` overwrites instance() or persistent() storage without first checking whether the contract is already initialized. An attacker can call `{}` a second time to hijack admin ownership or reset critical state.",
                        func.name, func.name
                    ))
                    .help("Add an initialization guard: check `env.storage().instance().has(&DataKey::Admin)` or `env.storage().instance().get(&DataKey::Admin)` and panic if already set, or use a dedicated `is_initialized` flag.")
                    .span(
                        SourceSpan::new(&func.file, func.line, func.column)
                            .with_snippet(extract_function_signature(&func.name)),
                    )
                    .contract_item(&func.name)
                    .build(),
                );
            }
        }
        out
    }
}

/// Returns `true` if the function name matches common initialization patterns.
fn is_initialize_function(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "initialize" | "init" | "init_admin"
    )
}

/// Checks if the function directly performs storage reads (has or get) on instance or persistent storage.
fn has_storage_read_check(func: &ParsedFunction) -> bool {
    func.storage_ops.iter().any(|op| {
        matches!(op.tier, StorageTier::Instance | StorageTier::Persistent)
            && matches!(op.kind, StorageOpKind::Has | StorageOpKind::Get)
    })
}

/// Extracts a simple function signature for display purposes.
fn extract_function_signature(name: &str) -> String {
    format!("pub fn {name}(...)")
}

impl AstAnalysisContext {
    /// Returns `true` if `func` or any helper function it calls performs a storage read check
    /// on instance() or persistent() storage (up to 4 hops in the call graph).
    fn function_has_storage_check(&self, func: &ParsedFunction) -> bool {
        use std::collections::HashSet;
        let mut visited = HashSet::new();
        self.check_has_storage_check_recursive(func, 0, &mut visited)
    }

    /// Recursively walks the intra-module call graph to check if any storage reads are performed.
    fn check_has_storage_check_recursive(
        &self,
        func: &ParsedFunction,
        depth: usize,
        visited: &mut std::collections::HashSet<String>,
    ) -> bool {
        const MAX_DEPTH: usize = 4;
        if depth > MAX_DEPTH || !visited.insert(func.name.clone()) {
            return false;
        }

        if has_storage_read_check(func) {
            return true;
        }

        func.called_functions.iter().any(|callee| {
            self.find_function(callee).is_some_and(|target| {
                self.check_has_storage_check_recursive(target, depth + 1, visited)
            })
        })
    }
}
