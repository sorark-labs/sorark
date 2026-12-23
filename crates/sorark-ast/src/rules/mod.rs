//! Pass-2 Soroban AST static analysis rules.
//!
//! Each rule lives in its own module and implements [`AstRule`]:
//! - [`UnboundedInstanceStorageRule`] (`ARK-STOR-001`)
//! - [`MissingExtendTtlRule`] (`ARK-STOR-002`)
//! - [`CriticalStateInTempStorageRule`] (`ARK-STOR-003`)
//! - [`InvalidTtlBoundsRule`] (`ARK-STOR-004`)
//! - [`RedundantHasBeforeGetRule`] (`ARK-STOR-005`)
//! - [`LoopStorageAccessRule`] (`ARK-STOR-006`)
//! - [`InvalidSymbolLiteralRule`] (`ARK-STOR-007`)
//! - [`UnprotectedWasmUpgradeRule`] (`ARK-UPG-001`)
//! - [`MissingUpgradeMechanismRule`] (`ARK-UPG-002`)
//! - [`UnprotectedInitializeRule`] (`ARK-INIT-001`)
//! - [`CustomAccountCheckAuthRule`] (`ARK-AUTH-003`)
//! - [`WeakLedgerRandomnessRule`] (`ARK-CRYPTO-001`)
//! - [`MissingPrivilegedEventRule`] (`ARK-EVT-001`)
//! - [`StateMutationAfterExternalCallRule`] (`ARK-XCALL-001`)
//! - [`StorageGetUnwrapRule`] (`ARK-PANIC-001`)
//! - [`UncheckedFinancialArithmeticRule`] (`ARK-ARITH-001`)
//! - [`LargeFixedStructFootprintRule`] (`ARK-FOOT-001`)

mod custom_account_auth;
mod auth_ordering;
mod external_call_order;
mod invalid_ttl_bounds;
mod loop_storage;
mod missing_privileged_event;
mod missing_ttl;
mod missing_upgrade;
mod redundant_has;
mod storage_unwrap;
mod struct_footprint;
mod symbol_length;
mod temp_critical_state;
mod unbounded_instance;
mod unchecked_arithmetic;
mod unprotected_init;
mod unprotected_upgrade;
mod weak_randomness;

pub use custom_account_auth::CustomAccountCheckAuthRule;
pub use external_call_order::StateMutationAfterExternalCallRule;
pub use invalid_ttl_bounds::InvalidTtlBoundsRule;
pub use loop_storage::LoopStorageAccessRule;
pub use missing_privileged_event::MissingPrivilegedEventRule;
pub use missing_ttl::MissingExtendTtlRule;
pub use missing_upgrade::MissingUpgradeMechanismRule;
pub use redundant_has::RedundantHasBeforeGetRule;
pub use storage_unwrap::StorageGetUnwrapRule;
pub use struct_footprint::LargeFixedStructFootprintRule;
pub use symbol_length::InvalidSymbolLiteralRule;
pub use temp_critical_state::CriticalStateInTempStorageRule;
pub use unbounded_instance::UnboundedInstanceStorageRule;
pub use unchecked_arithmetic::UncheckedFinancialArithmeticRule;
pub use unprotected_init::UnprotectedInitializeRule;
pub use unprotected_upgrade::UnprotectedWasmUpgradeRule;
pub use weak_randomness::WeakLedgerRandomnessRule;

use crate::parser::AstAnalysisContext;
use sorark_ir::{Diagnostic, RuleCategory, Severity, SorarkConfig};

/// Extensible trait for Pass-2 Soroban AST static analysis rules.
///
/// Contributors adding a new AST rule implement this trait in a dedicated file under
/// `crates/sorark-ast/src/rules/` and register it in [`default_ast_rules`].
pub trait AstRule: Send + Sync {
    /// Unique rule identifier, e.g. `"ARK-STOR-001"`.
    fn id(&self) -> &'static str;
    /// Short human-readable title.
    fn title(&self) -> &'static str;
    /// High-level rule taxonomy.
    fn category(&self) -> RuleCategory;
    /// Default severity level when not overridden in `sorark.toml`.
    fn default_severity(&self) -> Severity;
    /// Evaluates this rule against the Pass-1 [`AstAnalysisContext`].
    fn check(&self, ctx: &AstAnalysisContext, config: &SorarkConfig) -> Vec<Diagnostic>;
}

/// Returns the default suite of Pass-2 Soroban AST rules.
#[must_use]
pub fn default_ast_rules() -> Vec<Box<dyn AstRule>> {
    vec![
        Box::new(UnboundedInstanceStorageRule),
        Box::new(MissingExtendTtlRule),
        Box::new(CriticalStateInTempStorageRule),
        Box::new(InvalidTtlBoundsRule),
        Box::new(RedundantHasBeforeGetRule),
        Box::new(LoopStorageAccessRule),
        Box::new(InvalidSymbolLiteralRule),
        Box::new(UnprotectedWasmUpgradeRule),
        Box::new(MissingUpgradeMechanismRule),
        Box::new(LargeFixedStructFootprintRule),
        Box::new(UnprotectedInitializeRule),
        Box::new(CustomAccountCheckAuthRule),
        Box::new(WeakLedgerRandomnessRule),
        Box::new(MissingPrivilegedEventRule),
        Box::new(StateMutationAfterExternalCallRule),
        Box::new(StorageGetUnwrapRule),
        Box::new(UncheckedFinancialArithmeticRule),
    ]
}

pub use auth_ordering::auth_after_state_mutation;
