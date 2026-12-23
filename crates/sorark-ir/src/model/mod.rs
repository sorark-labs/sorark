//! Source-agnostic Soroban contract model.
//!
//! - [`type_ref`]: normalized `ScSpecTypeDef` equivalent ([`TypeRef`]).
//! - [`specs`]: struct / enum / union / error / function / event specifications.
//! - [`origin`]: where a module was loaded from ([`SourceOrigin`]).
//! - [`contract_module`]: the [`ContractModule`] aggregate and its queries.
//! - [`sep_conformance`]: declarative SEP interface engine shared by `ARK-SEP-040/041/050`.

mod contract_module;
mod footprint;
mod origin;
mod sep050;
mod sep40;
mod sep41;
pub mod sep_conformance;
mod specs;
mod type_ref;
mod unbounded;

pub use contract_module::ContractModule;
pub use footprint::{FootprintEstimator, estimate_sc_symbol_xdr_bytes};
pub use origin::SourceOrigin;
pub use sep_conformance::{SepEntrypoint, SepInterfaceSpec, check_sep_interface};
pub use sep40::{SEP40_RULE_ID, check_sep40_conformance, sep40_interface};
pub use sep41::{SEP41_REQUIRED_EVENTS, SEP41_RULE_ID, check_sep41_conformance, sep41_interface};
pub use sep050::{SEP050_RULE_ID, check_sep050_conformance, sep050_interface};

/// Rule IDs emitted by the Stellar SEP interface conformance checkers.
pub const SEP_RULE_IDS: &[&str] = &[SEP40_RULE_ID, SEP41_RULE_ID, SEP050_RULE_ID];
pub use specs::{
    EnumSpec, EnumVariantSpec, ErrorEnumSpec, EventParamSpec, EventSpec, FunctionParamSpec,
    FunctionSpec, StorageTier, StructFieldSpec, StructSpec, TupleStructSpec, UnionCaseSpec,
    UnionSpec,
};
pub use type_ref::TypeRef;
