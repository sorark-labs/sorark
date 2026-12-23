//! Stellar SEP-0040 Price Feed Oracle Conformance Checker (`ARK-SEP-040`).

use super::sep_conformance::{SepEntrypoint, SepInterfaceSpec, check_sep_interface};
use super::{ContractModule, TypeRef};
use crate::config::SorarkConfig;
use crate::diagnostic::Diagnostic;

/// Rule ID for SEP-40 price feed oracle conformance.
pub const SEP40_RULE_ID: &str = "ARK-SEP-040";

/// Returns the declarative SEP-40 price feed oracle interface specification.
#[must_use]
pub fn sep40_interface() -> SepInterfaceSpec {
    let price_ret = || TypeRef::Tuple(vec![TypeRef::I128, TypeRef::U64]);
    SepInterfaceSpec {
        rule_id: SEP40_RULE_ID,
        title: "Missing or Non-Conformant SEP-40 Price Feed Entrypoint",
        standard: "SEP-40",
        kind: "price feed",
        missing_hint: None,
        entrypoints: vec![
            SepEntrypoint::new("base", vec![], TypeRef::String),
            SepEntrypoint::new("assets", vec![], TypeRef::Vec(Box::new(TypeRef::String))),
            SepEntrypoint::new("decimals", vec![], TypeRef::U32),
            SepEntrypoint::new("resolution", vec![], TypeRef::U32),
            SepEntrypoint::new("price", vec![("asset", TypeRef::String)], price_ret()),
            SepEntrypoint::new("lastprice", vec![("asset", TypeRef::String)], price_ret()),
        ],
    }
}

/// Checks a [`ContractModule`] against the Stellar SEP-40 price feed oracle interface.
#[must_use]
pub fn check_sep40_conformance(module: &ContractModule, config: &SorarkConfig) -> Vec<Diagnostic> {
    if !config.is_rule_enabled(SEP40_RULE_ID) {
        return Vec::new();
    }
    let mut out = check_sep_interface(module, &sep40_interface());
    config.apply_severity_overrides(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FunctionParamSpec, FunctionSpec, SourceOrigin};

    fn func(name: &str, params: Vec<TypeRef>, ret: TypeRef) -> FunctionSpec {
        FunctionSpec {
            name: name.to_string(),
            params: params
                .into_iter()
                .enumerate()
                .map(|(i, ty)| FunctionParamSpec {
                    name: format!("p{i}"),
                    ty,
                })
                .collect(),
            return_type: ret,
            file: None,
            line: None,
            requires_auth: None,
        }
    }

    #[test]
    fn conformant_oracle_produces_no_diagnostics() {
        let mut module = ContractModule::new(
            "oracle",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        let price = || TypeRef::Tuple(vec![TypeRef::I128, TypeRef::U64]);
        module.functions = vec![
            func("base", vec![], TypeRef::String),
            func("assets", vec![], TypeRef::Vec(Box::new(TypeRef::String))),
            func("decimals", vec![], TypeRef::U32),
            func("resolution", vec![], TypeRef::U32),
            func("price", vec![TypeRef::String], price()),
            func("lastprice", vec![TypeRef::String], price()),
        ];
        let diags = check_sep40_conformance(&module, &SorarkConfig::default());
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:#?}");
    }
}
