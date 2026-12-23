//! Declarative Stellar SEP interface conformance engine.
//!
//! Every SEP checker (`ARK-SEP-040`, `ARK-SEP-041`, `ARK-SEP-050`) is expressed as a
//! [`SepInterfaceSpec`] table of required entrypoints. [`check_sep_interface`] performs the
//! shared work: locating each entrypoint in a [`ContractModule`], comparing exact parameter
//! and return types, and emitting consistently worded diagnostics.

use super::{ContractModule, FunctionSpec, TypeRef};
use crate::diagnostic::{Confidence, Diagnostic, RuleCategory, Severity, SourceSpan};

/// A single required SEP interface entrypoint (excluding the leading `env: Env` parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SepEntrypoint {
    /// Entrypoint name (e.g. `"balance"`).
    pub name: &'static str,
    /// Ordered `(parameter_name, type)` pairs.
    pub params: Vec<(&'static str, TypeRef)>,
    /// Expected return type ([`TypeRef::Void`] for `()`).
    pub return_type: TypeRef,
}

impl SepEntrypoint {
    /// Creates a new required entrypoint specification.
    #[must_use]
    pub fn new(
        name: &'static str,
        params: Vec<(&'static str, TypeRef)>,
        return_type: TypeRef,
    ) -> Self {
        Self {
            name,
            params,
            return_type,
        }
    }

    /// Formats the expected signature as an idiomatic Soroban Rust method signature.
    #[must_use]
    pub fn signature(&self) -> String {
        let params = self
            .params
            .iter()
            .map(|(name, ty)| format!("{name}: {ty}"))
            .collect::<Vec<_>>()
            .join(", ");
        format_signature(self.name, &params, &self.return_type)
    }

    /// Returns `true` if `actual` has exactly the expected parameter and return types.
    #[must_use]
    pub fn matches(&self, actual: &FunctionSpec) -> bool {
        actual.return_type == self.return_type
            && actual.params.len() == self.params.len()
            && actual
                .params
                .iter()
                .zip(&self.params)
                .all(|(a, (_, expected))| &a.ty == expected)
    }
}

/// Declarative description of a Stellar SEP contract interface.
#[derive(Debug, Clone)]
pub struct SepInterfaceSpec {
    /// Diagnostic rule ID (e.g. `"ARK-SEP-041"`).
    pub rule_id: &'static str,
    /// Diagnostic title for entrypoint findings.
    pub title: &'static str,
    /// Short standard label used in messages (e.g. `"SEP-41"`).
    pub standard: &'static str,
    /// Human-readable interface kind used in messages (e.g. `"token"`).
    pub kind: &'static str,
    /// Optional extra remediation hint appended to missing-entrypoint help text.
    pub missing_hint: Option<&'static str>,
    /// Required entrypoints.
    pub entrypoints: Vec<SepEntrypoint>,
}

/// Checks `module` against every entrypoint in `spec`, returning one diagnostic per missing
/// or non-conformant entrypoint.
///
/// Rule enablement and severity overrides are the caller's responsibility so that checkers
/// with additional findings (e.g. SEP-41 events) can apply them once.
#[must_use]
pub fn check_sep_interface(module: &ContractModule, spec: &SepInterfaceSpec) -> Vec<Diagnostic> {
    spec.entrypoints
        .iter()
        .filter_map(|expected| match module.find_function(expected.name) {
            None => Some(missing_entrypoint(module, spec, expected)),
            Some(actual) if !expected.matches(actual) => {
                Some(mismatched_entrypoint(spec, expected, actual))
            }
            Some(_) => None,
        })
        .collect()
}

fn missing_entrypoint(
    module: &ContractModule,
    spec: &SepInterfaceSpec,
    expected: &SepEntrypoint,
) -> Diagnostic {
    let expected_sig = expected.signature();
    let hint = spec.missing_hint.unwrap_or_default();
    entrypoint_builder(spec)
        .message(format!(
            "Contract `{}` is missing required Stellar {} {} entrypoint `{expected_sig}`.",
            module.name, spec.standard, spec.kind
        ))
        .help(format!(
            "Implement `pub fn {expected_sig}` in `#[contractimpl]`{hint}."
        ))
        .span(SourceSpan::new(module.origin.path(), 1, 1))
        .contract_item(expected.name)
        .build()
}

fn mismatched_entrypoint(
    spec: &SepInterfaceSpec,
    expected: &SepEntrypoint,
    actual: &FunctionSpec,
) -> Diagnostic {
    let expected_sig = expected.signature();
    let actual_sig = format_signature(
        &actual.name,
        &actual.params_signature(),
        &actual.return_type,
    );
    entrypoint_builder(spec)
        .message(format!(
            "Entrypoint `{}` has signature `{actual_sig}`, which does not match the {} specification `{expected_sig}`.",
            actual.name, spec.standard
        ))
        .help(format!(
            "Update `{}` to match the exact {} signature: `pub fn {expected_sig}`.",
            actual.name, spec.standard
        ))
        .maybe_span(SourceSpan::from_optional_file(
            actual.file.as_deref(),
            actual.line,
        ))
        .contract_item(actual.name.clone())
        .build()
}

fn entrypoint_builder(spec: &SepInterfaceSpec) -> crate::diagnostic::DiagnosticBuilder {
    Diagnostic::builder(
        spec.rule_id,
        spec.title,
        RuleCategory::AbiCompatibility,
        Severity::Error,
    )
    .confidence(Confidence::High)
}

/// Formats `name(env: Env, <params>) [-> ret]`, omitting `-> ()` for void returns.
fn format_signature(name: &str, params: &str, return_type: &TypeRef) -> String {
    let sep = if params.is_empty() { "" } else { ", " };
    if *return_type == TypeRef::Void {
        format!("{name}(env: Env{sep}{params})")
    } else {
        format!("{name}(env: Env{sep}{params}) -> {return_type}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FunctionParamSpec, SourceOrigin};

    fn spec() -> SepInterfaceSpec {
        SepInterfaceSpec {
            rule_id: "ARK-SEP-TEST",
            title: "Test Interface",
            standard: "SEP-T",
            kind: "test",
            missing_hint: None,
            entrypoints: vec![SepEntrypoint::new(
                "balance",
                vec![("id", TypeRef::Address)],
                TypeRef::I128,
            )],
        }
    }

    fn module_with(func: Option<FunctionSpec>) -> ContractModule {
        let mut module = ContractModule::new(
            "m",
            SourceOrigin::RustSource {
                path: "src/lib.rs".to_string(),
            },
        );
        module.functions.extend(func);
        module
    }

    fn balance(ret: TypeRef) -> FunctionSpec {
        FunctionSpec {
            name: "balance".to_string(),
            params: vec![FunctionParamSpec {
                name: "who".to_string(),
                ty: TypeRef::Address,
            }],
            return_type: ret,
            file: None,
            line: None,
            requires_auth: None,
        }
    }

    #[test]
    fn signature_omits_void_return_and_env_separator() {
        let ep = SepEntrypoint::new("decimals", vec![], TypeRef::Void);
        assert_eq!(ep.signature(), "decimals(env: Env)");
    }

    #[test]
    fn reports_missing_entrypoint() {
        let diags = check_sep_interface(&module_with(None), &spec());
        assert_eq!(diags.len(), 1);
        assert!(
            diags[0]
                .message
                .contains("missing required Stellar SEP-T test")
        );
    }

    #[test]
    fn reports_mismatched_return_type() {
        let diags = check_sep_interface(&module_with(Some(balance(TypeRef::U64))), &spec());
        assert_eq!(diags.len(), 1);
        assert!(
            diags[0]
                .message
                .contains("does not match the SEP-T specification")
        );
    }

    #[test]
    fn accepts_conformant_entrypoint_regardless_of_param_names() {
        let diags = check_sep_interface(&module_with(Some(balance(TypeRef::I128))), &spec());
        assert!(diags.is_empty());
    }
}
