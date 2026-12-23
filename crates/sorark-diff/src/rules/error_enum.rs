//! `ARK-DIFF-004`: Mutated `#[contracterror]` integer error code (`ScSpecUdtErrorEnumV0`).

use crate::rule::DiffRule;
use sorark_ir::{
    Confidence, ContractModule, Diagnostic, ErrorEnumSpec, RuleCategory, Severity, SorarkConfig,
    SourceSpan,
};

/// Detects removed error variants or shifted numeric discriminants in `#[contracterror]` enums.
pub struct ErrorEnumDiffRule;

impl DiffRule for ErrorEnumDiffRule {
    fn id(&self) -> &'static str {
        "ARK-DIFF-004"
    }

    fn title(&self) -> &'static str {
        "Mutated #[contracterror] Error Code Mapping"
    }

    fn category(&self) -> RuleCategory {
        RuleCategory::AbiCompatibility
    }

    fn default_severity(&self) -> Severity {
        Severity::Warning
    }

    fn check_diff(
        &self,
        old: &ContractModule,
        new: &ContractModule,
        _config: &SorarkConfig,
    ) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        for old_err in &old.error_enums {
            let Some(new_err) = new.error_enums.iter().find(|e| e.name == old_err.name) else {
                continue;
            };
            self.compare_single_error_enum(old_err, new_err, &mut out);
        }
        out
    }
}

impl ErrorEnumDiffRule {
    /// Compares all variants of a single `#[contracterror]` enum between `old_err` and `new_err`.
    fn compare_single_error_enum(
        &self,
        old_err: &ErrorEnumSpec,
        new_err: &ErrorEnumSpec,
        out: &mut Vec<Diagnostic>,
    ) {
        for old_v in &old_err.variants {
            match new_err.variants.iter().find(|v| v.name == old_v.name) {
                None => {
                    out.push(
                        Diagnostic::builder(
                            self.id(),
                            self.title(),
                            self.category(),
                            Severity::Warning,
                        )
                        .confidence(Confidence::High)
                        .message(format!(
                            "Contract error variant `{}::{}` (code `{}`) was removed in v2.",
                            old_err.name, old_v.name, old_v.discriminant
                        ))
                        .help("Keep existing `#[contracterror]` variants and numeric codes stable across releases.")
                        .maybe_span(SourceSpan::from_optional_file(new_err.file.as_deref(), new_err.line))
                        .contract_item(format!("{}::{}", old_err.name, old_v.name))
                        .build(),
                    );
                }
                Some(new_v) if new_v.discriminant != old_v.discriminant => {
                    out.push(
                        Diagnostic::builder(
                            self.id(),
                            self.title(),
                            self.category(),
                            Severity::Warning,
                        )
                        .confidence(Confidence::High)
                        .message(format!(
                            "Contract error `{}::{}` changed numeric error code from `{}` in v1 to `{}` in v2.",
                            old_err.name, old_v.name, old_v.discriminant, new_v.discriminant
                        ))
                        .help("Preserve explicit integer codes on `#[contracterror]` variants.")
                        .maybe_span(SourceSpan::from_optional_file(
                            new_err.file.as_deref(),
                            new_v.line.or(new_err.line),
                        ))
                        .contract_item(format!("{}::{}", old_err.name, old_v.name))
                        .build(),
                    );
                }
                Some(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sorark_ir::{ContractModule, EnumVariantSpec, ErrorEnumSpec, SorarkConfig, SourceOrigin};

    fn module(name: &str) -> ContractModule {
        ContractModule::new(
            name,
            SourceOrigin::RustSource {
                path: format!("{name}/lib.rs"),
            },
        )
    }

    fn error_enum(name: &str, variants: &[(&str, u32)]) -> ErrorEnumSpec {
        ErrorEnumSpec {
            name: name.to_string(),
            variants: variants
                .iter()
                .map(|&(n, d)| EnumVariantSpec {
                    name: n.to_string(),
                    discriminant: d,
                    line: None,
                })
                .collect(),
            file: None,
            line: None,
        }
    }

    // --- vulnerable fixture: triggers ARK-DIFF-004 ---

    #[test]
    fn shifted_discriminant_triggers_diff_004() {
        let mut v1 = module("v1");
        v1.error_enums
            .push(error_enum("PayError", &[("Overpaid", 1), ("Underpaid", 2)]));

        let mut v2 = module("v2");
        // Underpaid's numeric code shifted from 2 → 3: breaks on-chain error mapping.
        v2.error_enums
            .push(error_enum("PayError", &[("Overpaid", 1), ("Underpaid", 3)]));

        let diags = ErrorEnumDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert_eq!(
            diags.len(),
            1,
            "expected exactly one diagnostic, got: {diags:#?}"
        );
        assert_eq!(diags[0].rule_id, "ARK-DIFF-004");
        assert!(
            diags[0].message.contains("Underpaid"),
            "diagnostic must name the mutated variant: {}",
            diags[0].message
        );
    }

    #[test]
    fn removed_variant_triggers_diff_004() {
        let mut v1 = module("v1");
        v1.error_enums
            .push(error_enum("PayError", &[("Overpaid", 1), ("Underpaid", 2)]));

        let mut v2 = module("v2");
        // Underpaid variant dropped entirely.
        v2.error_enums
            .push(error_enum("PayError", &[("Overpaid", 1)]));

        let diags = ErrorEnumDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert_eq!(
            diags.len(),
            1,
            "expected exactly one diagnostic, got: {diags:#?}"
        );
        assert_eq!(diags[0].rule_id, "ARK-DIFF-004");
        assert!(
            diags[0].message.contains("Underpaid"),
            "diagnostic must name the removed variant: {}",
            diags[0].message
        );
    }

    // --- fixed fixture: safe upgrade, must not trigger ARK-DIFF-004 ---

    #[test]
    fn appended_variant_same_codes_passes_diff_004() {
        let mut v1 = module("v1");
        v1.error_enums
            .push(error_enum("PayError", &[("Overpaid", 1), ("Underpaid", 2)]));

        let mut v2 = module("v2");
        // Existing variants keep their codes; a new variant is appended.
        v2.error_enums.push(error_enum(
            "PayError",
            &[("Overpaid", 1), ("Underpaid", 2), ("InternalError", 3)],
        ));

        let diags = ErrorEnumDiffRule.check_diff(&v1, &v2, &SorarkConfig::default());
        assert!(
            diags.is_empty(),
            "appending a variant must not trigger ARK-DIFF-004: {diags:#?}"
        );
    }
}
