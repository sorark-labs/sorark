//! Schema-versioned JSON report formatter for SORARK diagnostics.

use super::DiagnosticCounts;
use serde::Serialize;
use sorark_ir::Diagnostic;

/// Top-level JSON envelope emitted by `sorark ... --format json`.
#[derive(Debug, Serialize)]
pub struct JsonReport<'a> {
    /// Semantic version of the SORARK JSON report schema.
    pub schema_version: &'static str,
    /// Tool identifier (`"sorark"`).
    pub tool: &'static str,
    /// Version of the `sorark` binary that generated this report.
    pub version: &'static str,
    /// Aggregate counts by severity level.
    pub summary: DiagnosticCounts,
    /// Ordered list of findings.
    pub diagnostics: &'a [Diagnostic],
}

/// Serializes `diagnostics` into a pretty-printed [`JsonReport`].
pub(super) fn render_diagnostics_json(
    diagnostics: &[Diagnostic],
) -> Result<String, serde_json::Error> {
    let report = JsonReport {
        schema_version: "1.0.0",
        tool: "sorark",
        version: env!("CARGO_PKG_VERSION"),
        summary: DiagnosticCounts::from_slice(diagnostics),
        diagnostics,
    };
    serde_json::to_string_pretty(&report)
}

#[cfg(test)]
mod tests {
    use super::render_diagnostics_json;
    use sorark_ir::{Confidence, Diagnostic, RuleCategory, Severity, SourceSpan};

    /// Builds the ARK-DIFF-005 downgrade diagnostic exactly as the rule does
    /// (protocol version regression → Severity::Error).
    fn ark_diff_005_downgrade() -> Diagnostic {
        Diagnostic::builder(
            "ARK-DIFF-005",
            "Soroban Environment Protocol Version Mismatch",
            RuleCategory::AbiCompatibility,
            Severity::Error,
        )
        .confidence(Confidence::High)
        .message(
            "WASM upgrade downgrades Soroban environment protocol version \
             from Protocol 22 (v1) to Protocol 20 (v2).",
        )
        .help(
            "Compile the v2 contract with a `soroban-sdk` version targeting \
             at least the v1 protocol version.",
        )
        .span(SourceSpan::new("contract_v2.wasm", 1, 1))
        .build()
    }

    /// Builds the ARK-DIFF-005 advance diagnostic (protocol version advance → Severity::Info).
    fn ark_diff_005_advance() -> Diagnostic {
        Diagnostic::builder(
            "ARK-DIFF-005",
            "Soroban Environment Protocol Version Mismatch",
            RuleCategory::AbiCompatibility,
            Severity::Info,
        )
        .confidence(Confidence::High)
        .message(
            "WASM upgrade advances Soroban environment protocol requirement \
             from Protocol 20 (v1) to Protocol 22 (v2).",
        )
        .help(
            "Verify that the target Stellar network has upgraded to Protocol 22 \
             before executing `update_current_contract_wasm`.",
        )
        .span(SourceSpan::new("contract_v2.wasm", 1, 1))
        .build()
    }

    // ── Envelope structure ────────────────────────────────────────────────

    #[test]
    fn json_envelope_has_required_top_level_keys() {
        let json_str = render_diagnostics_json(&[]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["schema_version"], "1.0.0");
        assert_eq!(v["tool"], "sorark");
        assert!(v["version"].is_string(), "version must be a string");
        assert!(v["summary"].is_object(), "summary must be an object");
        assert!(v["diagnostics"].is_array(), "diagnostics must be an array");
    }

    #[test]
    fn json_empty_report_has_zero_counts_and_empty_array() {
        let json_str = render_diagnostics_json(&[]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["summary"]["errors"], 0);
        assert_eq!(v["summary"]["warnings"], 0);
        assert_eq!(v["summary"]["infos"], 0);
        assert_eq!(v["summary"]["total"], 0);
        assert_eq!(v["diagnostics"].as_array().unwrap().len(), 0);
    }

    // ── ARK-DIFF-005 downgrade (Error severity) ───────────────────────────

    #[test]
    fn json_ark_diff_005_downgrade_summary_counts_one_error() {
        let diag = ark_diff_005_downgrade();
        let json_str = render_diagnostics_json(&[diag]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["summary"]["errors"], 1);
        assert_eq!(v["summary"]["warnings"], 0);
        assert_eq!(v["summary"]["infos"], 0);
        assert_eq!(v["summary"]["total"], 1);
    }

    #[test]
    fn json_ark_diff_005_downgrade_diagnostic_fields() {
        let diag = ark_diff_005_downgrade();
        let json_str = render_diagnostics_json(&[diag]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let d = &v["diagnostics"][0];
        assert_eq!(d["rule_id"], "ARK-DIFF-005");
        assert_eq!(d["title"], "Soroban Environment Protocol Version Mismatch");
        assert_eq!(d["severity"], "error");
        assert_eq!(d["confidence"], "high");
        assert_eq!(d["category"], "abi_compatibility");
        assert!(
            d["message"]
                .as_str()
                .unwrap()
                .contains("downgrades Soroban environment protocol version"),
            "message should describe the downgrade"
        );
        assert!(
            d["help"].as_str().unwrap().contains("soroban-sdk"),
            "help should mention soroban-sdk"
        );
    }

    #[test]
    fn json_ark_diff_005_downgrade_span_is_present() {
        let diag = ark_diff_005_downgrade();
        let json_str = render_diagnostics_json(&[diag]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let span = &v["diagnostics"][0]["span"];
        assert_eq!(span["file"], "contract_v2.wasm");
        assert_eq!(span["line"], 1);
        assert_eq!(span["column"], 1);
    }

    // ── ARK-DIFF-005 advance (Info severity) ─────────────────────────────

    #[test]
    fn json_ark_diff_005_advance_summary_counts_one_info() {
        let diag = ark_diff_005_advance();
        let json_str = render_diagnostics_json(&[diag]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["summary"]["errors"], 0);
        assert_eq!(v["summary"]["warnings"], 0);
        assert_eq!(v["summary"]["infos"], 1);
        assert_eq!(v["summary"]["total"], 1);
    }

    #[test]
    fn json_ark_diff_005_advance_diagnostic_severity_is_info() {
        let diag = ark_diff_005_advance();
        let json_str = render_diagnostics_json(&[diag]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let d = &v["diagnostics"][0];
        assert_eq!(d["severity"], "info");
        assert_eq!(d["rule_id"], "ARK-DIFF-005");
        assert!(
            d["message"]
                .as_str()
                .unwrap()
                .contains("advances Soroban environment protocol requirement"),
            "message should describe the advance"
        );
    }

    // ── Mixed diagnostics ordering ────────────────────────────────────────

    #[test]
    fn json_diagnostics_array_preserves_insertion_order() {
        let diags = vec![ark_diff_005_downgrade(), ark_diff_005_advance()];
        let json_str = render_diagnostics_json(&diags).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["summary"]["errors"], 1);
        assert_eq!(v["summary"]["infos"], 1);
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!(v["diagnostics"][0]["severity"], "error");
        assert_eq!(v["diagnostics"][1]["severity"], "info");
    }

    // ── Output is valid pretty-printed JSON ───────────────────────────────

    #[test]
    fn json_output_is_pretty_printed() {
        let json_str = render_diagnostics_json(&[ark_diff_005_downgrade()]).unwrap();
        // Pretty-printed JSON has newlines and indentation.
        assert!(json_str.contains('\n'), "output should contain newlines");
        assert!(json_str.contains("  "), "output should contain indentation");
    }
}
