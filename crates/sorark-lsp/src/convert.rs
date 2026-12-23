//! Pure conversion of `sorark_ir::Diagnostic` values into LSP wire-format diagnostics.

use serde::Serialize;
use serde_json::{Value, json};
use sorark_ir::{Diagnostic, QuickFix, RuleDescriptor, Severity, SourceSpan};
use std::fmt::Write as _;

/// LSP diagnostic severity codes (`textDocument/publishDiagnostics`).
pub mod lsp_severity {
    /// Error-level LSP severity.
    pub const ERROR: u32 = 1;
    /// Warning-level LSP severity.
    pub const WARNING: u32 = 2;
    /// Information-level LSP severity.
    pub const INFORMATION: u32 = 3;
}

/// Zero-based LSP position (`{ "line": 0, "character": 0 }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LspPosition {
    /// Zero-based line index.
    pub line: u32,
    /// Zero-based character offset (UTF-16 code units).
    pub character: u32,
}

/// Zero-based LSP range spanning `start` (inclusive) to `end` (exclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LspRange {
    /// Inclusive start position.
    pub start: LspPosition,
    /// Exclusive end position.
    pub end: LspPosition,
}

/// One LSP `Diagnostic` object as published by `textDocument/publishDiagnostics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LspDiagnostic {
    /// Zero-based range the diagnostic applies to.
    pub range: LspRange,
    /// LSP severity code (1 = error, 2 = warning, 3 = information).
    pub severity: u32,
    /// SORARK rule ID (e.g. `ARK-STOR-002`) surfaced as the diagnostic code.
    pub code: String,
    /// Emitting analyzer name (`sorark`).
    pub source: String,
    /// Human-readable message combining title, message, help, and contract item.
    pub message: String,
}

/// Converts one SORARK [`Diagnostic`] into an LSP diagnostic with 0-based positions,
/// mapped severity, and the rule ID populated as the diagnostic `code`.
#[must_use]
pub fn to_lsp_diagnostic(diag: &Diagnostic) -> LspDiagnostic {
    let span = diag
        .span
        .clone()
        .unwrap_or_else(|| SourceSpan::new("<unknown>", 1, 1));
    LspDiagnostic {
        range: span_to_range(&span),
        severity: severity_to_lsp(diag.severity),
        code: diag.rule_id.clone(),
        source: "sorark".to_string(),
        message: format_message(diag),
    }
}

/// Converts every SORARK diagnostic into ordered LSP diagnostics for one document.
#[must_use]
pub fn to_lsp_diagnostics(diags: &[Diagnostic]) -> Vec<LspDiagnostic> {
    diags.iter().map(to_lsp_diagnostic).collect()
}

/// Maps 1-based SORARK spans to 0-based LSP ranges.
fn span_to_range(span: &SourceSpan) -> LspRange {
    let start = LspPosition {
        line: span.line.saturating_sub(1) as u32,
        character: span.column.saturating_sub(1) as u32,
    };
    let snippet_len = span.snippet.as_deref().map_or(1, |s| s.chars().count());
    let end = LspPosition {
        line: span.end_line.unwrap_or(span.line).saturating_sub(1) as u32,
        character: start.character + snippet_len.max(1) as u32,
    };
    LspRange { start, end }
}

/// Maps a SORARK [`Severity`] onto the LSP severity code scale.
fn severity_to_lsp(severity: Severity) -> u32 {
    match severity {
        Severity::Error => lsp_severity::ERROR,
        Severity::Warning => lsp_severity::WARNING,
        Severity::Info => lsp_severity::INFORMATION,
    }
}

/// Builds the human-readable LSP message body from a SORARK diagnostic.
fn format_message(diag: &Diagnostic) -> String {
    let mut message = format!("{}: {}", diag.title, diag.message);
    if !diag.help.is_empty() {
        let _ = write!(message, " Help: {}", diag.help);
    }
    if let Some(item) = &diag.contract_item {
        let _ = write!(message, " (contract item: {item})");
    }
    message
}

/// Converts a [`QuickFix`] into an LSP `CodeAction` (`kind: "quickfix"`) targeting `uri`.
#[must_use]
pub fn quick_fix_to_code_action(uri: &str, fix: &QuickFix) -> Value {
    let line = fix.insert_before_line.saturating_sub(1);
    json!({
        "title": fix.title,
        "kind": "quickfix",
        "edit": {
            "changes": {
                uri: [{
                    "range": {
                        "start": { "line": line, "character": 0 },
                        "end": { "line": line, "character": 0 }
                    },
                    "newText": fix.new_text
                }]
            }
        }
    })
}

/// Formats a [`RuleDescriptor`] into an LSP `Hover` payload with Markdown documentation.
#[must_use]
pub fn rule_descriptor_to_hover(rule: &RuleDescriptor) -> Value {
    let markdown = format!(
        "### `{}` — {}\n\n{}\n\n**Remediation:** {}",
        rule.id, rule.title, rule.description, rule.remediation
    );
    json!({
        "contents": {
            "kind": "markdown",
            "value": markdown
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sorark_ir::{Confidence, RuleCategory};

    fn sample_diagnostic(severity: Severity, line: usize, column: usize) -> Diagnostic {
        Diagnostic {
            rule_id: "ARK-STOR-002".to_string(),
            title: "Missing TTL Extension".to_string(),
            severity,
            confidence: Confidence::High,
            category: RuleCategory::StateArchival,
            message: "Persistent write without extend_ttl.".to_string(),
            help: "Call extend_ttl after the write.".to_string(),
            span: Some(
                SourceSpan::new("src/lib.rs", line, column)
                    .with_snippet("env.storage().persistent().set(&key, &amount);"),
            ),
            contract_item: Some("deposit".to_string()),
        }
    }

    #[test]
    fn converts_one_based_spans_to_zero_based_lsp_ranges() {
        let lsp_diag = to_lsp_diagnostic(&sample_diagnostic(Severity::Error, 12, 5));
        assert_eq!(lsp_diag.range.start.line, 11, "line must become 0-based");
        assert_eq!(
            lsp_diag.range.start.character, 4,
            "column must become 0-based"
        );
        assert_eq!(lsp_diag.range.end.line, 11);
        assert_eq!(
            lsp_diag.range.end.character,
            4 + "env.storage().persistent().set(&key, &amount);"
                .chars()
                .count() as u32
        );
    }

    #[test]
    fn maps_severity_levels_onto_lsp_scale() {
        assert_eq!(
            to_lsp_diagnostic(&sample_diagnostic(Severity::Error, 1, 1)).severity,
            lsp_severity::ERROR
        );
        assert_eq!(
            to_lsp_diagnostic(&sample_diagnostic(Severity::Warning, 1, 1)).severity,
            lsp_severity::WARNING
        );
        assert_eq!(
            to_lsp_diagnostic(&sample_diagnostic(Severity::Info, 1, 1)).severity,
            lsp_severity::INFORMATION
        );
    }

    #[test]
    fn populates_rule_code_source_and_message_body() {
        let lsp_diag = to_lsp_diagnostic(&sample_diagnostic(Severity::Warning, 8, 3));
        assert_eq!(lsp_diag.code, "ARK-STOR-002");
        assert_eq!(lsp_diag.source, "sorark");
        assert!(lsp_diag.message.contains("Missing TTL Extension"));
        assert!(lsp_diag.message.contains("Help:"));
        assert!(lsp_diag.message.contains("contract item: deposit"));
    }

    #[test]
    fn serializes_rule_codes_into_the_lsp_wire_format() {
        let json = serde_json::to_value(to_lsp_diagnostics(&[
            sample_diagnostic(Severity::Error, 3, 1),
            sample_diagnostic(Severity::Warning, 9, 2),
        ]))
        .unwrap();
        let rendered = json.to_string();
        assert!(rendered.contains(r#""code":"ARK-STOR-002""#));
        assert!(rendered.contains(r#""source":"sorark""#));
        assert!(rendered.contains(r#""line":2"#));
        assert!(rendered.contains(r#""line":8"#));
        assert!(rendered.contains(r#""severity":1"#));
        assert!(rendered.contains(r#""severity":2"#));
    }

    #[test]
    fn batches_diagnostics_in_order() {
        let diags = vec![
            sample_diagnostic(Severity::Error, 3, 1),
            sample_diagnostic(Severity::Warning, 9, 2),
        ];
        let lsp_diags = to_lsp_diagnostics(&diags);
        assert_eq!(lsp_diags.len(), 2);
        assert_eq!(lsp_diags[0].range.start.line, 2);
        assert_eq!(lsp_diags[1].range.start.line, 8);
    }
}
