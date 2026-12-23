//! LSP-compatible quick-fix suggestions for SORARK diagnostics.
//!
//! Each [`QuickFix`] describes a single-file text insertion that an editor's
//! LSP client (or the `--suggest-patch` CLI flag) can apply to resolve a
//! diagnostic without manual edits.

use crate::diagnostic::Diagnostic;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// A single-file text edit that resolves or suppresses a diagnostic.
///
/// The edit is represented as an insertion before the target line so that
/// language servers can map it to a `TextEdit` / `WorkspaceEdit` without
/// requiring the original source text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFix {
    /// Human-readable title shown in the editor's code-action menu.
    pub title: String,
    /// File path the edit applies to (from the diagnostic span).
    pub file: String,
    /// 1-based line number where the new text should be inserted **before**.
    pub insert_before_line: usize,
    /// The text to insert, including a trailing newline.
    pub new_text: String,
    /// Rule ID this fix addresses.
    pub rule_id: String,
}

/// Returns an `extend_ttl` quick fix for an `ARK-STOR-002` diagnostic, or
/// `None` if the diagnostic has no usable span or is not for `ARK-STOR-002`.
///
/// The generated insertion adds the appropriate
/// `env.storage().<tier>().extend_ttl(...)` call on the line after the
/// offending storage write.
///
/// # Quick-fix for `feat(lsp)`: extend_ttl quick fix (#237)
#[must_use]
pub fn extend_ttl_quick_fix(diag: &Diagnostic) -> Option<QuickFix> {
    if diag.rule_id != "ARK-STOR-002" {
        return None;
    }
    let span = diag.span.as_ref()?;
    let snippet = span.snippet.as_deref().unwrap_or("");

    let suggested_call = if snippet.contains(".instance()") {
        "    env.storage().instance().extend_ttl(17_280, 518_400);".to_string()
    } else {
        // Extract the storage key from the `.set(&key, ...)` snippet when possible.
        let key_arg = extract_first_arg_from_set_snippet(snippet).unwrap_or("&key");
        format!("    env.storage().persistent().extend_ttl({key_arg}, 17_280, 518_400);")
    };

    Some(QuickFix {
        title: format!(
            "Insert `extend_ttl` after storage write on line {}",
            span.line
        ),
        file: span.file.clone(),
        insert_before_line: span.line + 1,
        new_text: format!("{suggested_call}\n"),
        rule_id: diag.rule_id.clone(),
    })
}

/// Returns a `require_auth()` guard scaffold quick fix for an `ARK-UPG-001` diagnostic,
/// or `None` if the diagnostic has no usable span or is not for `ARK-UPG-001`.
#[must_use]
pub fn require_auth_upgrade_quick_fix(diag: &Diagnostic) -> Option<QuickFix> {
    if diag.rule_id != "ARK-UPG-001" {
        return None;
    }
    let span = diag.span.as_ref()?;
    let indent = span
        .snippet
        .as_deref()
        .map(leading_spaces)
        .unwrap_or_default();

    Some(QuickFix {
        title: format!(
            "Insert `admin.require_auth()` guard before upgrade on line {}",
            span.line
        ),
        file: span.file.clone(),
        insert_before_line: span.line,
        new_text: format!(
            "{indent}let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();\n\
             {indent}admin.require_auth();\n"
        ),
        rule_id: diag.rule_id.clone(),
    })
}

/// Returns the primary code-remediation quick fix for `diag` (excluding `sorark-ignore`), if any.
#[must_use]
pub fn remediation_quick_fix(diag: &Diagnostic) -> Option<QuickFix> {
    match diag.rule_id.as_str() {
        "ARK-STOR-002" => extend_ttl_quick_fix(diag),
        "ARK-UPG-001" => require_auth_upgrade_quick_fix(diag),
        _ => None,
    }
}

/// Returns a `sorark-ignore` quick fix for any diagnostic, or `None` if the
/// diagnostic has no usable span.
///
/// The generated insertion adds a `// sorark-ignore: <RULE_ID>` comment on
/// the line immediately before the offending line so the inline suppression
/// parser silences the diagnostic without touching the source logic.
///
/// # Quick-fix for `feat(lsp)`: sorark-ignore quick fix (#238)
#[must_use]
pub fn sorark_ignore_quick_fix(diag: &Diagnostic) -> Option<QuickFix> {
    let span = diag.span.as_ref()?;
    // Determine indentation from the snippet so the comment aligns with the code.
    let indent = span
        .snippet
        .as_deref()
        .map(leading_spaces)
        .unwrap_or_default();

    Some(QuickFix {
        title: format!("Suppress {} with `sorark-ignore` comment", diag.rule_id),
        file: span.file.clone(),
        insert_before_line: span.line,
        new_text: format!("{indent}// sorark-ignore: {}\n", diag.rule_id),
        rule_id: diag.rule_id.clone(),
    })
}

/// Returns all quick fixes available for `diag`.
///
/// For rules with a code remediation (`ARK-STOR-002`, `ARK-UPG-001`), returns both the
/// remediation fix and a `sorark-ignore` suppression fix. For all other rules with a span,
/// returns the `sorark-ignore` fix.
#[must_use]
pub fn quick_fixes_for(diag: &Diagnostic) -> Vec<QuickFix> {
    let mut fixes = Vec::new();
    if let Some(fix) = remediation_quick_fix(diag) {
        fixes.push(fix);
    }
    if let Some(fix) = sorark_ignore_quick_fix(diag) {
        fixes.push(fix);
    }
    fixes
}

/// Renders unified diff patches for every diagnostic that has an automatic code remediation.
///
/// Shared by `sorark lint --suggest-patch` so CLI patch suggestions and LSP quick fixes
/// always stay in sync.
#[must_use]
pub fn render_suggested_patches(diagnostics: &[Diagnostic]) -> String {
    let mut out = String::new();
    for diag in diagnostics {
        let Some(fix) = remediation_quick_fix(diag) else {
            continue;
        };
        let Some(span) = &diag.span else {
            continue;
        };
        let snippet = span.snippet.as_deref().unwrap_or("");
        let added_lines: Vec<&str> = fix.new_text.lines().map(str::trim_start).collect();
        let new_count = 1 + added_lines.len();
        let _ = writeln!(out, "--- a/{}", fix.file);
        let _ = writeln!(out, "+++ b/{}", fix.file);
        let _ = writeln!(out, "@@ -{},1 +{},{} @@", span.line, span.line, new_count);
        if fix.insert_before_line <= span.line {
            for line in added_lines {
                let _ = writeln!(out, "+{line}");
            }
            let _ = writeln!(out, " {snippet}");
        } else {
            let _ = writeln!(out, " {snippet}");
            for line in added_lines {
                let _ = writeln!(out, "+{line}");
            }
        }
    }
    out
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Extracts the first argument (`&key`) from a `.set(&key, &val)` or
/// `.update(&key, ...)` source snippet.
fn extract_first_arg_from_set_snippet(snippet: &str) -> Option<&str> {
    let marker_pos = snippet.find(".set(").or_else(|| snippet.find(".update("))?;
    let after_open = &snippet[marker_pos..];
    let open_paren = after_open.find('(')?;
    let args_slice = &after_open[open_paren + 1..];
    let end = args_slice.find(',').or_else(|| args_slice.find(')'))?;
    Some(args_slice[..end].trim())
}

/// Returns the leading whitespace of `s`.
fn leading_spaces(s: &str) -> &str {
    let trimmed = s.trim_start();
    &s[..s.len() - trimmed.len()]
}

// ── Diagnostic stub helpers ───────────────────────────────────────────────────

#[cfg(test)]
impl QuickFix {
    /// Convenience method used in tests to check the inserted text.
    pub fn new_text_trimmed(&self) -> &str {
        self.new_text.trim()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Confidence, Diagnostic, RuleCategory, Severity, SourceSpan};

    fn stor002_diag(snippet: &str, instance: bool) -> Diagnostic {
        let storage = if instance { "instance" } else { "persistent" };
        let mut span = SourceSpan::new("src/lib.rs", 42, 1);
        span.snippet = Some(format!(
            "        env.storage().{storage}().set({snippet}, &val);"
        ));
        Diagnostic::builder(
            "ARK-STOR-002",
            "Missing extend_ttl After Storage Write",
            RuleCategory::ResourceBudget,
            Severity::Warning,
        )
        .confidence(Confidence::High)
        .message("missing extend_ttl")
        .span(span)
        .build()
    }

    fn ark_diff_diag(rule_id: &str, line: usize) -> Diagnostic {
        let mut span = SourceSpan::new("v2/lib.rs", line, 1);
        span.snippet = Some("    pub event: TransferEvent,".to_string());
        Diagnostic::builder(
            rule_id,
            "Some rule",
            RuleCategory::AbiCompatibility,
            Severity::Warning,
        )
        .confidence(Confidence::High)
        .message("breaking change")
        .span(span)
        .build()
    }

    // ── extend_ttl quick fix (#237) ──────────────────────────────────────────

    #[test]
    fn extend_ttl_fix_for_instance_storage() {
        let diag = stor002_diag("", true);
        let fix = extend_ttl_quick_fix(&diag).expect("should produce fix for ARK-STOR-002");
        assert_eq!(fix.rule_id, "ARK-STOR-002");
        assert_eq!(fix.file, "src/lib.rs");
        assert_eq!(fix.insert_before_line, 43, "must insert after line 42");
        assert!(
            fix.new_text.contains("instance().extend_ttl("),
            "should suggest instance extend_ttl, got: {:?}",
            fix.new_text
        );
    }

    #[test]
    fn extend_ttl_fix_for_persistent_storage_extracts_key_arg() {
        let diag = stor002_diag("&data_key", false);
        let fix = extend_ttl_quick_fix(&diag).expect("should produce fix for ARK-STOR-002");
        assert!(
            fix.new_text.contains("persistent().extend_ttl(&data_key,"),
            "should forward key arg, got: {:?}",
            fix.new_text
        );
    }

    #[test]
    fn extend_ttl_fix_returns_none_for_non_stor002_rule() {
        let diag = ark_diff_diag("ARK-DIFF-006", 10);
        assert!(
            extend_ttl_quick_fix(&diag).is_none(),
            "extend_ttl fix should not apply to ARK-DIFF-006"
        );
    }

    #[test]
    fn extend_ttl_fix_returns_none_for_diagnostic_without_span() {
        let diag = Diagnostic::builder(
            "ARK-STOR-002",
            "Missing extend_ttl",
            RuleCategory::ResourceBudget,
            Severity::Warning,
        )
        .confidence(Confidence::High)
        .message("no span")
        .build();
        assert!(extend_ttl_quick_fix(&diag).is_none());
    }

    // ── sorark-ignore quick fix (#238) ───────────────────────────────────────

    #[test]
    fn sorark_ignore_fix_inserts_comment_before_offending_line() {
        let diag = ark_diff_diag("ARK-DIFF-006", 15);
        let fix = sorark_ignore_quick_fix(&diag).expect("should produce sorark-ignore fix");
        assert_eq!(fix.rule_id, "ARK-DIFF-006");
        assert_eq!(fix.file, "v2/lib.rs");
        assert_eq!(
            fix.insert_before_line, 15,
            "comment must be inserted before line 15"
        );
        assert!(
            fix.new_text.contains("// sorark-ignore: ARK-DIFF-006"),
            "must contain sorark-ignore directive, got: {:?}",
            fix.new_text
        );
    }

    #[test]
    fn sorark_ignore_fix_preserves_snippet_indentation() {
        let diag = ark_diff_diag("ARK-DIFF-006", 20);
        let fix = sorark_ignore_quick_fix(&diag).unwrap();
        // Snippet starts with 4 spaces → comment should too.
        assert!(
            fix.new_text.starts_with("    //"),
            "comment indentation should match snippet, got: {:?}",
            fix.new_text
        );
    }

    #[test]
    fn sorark_ignore_fix_returns_none_without_span() {
        let diag = Diagnostic::builder(
            "ARK-STOR-002",
            "Missing extend_ttl",
            RuleCategory::ResourceBudget,
            Severity::Warning,
        )
        .confidence(Confidence::High)
        .message("no span")
        .build();
        assert!(sorark_ignore_quick_fix(&diag).is_none());
    }

    // ── quick_fixes_for ──────────────────────────────────────────────────────

    #[test]
    fn quick_fixes_for_ark_stor002_returns_two_fixes() {
        let diag = stor002_diag("&key", false);
        let fixes = quick_fixes_for(&diag);
        assert_eq!(
            fixes.len(),
            2,
            "ARK-STOR-002 should have extend_ttl + ignore"
        );
        assert!(fixes.iter().any(|f| f.new_text.contains("extend_ttl")));
        assert!(fixes.iter().any(|f| f.new_text.contains("sorark-ignore")));
    }

    #[test]
    fn quick_fixes_for_non_stor_rule_returns_only_ignore_fix() {
        let diag = ark_diff_diag("ARK-DIFF-006", 5);
        let fixes = quick_fixes_for(&diag);
        assert_eq!(fixes.len(), 1);
        assert!(fixes[0].new_text.contains("sorark-ignore: ARK-DIFF-006"));
    }
}
