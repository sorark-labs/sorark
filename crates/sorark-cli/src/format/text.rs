//! Compiler-style plain-text terminal formatter for SORARK diagnostics and rule catalog.

use super::DiagnosticCounts;
use sorark_ir::{Diagnostic, RuleDescriptor, Severity, SourceSpan};
use std::fmt::Write as _;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";

/// Returns the ANSI style used for a severity label (bold red, yellow, or cyan).
const fn severity_style(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "\x1b[1;31m",
        Severity::Warning => "\x1b[1;33m",
        Severity::Info => "\x1b[1;36m",
    }
}

/// Renders a slice of [`Diagnostic`]s in Rust compiler-style terminal text format.
///
/// When `color` is `true`, the severity label and rule ID are wrapped in ANSI color codes;
/// otherwise the output contains no escape sequences.
#[must_use]
pub(super) fn render_diagnostics_text(diagnostics: &[Diagnostic], color: bool) -> String {
    let mut out = String::new();

    for d in diagnostics {
        if color {
            let _ = writeln!(
                out,
                "{}{}{RESET}{BOLD}[{}]{RESET}: {}",
                severity_style(d.severity),
                d.severity.as_str(),
                d.rule_id,
                d.title
            );
        } else {
            let _ = writeln!(out, "{}[{}]: {}", d.severity.as_str(), d.rule_id, d.title);
        }
        if let Some(span) = &d.span {
            append_diagnostic_span(&mut out, span);
        }
        let _ = writeln!(out, "   = note: {}", d.message);
        let _ = writeln!(out, "   = help: {}\n", d.help);
    }

    let counts = DiagnosticCounts::from_slice(diagnostics);
    let _ = writeln!(
        out,
        "sorark summary: {} error(s), {} warning(s), {} info(s)",
        counts.errors, counts.warnings, counts.infos
    );
    out
}

/// Appends the `--> file:line:col` location header and optional code snippet block.
fn append_diagnostic_span(out: &mut String, span: &SourceSpan) {
    let _ = writeln!(out, "  --> {}:{}:{}", span.file, span.line, span.column);
    if let Some(snippet) = &span.snippet
        && !snippet.is_empty()
    {
        out.push_str("   |\n");
        let _ = writeln!(out, "{:>3} | {snippet}", span.line);
        out.push_str("   |\n");
    }
}

/// Renders the built-in [`RuleDescriptor`] catalog in human-readable terminal text format.
#[must_use]
pub(super) fn render_rules_text(catalog: &[RuleDescriptor]) -> String {
    let mut out = String::new();
    for r in catalog {
        let _ = writeln!(
            out,
            "{:<14} [{:<8}] ({})\n  {}\n  Remediation: {}\n",
            r.id, r.default_severity, r.category, r.title, r.remediation
        );
    }
    out
}

/// Renders a detailed explanation of a single [`RuleDescriptor`] including vulnerable and fixed code snippets.
#[must_use]
pub(super) fn render_rule_explain_text(rule: &RuleDescriptor) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} — {}\nCategory:         {}\nDefault Severity: {}\n",
        rule.id, rule.title, rule.category, rule.default_severity
    );
    let _ = writeln!(out, "Description:\n  {}\n", rule.description);
    let _ = writeln!(out, "Remediation:\n  {}\n", rule.remediation);
    let _ = writeln!(
        out,
        "Vulnerable Example:\n----------------------------------------\n{}\n----------------------------------------\n",
        rule.bad_example
    );
    let _ = writeln!(
        out,
        "Remediated Example:\n----------------------------------------\n{}\n----------------------------------------",
        rule.good_example
    );
    out
}

#[cfg(test)]
mod tests {
    use super::render_diagnostics_text;
    use sorark_ir::{Diagnostic, RuleCategory, Severity, SourceSpan};

    fn diagnostic(severity: Severity) -> Diagnostic {
        Diagnostic::builder(
            "ARK-STOR-001",
            "Example",
            RuleCategory::StorageSafety,
            severity,
        )
        .message("Example message.")
        .help("Example help.")
        .span(SourceSpan::new("src/lib.rs", 3, 5))
        .build()
    }

    fn sample() -> Vec<Diagnostic> {
        vec![
            diagnostic(Severity::Error),
            diagnostic(Severity::Warning),
            diagnostic(Severity::Info),
        ]
    }

    /// Removes ANSI SGR escape sequences (`ESC [ ... m`).
    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut in_escape = false;
        for c in s.chars() {
            if in_escape {
                in_escape = c != 'm';
            } else if c == '\x1b' {
                in_escape = true;
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn plain_rendering_has_no_escape_sequences() {
        let plain = render_diagnostics_text(&sample(), false);
        assert!(!plain.contains('\x1b'), "{plain}");
        assert!(plain.contains("error[ARK-STOR-001]: Example"), "{plain}");
    }

    #[test]
    fn colored_rendering_styles_severity_and_rule_id() {
        let colored = render_diagnostics_text(&sample(), true);
        assert!(colored.contains("\x1b[1;31merror\x1b[0m"), "{colored:?}");
        assert!(colored.contains("\x1b[1;33mwarning\x1b[0m"), "{colored:?}");
        assert!(colored.contains("\x1b[1;36minfo\x1b[0m"), "{colored:?}");
        assert!(
            colored.contains("\x1b[1m[ARK-STOR-001]\x1b[0m"),
            "{colored:?}"
        );
    }

    #[test]
    fn colored_rendering_matches_plain_once_escapes_are_removed() {
        let diagnostics = sample();
        assert_eq!(
            strip_ansi(&render_diagnostics_text(&diagnostics, true)),
            render_diagnostics_text(&diagnostics, false)
        );
    }
}
