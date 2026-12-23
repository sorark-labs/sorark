//! GitLab Code Quality report formatter (`--format gitlab`).
//!
//! Emits the JSON array GitLab reads from `artifacts:reports:codequality`, following the
//! CodeClimate-based GitLab Code Quality schema: each finding has a `description`,
//! `check_name`, `fingerprint`, `severity`, and `location` with a `path` and `lines.begin`.

use serde::Serialize;
use sorark_ir::{Diagnostic, Severity};

/// One entry of a GitLab Code Quality report.
#[derive(Debug, Serialize)]
struct CodeQualityIssue<'a> {
    description: String,
    check_name: &'a str,
    fingerprint: String,
    severity: &'static str,
    location: CodeQualityLocation<'a>,
}

#[derive(Debug, Serialize)]
struct CodeQualityLocation<'a> {
    path: &'a str,
    lines: CodeQualityLines,
}

#[derive(Debug, Serialize)]
struct CodeQualityLines {
    begin: usize,
}

/// Renders a slice of [`Diagnostic`]s as a GitLab Code Quality JSON array.
pub(super) fn render_diagnostics_gitlab(
    diagnostics: &[Diagnostic],
) -> Result<String, serde_json::Error> {
    let issues: Vec<CodeQualityIssue<'_>> = diagnostics
        .iter()
        .map(|d| {
            let (path, line) = match &d.span {
                Some(span) => (span.file.as_str(), span.line.max(1)),
                None => (".", 1),
            };
            CodeQualityIssue {
                description: format!("{}: {}", d.title, d.message),
                check_name: &d.rule_id,
                fingerprint: fingerprint(d, path, line),
                severity: gitlab_severity(d.severity),
                location: CodeQualityLocation {
                    path,
                    lines: CodeQualityLines { begin: line },
                },
            }
        })
        .collect();
    let mut out = serde_json::to_string_pretty(&issues)?;
    out.push('\n');
    Ok(out)
}

/// Maps SORARK severities onto GitLab Code Quality severities.
const fn gitlab_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "critical",
        Severity::Warning => "major",
        Severity::Info => "info",
    }
}

/// Computes a stable fingerprint from the rule, location, contract item, and message, so the
/// same finding keeps its fingerprint across runs and GitLab can track it between pipelines.
///
/// Uses two 64-bit FNV-1a hashes with different offsets, rendered as 32 hex digits.
fn fingerprint(d: &Diagnostic, path: &str, line: usize) -> String {
    let line = line.to_string();
    let column = d.span.as_ref().map_or(0, |s| s.column).to_string();
    let parts: [&str; 6] = [
        &d.rule_id,
        path,
        &line,
        &column,
        d.contract_item.as_deref().unwrap_or(""),
        &d.message,
    ];
    let hi = fnv1a(0xcbf2_9ce4_8422_2325, &parts);
    let lo = fnv1a(0x6c62_272e_07bb_0142, &parts);
    format!("{hi:016x}{lo:016x}")
}

fn fnv1a(offset: u64, parts: &[&str]) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = offset;
    for part in parts {
        for byte in part.bytes().chain(std::iter::once(0)) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::render_diagnostics_gitlab;
    use sorark_ir::{Diagnostic, RuleCategory, Severity, SourceSpan};

    fn diagnostic(rule: &str, severity: Severity, span: Option<SourceSpan>) -> Diagnostic {
        let builder =
            Diagnostic::builder(rule, "Example Title", RuleCategory::StorageSafety, severity)
                .message("Example message.")
                .help("Example help.");
        match span {
            Some(span) => builder.span(span).build(),
            None => builder.build(),
        }
    }

    fn render(diagnostics: &[Diagnostic]) -> serde_json::Value {
        let rendered = render_diagnostics_gitlab(diagnostics).unwrap();
        serde_json::from_str(&rendered).unwrap()
    }

    #[test]
    fn emits_exact_code_quality_structure() {
        let finding = diagnostic(
            "ARK-STOR-001",
            Severity::Error,
            Some(SourceSpan::new("src/lib.rs", 42, 9)),
        );
        let report = render(&[finding]);
        let issue = &report.as_array().unwrap()[0];
        let mut keys: Vec<&str> = issue
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "check_name",
                "description",
                "fingerprint",
                "location",
                "severity"
            ]
        );
        assert_eq!(issue["check_name"], "ARK-STOR-001");
        assert_eq!(issue["description"], "Example Title: Example message.");
        assert_eq!(issue["severity"], "critical");
        assert_eq!(
            issue["location"],
            serde_json::json!({ "path": "src/lib.rs", "lines": { "begin": 42 } })
        );
        let fingerprint = issue["fingerprint"].as_str().unwrap();
        assert_eq!(fingerprint.len(), 32);
        assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn maps_every_severity() {
        let report = render(&[
            diagnostic("ARK-A", Severity::Error, None),
            diagnostic("ARK-B", Severity::Warning, None),
            diagnostic("ARK-C", Severity::Info, None),
        ]);
        let severities: Vec<&str> = report
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["severity"].as_str().unwrap())
            .collect();
        assert_eq!(severities, ["critical", "major", "info"]);
    }

    #[test]
    fn fingerprints_are_deterministic_and_distinct() {
        let a = diagnostic(
            "ARK-STOR-001",
            Severity::Error,
            Some(SourceSpan::new("a.rs", 1, 1)),
        );
        let b = diagnostic(
            "ARK-STOR-001",
            Severity::Error,
            Some(SourceSpan::new("a.rs", 2, 1)),
        );
        let first = render(&[a.clone(), b.clone()]);
        let second = render(&[a, b]);
        assert_eq!(first, second);
        assert_ne!(first[0]["fingerprint"], first[1]["fingerprint"]);
    }

    #[test]
    fn findings_without_a_span_point_at_the_project_root() {
        let report = render(&[diagnostic("ARK-DIFF-001", Severity::Warning, None)]);
        assert_eq!(
            report[0]["location"],
            serde_json::json!({ "path": ".", "lines": { "begin": 1 } })
        );
    }

    #[test]
    fn empty_input_is_an_empty_array() {
        assert_eq!(render(&[]), serde_json::json!([]));
    }
}
