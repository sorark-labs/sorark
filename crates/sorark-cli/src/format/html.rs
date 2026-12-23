//! Self-contained HTML5 report formatter (#38).

use sorark_ir::{Diagnostic, Severity};

/// Escapes all five HTML special characters to prevent source-snippet injection.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn severity_badge(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "Error",
        Severity::Warning => "Warning",
        Severity::Info => "Info",
    }
}

/// Renders a self-contained HTML5 document with inline CSS and no external assets.
#[must_use]
pub fn render_diagnostics_html(diagnostics: &[Diagnostic]) -> String {
    let mut html = String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>SORARK Audit Report</title><style>\
         body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:60rem}\
         .badge{padding:.15rem .5rem;border-radius:.25rem;color:#fff}\
         .Error{background:#b91c1c}.Warning{background:#b45309}.Info{background:#1d4ed8}\
         .card{border:1px solid #ddd;border-radius:.5rem;padding:1rem;margin:.75rem 0}\
         pre{background:#f6f8fa;padding:.75rem;overflow:auto}</style></head><body>\
         <h1>SORARK Audit Report</h1><p>Total findings: ",
    );
    html.push_str(&diagnostics.len().to_string());
    html.push_str("</p>");
    for d in diagnostics {
        let badge = severity_badge(d.severity);
        html.push_str("<div class=\"card\"><span class=\"badge ");
        html.push_str(badge);
        html.push_str("\">");
        html.push_str(badge);
        html.push_str("</span> <strong>");
        html.push_str(&escape_html(&d.rule_id));
        html.push_str("</strong><p>");
        html.push_str(&escape_html(&d.message));
        html.push_str("</p>");
        if let Some(span) = &d.span {
            html.push_str("<p><small>");
            html.push_str(&escape_html(&span.file));
            html.push_str(":");
            html.push_str(&span.line.to_string());
            html.push_str("</small></p>");
            if let Some(snippet) = &span.snippet {
                html.push_str("<pre>");
                html.push_str(&escape_html(snippet));
                html.push_str("</pre>");
            }
        }
        if !d.help.is_empty() {
            html.push_str("<p><em>Remediation: ");
            html.push_str(&escape_html(&d.help));
            html.push_str("</em></p>");
        }
        html.push_str("</div>");
    }
    html.push_str("</body></html>");
    html
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_special_characters() {
        assert_eq!(escape_html("<a href=\"x\">&'</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;");
    }

    #[test]
    fn renders_self_contained_html5() {
        let out = render_diagnostics_html(&[]);
        assert!(out.starts_with("<!doctype html>"));
        assert!(out.contains("<style>"));
        assert!(!out.contains("http://"));
        assert!(!out.contains("https://"));
    }
}
