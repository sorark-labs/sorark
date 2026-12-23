//! Output formatting dispatchers (`Text`, `Json`, `Sarif`, `Markdown`, `Github`, and `Gitlab`) for `sorark-cli`.

mod github;
mod html;
mod gitlab;
mod inspect;
mod json;
mod markdown;
mod sarif;
mod text;

use clap::ValueEnum;
use github::render_diagnostics_github;
use html::render_diagnostics_html;
use gitlab::render_diagnostics_gitlab;
use inspect::{render_wasm_inspection_markdown, render_wasm_inspection_text};
use json::render_diagnostics_json;
use markdown::{render_diagnostics_markdown, render_rule_explain_markdown, render_rules_markdown};
use sarif::render_diagnostics_sarif;
use serde::Serialize;
use sorark_ir::{Diagnostic, RuleDescriptor, Severity};
use sorark_wasm::WasmInspectionReport;
use text::{render_diagnostics_text, render_rule_explain_text, render_rules_text};

/// Supported output formats for `sorark` commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable Rust compiler-style terminal output.
    Text,
    /// Schema-versioned JSON report.
    Json,
    /// OASIS SARIF v2.1.0 JSON document for GitHub Code Scanning.
    Sarif,
    /// GitHub-Flavored Markdown table for PR comments and CI job summaries.
    Markdown,
    /// GitHub Actions workflow annotation commands (`::error file=...,line=...::...`).
    Github,
    /// GitLab Code Quality JSON report for `artifacts:reports:codequality`.
    Gitlab,
    /// Self-contained HTML5 audit report.
    Html,
}

/// Aggregate count of findings grouped by [`Severity`].
#[derive(Debug, Clone, Copy, Serialize)]
pub struct DiagnosticCounts {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub total: usize,
}

impl DiagnosticCounts {
    /// Computes aggregate counts across a slice of [`Diagnostic`]s.
    #[must_use]
    pub fn from_slice(diagnostics: &[Diagnostic]) -> Self {
        let mut errors = 0;
        let mut warnings = 0;
        let mut infos = 0;
        for d in diagnostics {
            match d.severity {
                Severity::Error => errors += 1,
                Severity::Warning => warnings += 1,
                Severity::Info => infos += 1,
            }
        }
        Self {
            errors,
            warnings,
            infos,
            total: diagnostics.len(),
        }
    }
}

/// Rendering options passed to a [`DiagnosticFormatter`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RenderOptions {
    /// Enable ANSI terminal colors when supported by the formatter (`OutputFormat::Text`).
    pub color: bool,
}

/// Strategy trait for rendering [`Diagnostic`] slices into an output format.
///
/// New output formats (e.g. HTML, Checkstyle) implement this trait in a dedicated submodule
/// and wire themselves into [`OutputFormat::formatter`].
pub trait DiagnosticFormatter: Send + Sync {
    /// Formats `diagnostics` according to `options`.
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        options: RenderOptions,
    ) -> Result<String, serde_json::Error>;
}

struct TextFormatter;
impl DiagnosticFormatter for TextFormatter {
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        options: RenderOptions,
    ) -> Result<String, serde_json::Error> {
        Ok(render_diagnostics_text(diagnostics, options.color))
    }
}

struct JsonFormatter;
impl DiagnosticFormatter for JsonFormatter {
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        _options: RenderOptions,
    ) -> Result<String, serde_json::Error> {
        render_diagnostics_json(diagnostics)
    }
}

struct SarifFormatter;
impl DiagnosticFormatter for SarifFormatter {
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        _options: RenderOptions,
    ) -> Result<String, serde_json::Error> {
        render_diagnostics_sarif(diagnostics)
    }
}

struct MarkdownFormatter;
impl DiagnosticFormatter for MarkdownFormatter {
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        _options: RenderOptions,
    ) -> Result<String, serde_json::Error> {
        Ok(render_diagnostics_markdown(diagnostics))
    }
}

struct GithubFormatter;
impl DiagnosticFormatter for GithubFormatter {
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        _options: RenderOptions,
    ) -> Result<String, serde_json::Error> {
        Ok(render_diagnostics_github(diagnostics))
    }
}

struct GitlabFormatter;
impl DiagnosticFormatter for GitlabFormatter {
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        _options: RenderOptions,
    ) -> Result<String, serde_json::Error> {
        render_diagnostics_gitlab(diagnostics)
    }
}

struct HtmlFormatter;
impl DiagnosticFormatter for HtmlFormatter {
    fn render(
        &self,
        diagnostics: &[Diagnostic],
        _options: RenderOptions,
    ) -> Result<String, serde_json::Error> {
        Ok(render_diagnostics_html(diagnostics))
    }
}

impl OutputFormat {
    /// Returns the zero-allocation static [`DiagnosticFormatter`] for this output format.
    #[must_use]
    pub fn formatter(self) -> &'static dyn DiagnosticFormatter {
        match self {
            Self::Text => &TextFormatter,
            Self::Json => &JsonFormatter,
            Self::Sarif => &SarifFormatter,
            Self::Markdown => &MarkdownFormatter,
            Self::Github => &GithubFormatter,
            Self::Gitlab => &GitlabFormatter,
            Self::Html => &HtmlFormatter,
        }
    }
}

/// Renders a slice of [`Diagnostic`] items in the requested [`OutputFormat`].
///
/// `color` only affects [`OutputFormat::Text`]; every other format is always plain.
pub fn render_diagnostics(
    diagnostics: &[Diagnostic],
    format: OutputFormat,
    color: bool,
) -> Result<String, serde_json::Error> {
    format
        .formatter()
        .render(diagnostics, RenderOptions { color })
}

/// Renders a [`WasmInspectionReport`] in Text, JSON, or Markdown format.
pub fn render_wasm_inspection(
    report: &WasmInspectionReport,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Json | OutputFormat::Sarif | OutputFormat::Gitlab | OutputFormat::Html => {
            serde_json::to_string_pretty(report)
        }
        OutputFormat::Markdown => Ok(render_wasm_inspection_markdown(report)),
        OutputFormat::Text | OutputFormat::Github | OutputFormat::Html => Ok(render_wasm_inspection_text(report)),
    }
}

/// Renders the built-in [`RuleDescriptor`] catalog in the requested [`OutputFormat`].
pub fn render_rule_catalog(
    catalog: &[RuleDescriptor],
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Json | OutputFormat::Sarif | OutputFormat::Gitlab | OutputFormat::Html => {
            serde_json::to_string_pretty(catalog)
        }
        OutputFormat::Markdown => Ok(render_rules_markdown(catalog)),
        OutputFormat::Text | OutputFormat::Github | OutputFormat::Html => Ok(render_rules_text(catalog)),
    }
}

/// Renders a detailed explanation and code examples for a single [`RuleDescriptor`].
pub fn render_rule_explanation(
    rule: &RuleDescriptor,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Json | OutputFormat::Sarif | OutputFormat::Gitlab | OutputFormat::Html => {
            serde_json::to_string_pretty(rule)
        }
        OutputFormat::Markdown => Ok(render_rule_explain_markdown(rule)),
        OutputFormat::Text | OutputFormat::Github | OutputFormat::Html => Ok(render_rule_explain_text(rule)),
    }
}
