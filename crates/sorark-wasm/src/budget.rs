//! `ARK-WASM-001` resource budget and SEP-0048 custom section diagnostics.

use crate::metrics::WasmMetrics;
use sorark_ir::{Confidence, Diagnostic, RuleCategory, Severity, SorarkConfig, SourceSpan};

/// Rule IDs emitted by the compiled-WASM resource budget engine.
pub const WASM_RULE_IDS: &[&str] = &[
    "ARK-WASM-001",
    "ARK-WASM-002",
    "ARK-WASM-003",
    "ARK-WASM-004",
    "ARK-WASM-005",
];

/// Evaluates `ARK-WASM-001` diagnostics for a compiled `.wasm` binary:
/// 1. Binary byte size vs. Stellar ledger entry limits (`wasm_max_bytes` / `wasm_warn_bytes`).
/// 2. Presence of SEP-0048 `contractspecv0` and `contractenvmetav0` sections.
pub(crate) fn evaluate_wasm_diagnostics(
    path_label: &str,
    metrics: &WasmMetrics,
    config: &SorarkConfig,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if config.is_rule_enabled("ARK-WASM-001") {
        check_wasm_byte_size(path_label, metrics, config, &mut out);
        check_required_custom_sections(path_label, metrics, &mut out);
    }
    if config.is_rule_enabled("ARK-WASM-002") {
        check_wasm_memory_and_exports(path_label, metrics, config, &mut out);
    }
    if config.is_rule_enabled("ARK-WASM-003") {
        check_wasm_float_instructions(path_label, metrics, &mut out);
    }
    if config.is_rule_enabled("ARK-WASM-005") {
        check_host_import_budget(path_label, metrics, config, &mut out);
    }
    if config.is_rule_enabled("ARK-WASM-004") && !metrics.panic_string_matches.is_empty() {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-004",
                "Unstripped Rust Panic/Debug Strings in WASM",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "WASM `{path_label}` contains Rust panic/debug markers: {}.",
                metrics.panic_string_matches.join(", ")
            ))
            .help("Use [profile.release] opt-level = \"z\", lto = true, and strip = \"symbols\".")
            .span(SourceSpan::new(path_label, 1, 1))
            .build(),
        );
    }
    config.apply_severity_overrides(&mut out);
    out
}

/// Checks `ARK-WASM-003`: presence of non-deterministic IEEE-754 floating-point instructions.
fn check_wasm_float_instructions(
    path_label: &str,
    metrics: &WasmMetrics,
    out: &mut Vec<Diagnostic>,
) {
    if metrics.float_instruction_count > 0 {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-003",
                "Floating-Point Instructions in Compiled Soroban WASM",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "WASM binary `{path_label}` contains {} IEEE-754 floating-point (`f32`/`f64`) instruction(s).",
                metrics.float_instruction_count
            ))
            .help(
                "Replace floating-point arithmetic with deterministic fixed-point integer math (`i128`, `u128`, `I256`, `U256`).",
            )
            .span(SourceSpan::new(path_label, 1, 1))
            .build(),
        );
    }
}

/// Checks `ARK-WASM-002`: excessive initial WASM linear memory pages or exported symbol count.
fn check_wasm_memory_and_exports(
    path_label: &str,
    metrics: &WasmMetrics,
    config: &SorarkConfig,
    out: &mut Vec<Diagnostic>,
) {
    if let Some(pages) = metrics.initial_memory_pages
        && pages > config.wasm_max_initial_memory_pages
    {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-002",
                "Excessive WASM Initial Linear Memory Pages",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "WASM binary `{path_label}` requests {pages} initial linear memory pages ({} KiB), exceeding the configured threshold of {} pages ({} KiB).",
                u128::from(pages) * 64,
                config.wasm_max_initial_memory_pages,
                u128::from(config.wasm_max_initial_memory_pages) * 64
            ))
            .help(
                "Avoid large static buffers in `#![no_std]` Soroban contracts; allocate dynamic collections via Soroban host types (`Vec`, `Map`, `Bytes`).",
            )
            .span(SourceSpan::new(path_label, 1, 1))
            .build(),
        );
    }

    if metrics.export_count > config.wasm_max_exports {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-002",
                "Excessive WASM Exported Symbol Count",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "WASM binary `{path_label}` exports {} WebAssembly symbols, exceeding the configured threshold of {} exports.",
                metrics.export_count, config.wasm_max_exports
            ))
            .help(
                "Restrict `#[contractimpl]` public methods to required external entrypoints and move internal utilities into non-exported helper functions.",
            )
            .span(SourceSpan::new(path_label, 1, 1))
            .build(),
        );
    }
}

/// Checks whether the `.wasm` binary exceeds the error or warning byte-size thresholds.
fn check_wasm_byte_size(
    path_label: &str,
    metrics: &WasmMetrics,
    config: &SorarkConfig,
    out: &mut Vec<Diagnostic>,
) {
    let span = SourceSpan::new(path_label, 1, 1);

    if metrics.byte_size > config.wasm_max_bytes {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-001",
                "WASM Binary Exceeds Stellar Ledger Entry Size Limit",
                RuleCategory::ResourceBudget,
                Severity::Error,
            )
            .confidence(Confidence::High)
            .message(format!(
                "Compiled contract `{path_label}` is {} bytes ({:.1} KiB), exceeding the Stellar Mainnet ledger entry maximum of {} bytes (64.0 KiB).",
                metrics.byte_size,
                metrics.byte_size as f64 / 1024.0,
                config.wasm_max_bytes
            ))
            .help(
                "Configure `[profile.release]` with `opt-level = \"z\"`, `lto = true`, `codegen-units = 1`, `strip = \"symbols\"` and build via `stellar contract build`.",
            )
            .span(span)
            .build(),
        );
    } else if metrics.byte_size > config.wasm_warn_bytes {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-001",
                "WASM Binary Approaching Stellar Ledger Size Limit",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "Compiled contract `{path_label}` is {} bytes ({:.1} KiB), exceeding the warning threshold of {} bytes ({:.1} KiB).",
                metrics.byte_size,
                metrics.byte_size as f64 / 1024.0,
                config.wasm_warn_bytes,
                config.wasm_warn_bytes as f64 / 1024.0
            ))
            .help(
                "Reduce WASM binary size to minimize Soroban contract code rent and invocation instruction overhead.",
            )
            .span(span)
            .build(),
        );
    }
}

/// Emits warnings when standard SEP-0048 custom sections (`contractspecv0` or
/// `contractenvmetav0`) are missing from the `.wasm` binary.
fn check_required_custom_sections(
    path_label: &str,
    metrics: &WasmMetrics,
    out: &mut Vec<Diagnostic>,
) {
    if !metrics.has_contractspecv0 {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-001",
                "Missing SEP-0048 `contractspecv0` Custom Section",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "WASM binary `{path_label}` does not contain a `contractspecv0` section. Stellar SDKs, explorers, and upgrade compatibility checkers cannot inspect its interface."
            ))
            .help(
                "Ensure the contract uses `#[contract]` and `#[contractimpl]` from `soroban-sdk` and is compiled without stripping custom sections.",
            )
            .span(SourceSpan::new(path_label, 1, 1))
            .build(),
        );
    }

    if !metrics.has_contractenvmetav0 {
        out.push(
            Diagnostic::builder(
                "ARK-WASM-001",
                "Missing SEP-0048 `contractenvmetav0` Custom Section",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "WASM binary `{path_label}` does not contain a `contractenvmetav0` section declaring its target Soroban host protocol version."
            ))
            .help(
                "Compile the contract using `soroban-sdk` on target `wasm32-unknown-unknown` or `wasm32v1-none`.",
            )
            .span(SourceSpan::new(path_label, 1, 1))
            .build(),
        );
    }
}

/// Checks `ARK-WASM-005`: host-function import count exceeds the configured budget.
///
/// Soroban contracts that import an unusually large number of host functions may rely on
/// undocumented or deprecated host APIs, increase their metered resource footprint, and
/// become harder to audit. The default budget (`wasm_max_host_imports = 128`) matches
/// typical Soroban SDK-generated binaries; significantly higher counts indicate either
/// generated glue code that should be stripped or a non-standard SDK dependency.
fn check_host_import_budget(
    path_label: &str,
    metrics: &WasmMetrics,
    config: &SorarkConfig,
    out: &mut Vec<Diagnostic>,
) {
    let count = metrics.import_count;
    let budget = config.wasm_max_host_imports;
    if count > budget {
        // Collect a compact list of the first few imported names for context.
        let sample: Vec<&str> = metrics
            .host_import_names
            .iter()
            .take(5)
            .map(String::as_str)
            .collect();
        let sample_str = if sample.is_empty() {
            String::new()
        } else {
            format!(" (first {}: {})", sample.len(), sample.join(", "))
        };

        out.push(
            Diagnostic::builder(
                "ARK-WASM-005",
                "Host-Function Import Budget Exceeded",
                RuleCategory::ResourceBudget,
                Severity::Warning,
            )
            .confidence(Confidence::High)
            .message(format!(
                "WASM `{path_label}` imports {count} host functions, exceeding the configured budget of {budget}{sample_str}."
            ))
            .help(format!(
                "Review host-function imports and remove unused SDK features. \
                 Adjust `wasm_max_host_imports` in `sorark.toml` if the higher count is intentional \
                 (current budget: {budget})."
            ))
            .span(SourceSpan::new(path_label, 1, 1))
            .build(),
        );
    }
}
