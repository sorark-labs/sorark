//! Execution handlers for each `sorark` CLI subcommand (`lint`, `diff`, `inspect`, `rules`, `init`).

use crate::cli::{Cli, Commands, FailOnSeverity, InitProfile};
use crate::format::{
    OutputFormat, render_diagnostics, render_rule_catalog, render_rule_explanation,
    render_wasm_inspection,
};
use crate::git_rev::load_contract_module_from_git_rev;
use crate::rpc;
use anyhow::{Context, Result, bail};
use sorark_ast::{AstEngineError, scan_rust_path};
use sorark_diff::compare_contract_modules;
use sorark_ir::{
    ContractModule, Diagnostic, RuleCategory, Severity, SorarkConfig, builtin_rule_catalog,
    check_sep40_conformance, check_sep41_conformance, check_sep050_conformance,
    find_rule_descriptor, render_suggested_patches,
};
use sorark_wasm::{inspect_wasm_bytes, inspect_wasm_file};
use std::io::IsTerminal as _;
use std::path::Path;
use std::process::ExitCode;

/// Stellar SEP interface conformance suites enabled on a `sorark lint` invocation.
#[derive(Debug, Clone, Copy, Default)]
struct SepChecks {
    sep40: bool,
    sep41: bool,
    sep050: bool,
}

impl SepChecks {
    /// Runs every enabled SEP conformance checker against `module`.
    fn run(self, module: &ContractModule, config: &SorarkConfig) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        if self.sep41 {
            out.extend(check_sep41_conformance(module, config));
        }
        if self.sep40 {
            out.extend(check_sep40_conformance(module, config));
        }
        if self.sep050 {
            out.extend(check_sep050_conformance(module, config));
        }
        out
    }
}

/// Options passed to `sorark lint`.
struct LintOptions<'a> {
    path: &'a Path,
    format: OutputFormat,
    rule_filter: Option<&'a str>,
    min_severity: Option<Severity>,
    sep_checks: SepChecks,
    suggest_patch: bool,
    extra_excludes: &'a [String],
    output: Option<&'a Path>,
    color: bool,
}

/// Options passed to `sorark diff`.
struct DiffOptions<'a> {
    old: Option<&'a Path>,
    old_contract: Option<&'a str>,
    network: &'a str,
    rpc_url: Option<&'a str>,
    new: Option<&'a Path>,
    old_rev: Option<&'a str>,
    new_rev: Option<&'a str>,
    repo_path: &'a Path,
    format: OutputFormat,
    min_severity: Option<Severity>,
    output: Option<&'a Path>,
    color: bool,
}

/// Dispatches the parsed [`Cli`] arguments to the selected subcommand handler.
pub fn execute(cli: Cli) -> Result<ExitCode> {
    let mut config = load_config(cli.config.as_deref())?;

    // Resolve effective failure threshold:
    // - `--fail-on-severity <SEV>` explicitly sets the threshold; if `--deny-warnings` is also
    //   passed, pick the stricter of the two (Info < Warning < Error).
    // - Otherwise `--deny-warnings` implies `Warning`.
    // - Otherwise `fail_on_warnings = true` in `sorark.toml` implies `Warning`.
    let fail_on_severity = match (&cli.fail_on_severity, cli.deny_warnings) {
        (Some(sev), true) => Some(sev.clone().min(FailOnSeverity::Warning)),
        (Some(sev), false) => Some(sev.clone()),
        (None, true) => Some(FailOnSeverity::Warning),
        (None, false) if config.fail_on_warnings => Some(FailOnSeverity::Warning),
        (None, false) => None,
    };

    // Keep config.fail_on_warnings in sync for internal consumers (e.g. sorark-diff)
    config.fail_on_warnings = matches!(
        fail_on_severity,
        Some(FailOnSeverity::Warning) | Some(FailOnSeverity::Info)
    );

    match cli.command {
        Commands::Lint {
            path,
            format,
            rule,
            min_severity,
            sep41,
            sep40,
            sep050,
            suggest_patch,
            exclude,
            output,
        } => run_lint(
            &LintOptions {
                path: &path,
                format,
                rule_filter: rule.as_deref(),
                min_severity,
                sep_checks: SepChecks {
                    sep40,
                    sep41,
                    sep050,
                },
                suggest_patch,
                extra_excludes: &exclude,
                color: use_color(cli.no_color, output.as_deref()),
                output: output.as_deref(),
            },
            &config,
            fail_on_severity.as_ref(),
        ),
        Commands::Diff {
            old,
            old_contract,
            network,
            rpc_url,
            new,
            old_rev,
            new_rev,
            path,
            format,
            min_severity,
            output,
        } => run_diff(
            &DiffOptions {
                old: old.as_deref(),
                old_contract: old_contract.as_deref(),
                network: &network,
                rpc_url: rpc_url.as_deref(),
                new: new.as_deref(),
                old_rev: old_rev.as_deref(),
                new_rev: new_rev.as_deref(),
                repo_path: &path,
                format,
                min_severity,
                color: use_color(cli.no_color, output.as_deref()),
                output: output.as_deref(),
            },
            &config,
            fail_on_severity.as_ref(),
        ),
        Commands::Inspect {
            wasm,
            format,
            output,
        } => run_inspect(
            &wasm,
            format,
            output.as_deref(),
            &config,
            fail_on_severity.as_ref(),
        ),
        Commands::Rules {
            format,
            explain,
            category,
        } => run_rules(format, explain.as_deref(), category),
        Commands::Init {
            output,
            force,
            profile,
        } => run_init(&output, force, &profile),
    }
}

/// Executes `sorark lint` against either a compiled `.wasm` file or a Rust source path.
fn run_lint(
    opts: &LintOptions<'_>,
    config: &SorarkConfig,
    fail_on_severity: Option<&FailOnSeverity>,
) -> Result<ExitCode> {
    // Build an effective config with any CLI --exclude values appended
    let mut effective_config = config.clone();
    effective_config
        .exclude_paths
        .extend_from_slice(opts.extra_excludes);

    let (module, mut diagnostics) = if is_wasm_path(opts.path) {
        let report = inspect_wasm_file(opts.path, &effective_config)?;
        (report.module, report.diagnostics)
    } else {
        match scan_rust_path(opts.path, &effective_config) {
            Ok(report) => (report.context.module, report.diagnostics),
            Err(AstEngineError::NoRustFiles { .. }) => return Ok(ExitCode::SUCCESS),
            Err(e) => return Err(e.into()),
        }
    };

    diagnostics.extend(opts.sep_checks.run(&module, &effective_config));

    if let Some(filter) = opts.rule_filter {
        diagnostics.retain(|d| d.rule_id.eq_ignore_ascii_case(filter));
    }
    if let Some(min_sev) = opts.min_severity {
        diagnostics.retain(|d| d.severity >= min_sev);
    }

    let mut rendered = render_diagnostics(&diagnostics, opts.format, opts.color)?;

    if opts.suggest_patch {
        let patch = render_suggested_patches(&diagnostics);
        if !patch.is_empty() {
            rendered.push('\n');
            rendered.push_str(&patch);
        }
    }
    emit_report(&rendered, opts.output)?;

    Ok(exit_code_for_diagnostics_with_severity(
        &diagnostics,
        fail_on_severity,
    ))
}

/// Executes `sorark diff` between a baseline (`--old`, `--old-contract`, or `--old-rev`) and
/// candidate (`--new` or `--new-rev`) contract, diffing against the live on-chain bytecode
/// when `--old-contract <C...> --network <testnet|mainnet|futurenet>` is supplied.
fn run_diff(
    opts: &DiffOptions<'_>,
    config: &SorarkConfig,
    fail_on_severity: Option<&FailOnSeverity>,
) -> Result<ExitCode> {
    let (old_module, new_module) = if let Some(contract_id) = opts.old_contract {
        let Some(new_path) = opts.new else {
            bail!(
                "`--old-contract <CONTRACT_ID>` requires `--new <PATH>` for the candidate (`v2`) contract."
            );
        };
        let network = rpc::resolve_network(opts.network, opts.rpc_url);
        let wasm_bytes = rpc::fetch_live_wasm(contract_id, &network).with_context(|| {
            format!(
                "Failed to fetch the live WASM for contract `{contract_id}` from `{}`",
                network.rpc_url()
            )
        })?;
        let report = inspect_wasm_bytes(contract_id, contract_id, &wasm_bytes, config)?;
        let old_mod = report.module;
        let new_mod = load_contract_module(new_path, config).with_context(|| {
            format!(
                "Failed to load candidate (--new) contract `{}`",
                new_path.display()
            )
        })?;
        (old_mod, new_mod)
    } else {
        match (opts.old, opts.new, opts.old_rev, opts.new_rev) {
            (Some(old_path), Some(new_path), None, None) => {
                let old_mod = load_contract_module(old_path, config).with_context(|| {
                    format!(
                        "Failed to load baseline (--old) contract `{}`",
                        old_path.display()
                    )
                })?;
                let new_mod = load_contract_module(new_path, config).with_context(|| {
                    format!(
                        "Failed to load candidate (--new) contract `{}`",
                        new_path.display()
                    )
                })?;
                (old_mod, new_mod)
            }
            (None, None, Some(old_rev), Some(new_rev)) => {
                let old_mod = load_contract_module_from_git_rev(opts.repo_path, old_rev, config)
                    .with_context(|| {
                        format!("Failed to load baseline (--old-rev `{old_rev}`) from git")
                    })?;
                let new_mod = load_contract_module_from_git_rev(opts.repo_path, new_rev, config)
                    .with_context(|| {
                        format!("Failed to load candidate (--new-rev `{new_rev}`) from git")
                    })?;
                (old_mod, new_mod)
            }
            _ => {
                bail!(
                    "Specify either `--old <PATH> --new <PATH>`, `--old-contract <CONTRACT_ID> --network <NETWORK> --new <PATH>`, or `--old-rev <GIT_REF> --new-rev <GIT_REF> [--path <DIR>]`."
                );
            }
        }
    };

    let mut diff_report = compare_contract_modules(&old_module, &new_module, config);
    if let Some(min_sev) = opts.min_severity {
        diff_report.diagnostics.retain(|d| d.severity >= min_sev);
    }

    let rendered = render_diagnostics(&diff_report.diagnostics, opts.format, opts.color)?;
    emit_report(&rendered, opts.output)?;
    Ok(exit_code_for_diagnostics_with_severity(
        &diff_report.diagnostics,
        fail_on_severity,
    ))
}

/// Executes `sorark inspect` on a compiled `.wasm` binary.
fn run_inspect(
    wasm: &Path,
    format: OutputFormat,
    output: Option<&Path>,
    config: &SorarkConfig,
    fail_on_severity: Option<&FailOnSeverity>,
) -> Result<ExitCode> {
    let report = inspect_wasm_file(wasm, config)?;
    let rendered = render_wasm_inspection(&report, format)?;
    emit_report(&rendered, output)?;
    Ok(exit_code_for_diagnostics_with_severity(
        &report.diagnostics,
        fail_on_severity,
    ))
}

/// Executes `sorark rules` to print the built-in SORARK rule catalog or explain a single rule.
fn run_rules(
    format: OutputFormat,
    explain_rule_id: Option<&str>,
    category: Option<RuleCategory>,
) -> Result<ExitCode> {
    if let Some(rule_id) = explain_rule_id {
        let Some(rule) = find_rule_descriptor(rule_id) else {
            bail!(
                "Unknown SORARK rule ID `{rule_id}`. Run `sorark rules` to see all available rule IDs."
            );
        };
        let rendered = render_rule_explanation(&rule, format)?;
        print!("{rendered}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut catalog = builtin_rule_catalog();
    if let Some(category) = category {
        catalog.retain(|rule| rule.category == category);
    }
    let rendered = render_rule_catalog(&catalog, format)?;
    print!("{rendered}");
    Ok(ExitCode::SUCCESS)
}

/// Executes `sorark init` to generate a documented `sorark.toml` configuration file.
fn run_init(output: &Path, force: bool, profile: &InitProfile) -> Result<ExitCode> {
    if output.exists() && !force {
        bail!(
            "Configuration file `{}` already exists. Pass `--force` to overwrite it.",
            output.display()
        );
    }
    let template = match profile {
        InitProfile::Strict => SorarkConfig::strict_toml_template(),
        InitProfile::Balanced => SorarkConfig::default_toml_template(),
    };
    std::fs::write(output, template)
        .with_context(|| format!("Failed to write `{}`", output.display()))?;
    println!("Created SORARK configuration at `{}`", output.display());
    Ok(ExitCode::SUCCESS)
}

/// Decides whether text output should be colored: only when writing to standard output,
/// that stream is a terminal, `--no-color` was not passed, and `NO_COLOR` is unset or empty
/// (see <https://no-color.org>).
fn use_color(no_color_flag: bool, output: Option<&Path>) -> bool {
    let no_color_env = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    !no_color_flag && !no_color_env && output.is_none() && std::io::stdout().is_terminal()
}

/// Writes a rendered report to `output` (creating its parent directories) or, when
/// `output` is `None`, to standard output.
fn emit_report(rendered: &str, output: Option<&Path>) -> Result<()> {
    let Some(path) = output else {
        print!("{rendered}");
        return Ok(());
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create output directory `{}`", parent.display()))?;
    }
    std::fs::write(path, rendered)
        .with_context(|| format!("Failed to write report to `{}`", path.display()))
}

/// Loads `sorark.toml` from `explicit_path`, or from `./sorark.toml` if present,
/// falling back to [`SorarkConfig::default`].
fn load_config(explicit_path: Option<&Path>) -> Result<SorarkConfig> {
    if let Some(path) = explicit_path {
        return Ok(SorarkConfig::from_file(path)?);
    }
    let default_path = Path::new("sorark.toml");
    if default_path.exists() {
        return Ok(SorarkConfig::from_file(default_path)?);
    }
    Ok(SorarkConfig::default())
}

/// Returns `true` if `path` points to a `.wasm` file on disk.
fn is_wasm_path(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("wasm"))
}

/// Loads a [`ContractModule`] from either a compiled `.wasm` binary or a Rust source path.
fn load_contract_module(path: &Path, config: &SorarkConfig) -> Result<ContractModule> {
    if is_wasm_path(path) {
        let report = inspect_wasm_file(path, config)?;
        Ok(report.module)
    } else {
        let report = scan_rust_path(path, config)?;
        Ok(report.context.module)
    }
}

/// Computes the process [`ExitCode`] using an optional [`FailOnSeverity`] threshold.
///
/// When `threshold` is `None` the default behaviour applies: exit 1 on any `error`-level
/// diagnostic.  When a threshold is provided, exit 1 if any diagnostic is at or above that
/// level.  `--deny-warnings` is treated as `--fail-on-severity warning` by the caller before
/// this function is reached.
fn exit_code_for_diagnostics_with_severity(
    diagnostics: &[Diagnostic],
    threshold: Option<&FailOnSeverity>,
) -> ExitCode {
    let has_failure = match threshold {
        None => diagnostics.iter().any(|d| d.severity == Severity::Error),
        Some(FailOnSeverity::Info) => !diagnostics.is_empty(),
        Some(FailOnSeverity::Warning) => {
            diagnostics.iter().any(|d| d.severity >= Severity::Warning)
        }
        Some(FailOnSeverity::Error) => diagnostics.iter().any(|d| d.severity == Severity::Error),
    };
    if has_failure {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
