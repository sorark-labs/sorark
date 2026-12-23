//! Command-line argument definitions (`clap`) for the `sorark` binary.

use crate::format::OutputFormat;
use clap::{Parser, Subcommand};
use sorark_ir::{RuleCategory, Severity};
use std::path::PathBuf;

/// Initialization profile controlling which `sorark.toml` template is emitted.
#[derive(clap::ValueEnum, Clone, Debug, Default)]
pub enum InitProfile {
    /// Balanced defaults suitable for most projects.
    #[default]
    Balanced,
    /// Strict profile that elevates key rules to errors and enables `fail_on_warnings`.
    Strict,
}

/// Severity threshold for the `--fail-on-severity` flag.
#[derive(clap::ValueEnum, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailOnSeverity {
    /// Fail on any diagnostic (info, warning, or error).
    Info,
    /// Fail on warning-level or error-level diagnostics.
    Warning,
    /// Fail only on error-level diagnostics.
    Error,
}

/// Top-level CLI parser for `sorark`.
#[derive(Debug, Parser)]
#[command(
    name = "sorark",
    version,
    about = "SORARK: State Archival, Storage-Tier Safety, and Upgrade-Compatibility Analyzer for Stellar Soroban",
    long_about = "Analyzes Stellar Soroban smart contracts (Rust source and compiled .wasm binaries) for 64 KiB instance storage bombs, missing extend_ttl archival hazards, temporary storage exploits, redundant/loop storage accesses, XDR ledger footprint sizes, and state-corrupting v1-to-v2 upgrade mutations."
)]
pub struct Cli {
    /// Path to an optional `sorark.toml` configuration file.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Treat warning-level diagnostics as non-zero exit code failures.
    #[arg(long, global = true)]
    pub deny_warnings: bool,

    /// Exit with a non-zero code if any diagnostic at or above this severity level exists.
    /// `--deny-warnings` is equivalent to `--fail-on-severity warning`.
    #[arg(long, global = true, value_enum)]
    pub fail_on_severity: Option<FailOnSeverity>,

    /// Disable ANSI colors in text output. Colors are also disabled when the `NO_COLOR`
    /// environment variable is set or standard output is not a terminal.
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported subcommands for the `sorark` CLI.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run static storage-tier, TTL archival, and upgrade-auth checks on a Soroban Rust project or `.wasm` binary.
    Lint {
        /// Path to a Soroban project directory, `.rs` file, or compiled `.wasm` file.
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format (`text`, `json`, `sarif`, `markdown`, `github`, `gitlab`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Filter output to only a specific rule ID (e.g. `ARK-STOR-001`).
        #[arg(long)]
        rule: Option<String>,

        /// Filter output to diagnostics at or above this severity (`info`, `warning`, `error`).
        #[arg(long)]
        min_severity: Option<Severity>,

        /// Also verify that the contract implements the standard Stellar SEP-41 Token Interface (`ARK-SEP-041`).
        #[arg(long)]
        sep41: bool,
        /// Verify the Stellar SEP-0040 Price Feed Oracle interface.
        #[arg(long)]
        sep40: bool,
        /// Also verify that the contract implements the standard Stellar SEP-50 NFT Interface (`ARK-SEP-050`).
        #[arg(long)]
        sep050: bool,

        /// Emit unified diff patches suggesting remediations for supported findings:
        /// `ARK-STOR-002` (`extend_ttl` insertion) and `ARK-UPG-001` (`require_auth` guard scaffold).
        #[arg(long)]
        suggest_patch: bool,

        /// Exclude paths matching any of these patterns from the scan (repeatable).
        #[arg(long, value_name = "PATTERN")]
        exclude: Vec<String>,

        /// Write the report to this file instead of standard output (parent directories are created).
        /// The exit code is unchanged.
        #[arg(long, short = 'o', value_name = "PATH")]
        output: Option<PathBuf>,
    },

    /// Check storage-layout (`ScMap`/`ScVec`) and ABI upgrade safety between two contract versions (`v1` vs `v2`).
    Diff {
        /// Path to the baseline (`v1`) contract (Rust directory, `.rs` file, or `.wasm` binary).
        #[arg(long)]
        old: Option<PathBuf>,

        /// Stellar StrKey contract ID (`C...`) to fetch the baseline from the live network.
        #[arg(long, value_name = "CONTRACT_ID")]
        old_contract: Option<String>,

        /// Network to use when fetching a live contract with `--old-contract`.
        #[arg(long, value_name = "NETWORK", default_value = "testnet")]
        network: String,

        /// Override the Soroban RPC URL (takes precedence over `--network`).
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,

        /// Path to the candidate (`v2`) contract (Rust directory, `.rs` file, or `.wasm` binary).
        #[arg(long)]
        new: Option<PathBuf>,

        /// Git revision (branch, tag, or commit SHA) for the baseline (`v1`) contract.
        #[arg(long)]
        old_rev: Option<String>,

        /// Git revision (branch, tag, or commit SHA) for the candidate (`v2`) contract.
        #[arg(long)]
        new_rev: Option<String>,

        /// Repository or contract subdirectory path when using `--old-rev` and `--new-rev`.
        #[arg(long, default_value = ".")]
        path: PathBuf,

        /// Output format (`text`, `json`, `sarif`, `markdown`, `github`, `gitlab`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Filter output to diagnostics at or above this severity (`info`, `warning`, `error`).
        #[arg(long)]
        min_severity: Option<Severity>,

        /// Write the report to this file instead of standard output (parent directories are created).
        /// The exit code is unchanged.
        #[arg(long, short = 'o', value_name = "PATH")]
        output: Option<PathBuf>,
    },

    /// Inspect a compiled Soroban `.wasm` binary's SEP-0048 XDR specification and ledger byte budget.
    Inspect {
        /// Path to the compiled `.wasm` contract file.
        wasm: PathBuf,

        /// Output format (`text`, `json`, `markdown`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Write the report to this file instead of standard output (parent directories are created).
        /// The exit code is unchanged.
        #[arg(long, short = 'o', value_name = "PATH")]
        output: Option<PathBuf>,
    },

    /// List all built-in SORARK analysis rules, severities, and remediations (or explain a single rule).
    Rules {
        /// Output format (`text`, `json`, `markdown`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Print a detailed explanation and vulnerable vs. remediated code examples for a rule ID (e.g. `ARK-STOR-001`).
        #[arg(long)]
        explain: Option<String>,

        /// Only list rules in this category (`storage-safety`, `state-archival`, `upgrade-auth`,
        /// `storage-compatibility`, `abi-compatibility`, `resource-budget`).
        #[arg(long, value_name = "CATEGORY", conflicts_with = "explain")]
        category: Option<RuleCategory>,
    },

    /// Create a documented `sorark.toml` configuration file in the target directory.
    Init {
        /// Destination path for the generated configuration file.
        #[arg(long, default_value = "sorark.toml")]
        output: PathBuf,

        /// Overwrite existing configuration file if present.
        #[arg(long)]
        force: bool,

        /// Configuration profile to use (`balanced` or `strict`).
        #[arg(long, value_enum, default_value_t = InitProfile::Balanced)]
        profile: InitProfile,
    },
}
