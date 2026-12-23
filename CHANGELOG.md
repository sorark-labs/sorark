# Changelog

All notable changes to **SORARK** (`sorark`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-22

### Added
- **13 New Analysis Rules (33 Built-In Rules Total):**
  - **AST Security Rules (`sorark-ast`):** `ARK-INIT-001` (unprotected re-initialization), `ARK-AUTH-003` (Custom Account `__check_auth` arity & cryptographic verification), `ARK-XCALL-001` (state mutation after external contract call / CEI violation), `ARK-PANIC-001` (unchecked `.unwrap()`/`.expect()` on storage `.get()`), `ARK-ARITH-001` (unchecked 128-bit financial arithmetic), `ARK-CRYPTO-001` (predictable randomness from ledger timestamp/sequence), and `ARK-EVT-001` (missing audit events on privileged state transitions).
  - **Deep WASM Resource & Hygiene Checks (`sorark-wasm`):** `ARK-WASM-003` (IEEE-754 floating-point opcodes), `ARK-WASM-004` (unstripped Rust panic/debug strings in data segments), and `ARK-WASM-005` (host-function import budget via `wasm_max_host_imports`).
  - **SEP Conformance Suites (`sorark-ir` & `sorark-cli`):** `ARK-SEP-040` (`--sep40` Price Feed Oracle conformance + `examples/sep40-oracle`), `ARK-SEP-050` (`--sep050` NFT interface conformance), and standard `transfer`/`approve`/`burn` event verification in `ARK-SEP-041`.
  - **Upgrade Authorization Regression (`sorark-diff`):** `ARK-DIFF-007` detects entrypoints that lose `require_auth()` between `v1` and `v2`.
- **On-Chain Soroban RPC Diffing (`sorark diff --old-contract <C...> --network <testnet|mainnet|futurenet>`):** Fetches live deployed contract WASM bytecode via Soroban RPC `getLedgerEntries` (with custom `--rpc-url` override) and diffs it directly against local `v2` source or `.wasm`.
- **Editor & IDE Ecosystem:**
  - **`sorark-lsp` (`crates/sorark-lsp`):** Language Server Protocol daemon over stdio publishing real-time diagnostics plus `QuickFix` code-action support in `sorark-ir` (`extend_ttl` insertion and `// sorark-ignore:` suppression).
  - **VS Code Extension (`editors/vscode/`):** Lint-on-save Problems panel integration, workspace lint command, WASM inspection webview, and `sorark.toml` JSON Schema linkage.
  - **`sorark.toml` JSON Schema (`schemas/sorark.toml.json`):** Machine-readable configuration schema for editor autocomplete and validation.
  - **Pre-Commit Hook (`.pre-commit-hooks.yaml`):** Ready-to-use `sorark-lint` hook definition.
- **CLI Ergonomics & Output Formats (`sorark-cli`):**
  - `--format gitlab` (GitLab Code Quality JSON), `--output` / `-o <PATH>`, ANSI colored text diagnostics with `--no-color` and `NO_COLOR` support, `sorark rules --category <CATEGORY>`, `sorark init --profile balanced|strict`, `--fail-on-severity <info|warning|error>`, `--exclude <PATTERN>`, and `--suggest-patch` scaffolding for `ARK-UPG-001`.
- **Fuzzing & Rule Reference Documentation:**
  - Added libFuzzer targets in `crates/sorark-ast/fuzz` and `crates/sorark-wasm/fuzz` (smoke-tested in CI) and rule reference pages under `docs/rules/`.

### Fixed
- Respected `fail_on_warnings = true` from `sorark.toml` when `--fail-on-severity` and `--deny-warnings` are unset, while preserving explicit CLI flag precedence (`#42`).
- Added `"council"` to `ARK-STOR-003` sensitive key patterns and fixed the `" council"` typo in `README.md` (`#68`).
- Fixed SEP-0023 contract StrKey version byte (`2 << 3`), base32 trailing-bit flush, and base64 1-byte padding decode in `crates/sorark-cli/src/rpc.rs`.
- Bounded `stellar-xdr` decode depth and length limits in `sorark-wasm` to harden against malformed/fuzzed `.wasm` binaries, and guarded non-zero `sorark` exit codes in `action.yml`.

## [0.4.0] - 2026-11-24

### Added
- **Git Revision Diffing (`sorark diff --old-rev <ref> --new-rev <ref>`):** Directly compare Soroban contract storage layouts, events, and ABIs across two git commits, branches, or tags without manual checkouts.
- **Exact XDR Ledger Entry Byte Size Estimator (`ARK-FOOT-001`):** Added `FootprintEstimator` in `sorark-ir` and `LargeFixedStructFootprintRule` (`ARK-FOOT-001`) in `sorark-ast` calculating exact serialized `ScVal`/`ScMap`/`ScVec` byte sizes for fixed-size `#[contracttype]` definitions.
- **Auto-Remediation Unified Diff Patches (`sorark lint --suggest-patch`):** Generates unified diff patches suggesting `extend_ttl` insertions for `ARK-STOR-002` findings.
- **Composite GitHub Action (`action.yml`):** Added a root composite GitHub Action supporting `lint` and `diff` (including `--old-rev`/`--new-rev` and `--sep41`).
- **SEP-41 Reference Token Contract (`examples/sep41-token`):** Added a complete, production-safe `#![no_std]` Stellar SEP-41 token contract implementing all 10 `TokenInterface` entrypoints and verified in CI.

## [0.3.0] - 2026-11-24

### Added
- **Cross-File Workspace Call-Graph Resolution (`sorark-ast`):** Resolve module-qualified helper calls (`storage::extend_balance_ttl(&env)`, `crate::auth::require_admin(&env)`) across multi-file Soroban contract crates and inline submodules.
- **`ARK-SEP-041` (`sorark-ir` & `sorark-cli`):** Stellar SEP-41 Token Interface conformance checker (`sorark lint --sep41`) validating all 10 required `TokenInterface` entrypoints across `.rs` and `.wasm` targets.
- **`ARK-DIFF-006` (`sorark-diff`, `sorark-ast`, `sorark-wasm`):** Full `#[contractevent]` AST extraction and SEP-0048 `ScSpecEntry::EventV0` XDR decoding, plus event topic/data schema compatibility checking between `v1` and `v2`.
- **`ARK-UPG-003` (`sorark-diff`):** Detects modified or newly added `__constructor` signatures in `v2` without an accompanying `migrate` entrypoint.
- **`ARK-WASM-002` (`sorark-wasm`):** Flags compiled `.wasm` binaries requesting excessive initial linear memory pages (`wasm_max_initial_memory_pages`) or exporting an excessive number of symbols (`wasm_max_exports`).

## [0.2.0] - 2026-11-24

### Added
- **`ARK-STOR-005` (`sorark-ast`):** New rule detecting redundant `env.storage().<tier>().has(&k)` followed by `.get(&k)` on the same key within a function body.
- **`ARK-STOR-006` (`sorark-ast`):** New rule detecting Soroban storage reads, writes, or TTL extensions inside `for`, `while`, and `loop` bodies that risk exhausting per-transaction ledger footprint limits.
- **`ARK-STOR-007` (`sorark-ast`):** New rule validating `symbol_short!("...")` (<= 9 chars) and `Symbol::new(&env, "...")` (<= 32 chars) literals against Soroban's `[a-zA-Z0-9_]` symbol alphabet.
- **Per-Rule Severity & Enablement Overrides (`sorark-ir`):** Support `[rules.<RULE_ID>] severity = "error" | "warning" | "info"` and `enabled = true | false` in `sorark.toml` across all engines (`sorark-ast`, `sorark-wasm`, `sorark-diff`).
- **Rule Explanation Mode (`sorark rules --explain <RULE_ID>`):** Print detailed vulnerability descriptions, remediations, and vulnerable vs. fixed Soroban Rust examples in text, Markdown, or JSON format.
- **Minimum Severity Filter (`--min-severity <info|warning|error>`):** Added `--min-severity` filtering to `sorark lint` and `sorark diff`.
- **GitHub Actions Annotation Output (`--format github`):** Emit native `::error`, `::warning`, and `::notice` workflow commands for inline Pull Request annotations.
- **Architecture & Roadmap Docs:** Added `docs/ARCHITECTURE.md`, `ROADMAP.md`, and crates.io packaging metadata across all workspace crates.

## [0.1.0] - 2026-11-02

### Added
- **`sorark-ir`:** Source-agnostic Soroban contract intermediate representation (`ContractModule`, `StructSpec`, `TupleStructSpec`, `EnumSpec`, `UnionSpec`, `ErrorEnumSpec`, `FunctionSpec`, `TypeRef`), cycle-safe `UnboundedAnalyzer`, fluent `DiagnosticBuilder`, and `sorark.toml` configuration loader.
- **`sorark-ast`:** Two-pass `syn` v3 static analyzer with helper call-graph resolution (`extend_ttl`, `require_auth`), constant folding, inline `// sorark-ignore:` comment support, and 6 isolated rule modules (`ARK-STOR-001` through `ARK-STOR-004`, `ARK-UPG-001`, `ARK-UPG-002`).
- **`sorark-wasm`:** Binary WebAssembly inspector using `wasmparser` and `stellar-xdr` v30 to decode `contractspecv0` (`ScSpecEntry`), `contractenvmetav0` (`ScEnvMetaEntry`), and `contractmetav0` (`ScMetaEntry`) custom sections, plus `ARK-WASM-001` ledger byte budget verification.
- **`sorark-diff`:** Storage-layout (`ScMap`/`ScVec`/`ScSpecUdtUnionV0`) and ABI upgrade compatibility engine (`ARK-DIFF-001` through `ARK-DIFF-005`) comparing `v1` and `v2` contracts across `.rs` and `.wasm` targets.
- **`sorark-cli` (`sorark`):** Command-line binary supporting `lint`, `diff`, `inspect`, `rules`, and `init` with dedicated `text`, `json`, `sarif` (v2.1.0), `markdown`, and `inspect` formatters.
- **`examples/`:** Three real `#![no_std]` Soroban smart contracts (`vulnerable-vault`, `upgrade-v1`, `upgrade-v2-broken`) built with `soroban-sdk`.
