# SORARK Engineering Roadmap

This document tracks completed releases and upcoming engineering milestones (`v0.5.0` – `v1.0.0`) for **SORARK** (`sorark`), organized so contributors can work on isolated modules in parallel across Stellar ecosystem releases.

---

## Completed Milestones

### Milestone `v0.2.0` — Deeper AST Semantics & CLI Filtering (Completed)

- [x] **Severity Filtering (`--min-severity`):** Add `--min-severity <info|warning|error>` to `sorark lint` and `sorark diff` along with per-rule severity overrides (`[rules.<RULE_ID>]`) in `sorark.toml`.
- [x] **Rule Explanations (`sorark rules --explain <RULE_ID>`):** Print detailed vulnerability rationales alongside vulnerable vs. remediated Soroban code snippets directly in the terminal.
- [x] **`ARK-STOR-005` (Redundant Ledger Read-Before-Write):** Detect `env.storage().<tier>().has(&k)` immediately followed by `.get(&k)` on the identical key within the same control-flow block.
- [x] **`ARK-STOR-006` (Unbounded Loops Over Storage Operations):** Flag `persistent()` or `temporary()` reads/writes inside `for` and `while` loops that risk exceeding Soroban per-transaction footprint limits.
- [x] **`ARK-STOR-007` (`Symbol` Key Length & Character Validation):** Statically validate `symbol_short!` (<= 9 chars, `[a-zA-Z0-9_]`) and `Symbol::new` (<= 32 chars) literals.
- [x] **GitHub Actions Annotation Formatter (`--format github`):** Emit native GitHub Actions workflow commands (`::error file=...,line=...,col=...,title=...::...`) for inline PR annotations without requiring SARIF upload permissions.

### Milestone `v0.3.0` — Multi-File Call Graphs, SEP-41 & Event Diffing (Completed)

- [x] **Cross-File Workspace Call-Graph Resolution (`sorark-ast`):** Resolve module-qualified helper functions (e.g., `storage::bump_instance(&env)`, `auth::require_admin(&env)`) across multi-file Soroban contract crates.
- [x] **`ARK-SEP-041` (SEP-41 Token Interface Conformance):** Verify whether a contract (from `.rs` or `.wasm`) implements the Stellar SEP-41 token specification (`allowance`, `approve`, `balance`, `transfer`, `transfer_from`, `burn`, `burn_from`, `decimals`, `name`, `symbol`) with exact parameter and return types.
- [x] **`ARK-DIFF-006` (`#[contractevent]` / `ScSpecEntry::EventV0` Schema Compatibility):** Decode Soroban contract event specifications from AST and WASM XDR sections and detect breaking event topic or payload changes between `v1` and `v2`.
- [x] **`ARK-UPG-003` (`__constructor` Upgrade Assumption Detection):** Warn when a `v2` upgrade modifies `__constructor` parameters without introducing a dedicated `migrate` entrypoint (since `update_current_contract_wasm` does not re-run `__constructor`).
- [x] **`ARK-WASM-002` (WASM Linear Memory & Export Footprint):** Flag excessive initial WASM linear memory pages or exported entrypoint counts in `sorark-wasm`.

### Milestone `v0.4.0` — Git Revision Diffing, Auto-Fixes & Ecosystem Benchmarks (Completed)

- [x] **Git Revision Diffing (`sorark diff --old-rev <ref> --new-rev <ref>`):** Compare two git commits, tags, or branches directly without checking out separate working trees.
- [x] **XDR Ledger Entry Byte Estimator (`ARK-FOOT-001`):** Statically estimate serialized `ScVal` / `ScMap` byte overhead for fixed-size `#[contracttype]` structs and keys.
- [x] **Auto-Remediation Suggestions (`sorark lint --suggest-patch`):** Output unified diffs suggesting `extend_ttl` insertions for `ARK-STOR-002` findings.
- [x] **Turnkey Composite GitHub Action (`action.yml`):** Allow Soroban repositories to run `sorark lint` and `sorark diff` in CI with a single workflow step.
- [x] **SEP-41 Compliant `#![no_std]` Reference Token (`examples/sep41-token`):** Bundle and continuously verify a complete Stellar SEP-41 token contract in CI.
- [x] **Real-World Ecosystem Corpus Benchmarks (`docs/BENCHMARKS.md`):** Benchmark `sorark` across all 36 official `stellar/soroban-examples` contract workspaces.

### Milestone `v0.5.0` — Security Rules, On-Chain RPC Diffing, SEP Suites & LSP (Completed)

- [x] **7 New AST Security Rules (`sorark-ast`):** `ARK-INIT-001` (unprotected re-initialization), `ARK-AUTH-003` (Custom Account `__check_auth`), `ARK-XCALL-001` (CEI violation after external contract call), `ARK-PANIC-001` (unchecked `.unwrap()` on storage `.get()`), `ARK-ARITH-001` (unchecked `i128`/`u128` arithmetic), `ARK-CRYPTO-001` (predictable ledger randomness), and `ARK-EVT-001` (missing events on privileged transitions).
- [x] **Deep WASM Analysis (`sorark-wasm`):** `ARK-WASM-003` (floating-point opcodes), `ARK-WASM-004` (unstripped panic/debug strings), and `ARK-WASM-005` (host-function import budget).
- [x] **Direct On-Chain Soroban RPC Diffing (`sorark diff --old-contract <C...> --network mainnet|testnet|futurenet`):** Fetch live deployed contract bytecode via Soroban RPC and diff against a local `v2` source or `.wasm` candidate, plus `ARK-DIFF-007` (authorization regression diff).
- [x] **SEP Conformance Suites:** `ARK-SEP-040` (`--sep40` + `examples/sep40-oracle`), `ARK-SEP-050` (`--sep050` NFT conformance), and `ARK-SEP-041` token event verification (`transfer`, `approve`, `burn`).
- [x] **CLI Ergonomics & CI Integrations:** `sorark init --profile strict|balanced`, `--fail-on-severity`, `--exclude`, `--output`/`-o`, `--no-color` / `NO_COLOR`, `sorark rules --category`, `--format gitlab`, `--suggest-patch` for `ARK-UPG-001`, `.pre-commit-hooks.yaml`, `schemas/sorark.toml.json`, and self-tested composite `action.yml`.
- [x] **IDE Language Server (`crates/sorark-lsp`) & VS Code Extension (`editors/vscode`):** Stdio LSP daemon, `QuickFix` code actions (`extend_ttl`, `sorark-ignore`), and VS Code lint-on-save & WASM inspect extension.
- [x] **AST & WASM Fuzz Targets (`crates/sorark-ast/fuzz`, `crates/sorark-wasm/fuzz`):** libFuzzer harnesses with bounded XDR decoding smoke-tested in CI.

---

## Upcoming Milestones

### Milestone `v0.6.0` — Authorization & TTL Rules, Baselines & Auditor Reports

- [ ] **`ARK-AUTH-001` (Missing `require_auth()` on State-Mutating Entrypoints):** Flag public `#[contractimpl]` functions mutating `persistent()` or `instance()` storage without a direct or helper-delegated `require_auth()` / `require_auth_for_args()` (`#61`).
- [ ] **`ARK-AUTH-002` (`require_auth()` After State Mutation):** Detect authorization checks executed after storage writes in the same entrypoint (`#36`).
- [ ] **`ARK-TTL-001` (Sub-Minimum Persistent TTL Thresholds):** Flag `extend_ttl` calls with `extend_to` below `config.min_persistent_ttl` (4,096 ledgers) or `threshold == 0` (`#63`).
- [ ] **Baseline Snapshot Support (`--write-baseline` / `--baseline .sorark-baseline.json`):** Fingerprint existing diagnostics so mature Soroban protocols can gate CI strictly on newly introduced findings (`#37`).
- [ ] **Standalone HTML Audit Report (`--format html`):** Generate self-contained, shareable security & upgrade-readiness reports with rule breakdowns and severity summaries (`#38`).
- [ ] **CLI Shell Completions & Checkstyle XML:** Add `sorark completions <SHELL>` (`#64`), `--format checkstyle` (`#66`), and `--suggest-patch` for `ARK-STOR-005` (`#67`).

### Milestone `v0.7.0` — Live Watch Mode, Prebuilt Releases & Full Rule Coverage

- [ ] **Live Watch Mode (`sorark watch [PATH]`):** Incrementally re-run `sorark lint` on `.rs` file saves during active contract development (`#55`).
- [ ] **Multi-Platform Release Binaries:** Tag-triggered CI publishing Linux, macOS (`x86_64` / `arm64`), and Windows release archives with SHA-256 checksums (`#69`).
- [ ] **Complete Per-Rule Reference Docs & Regression Test Matrix:** Rule documentation under `docs/rules/ARK-*.md`, edge-case tests, false-positive suites, SARIF tests, and JSON snapshots across all 33 rules.

### Milestone `v0.8.0` — Interactive Browser WASM Playground

- [ ] **`crates/sorark-web` (`wasm-bindgen`):** Compile `sorark-ir`, `sorark-ast`, `sorark-wasm`, and `sorark-diff` to `wasm32-unknown-unknown` for zero-install client-side execution.
- [ ] **Browser UI (GitHub Pages):** Paste Soroban Rust code or drag-and-drop `.wasm` files to inspect SEP-0048 specs, run all `ARK-*` rules, and diff `v1` vs `v2` upgrades directly in the browser.

### Milestone `v1.0.0` — Stable Release, Rule Book & Continuous Ecosystem Benchmarks

- [ ] **Rule Reference Book (mdBook / GitHub Pages):** Full documentation site covering every `ARK-*` rule, Stellar State Archival mechanics, and safe upgrade playbooks.
- [ ] **Homebrew Formula & Package Managers:** Automated distribution channels beyond `cargo install` and GitHub Release tarballs.
- [ ] **Continuous Ecosystem Corpus Benchmarks:** Automated benchmarking against `stellar/soroban-examples`, OpenZeppelin Stellar Contracts, and major Soroban DeFi protocols.
