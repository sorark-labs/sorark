# SORARK Architecture & Internal Design

This document describes the internal architecture of **SORARK** (`sorark`), its intermediate representation (`sorark-ir`), its two-pass Rust AST analysis engine (`sorark-ast`), its SEP-0048 WebAssembly XDR decoder (`sorark-wasm`), its upgrade-compatibility diffing engine (`sorark-diff`), its command-line interface (`sorark-cli`), and its editor Language Server (`sorark-lsp`).

---

## 1. Design Goals

Stellar Soroban smart contracts have consensus-enforced execution and state rules that differ from EVM and CosmWasm runtimes:

1. **Three-Tier State Archival & 64 KiB Ledger Entry Limits:**
   - Every Soroban `ContractData` ledger entry is capped at **64 KiB (`65,536` bytes)** on Stellar Mainnet.
   - **Instance Storage (`env.storage().instance()`)** shares a single ledger entry with the contract instance itself and is loaded on *every* invocation. Storing unbounded collections (`Map`, `Vec`, `Bytes`, `String`) or structs transitively containing them inside `instance()` causes the contract to hit the 64 KiB ceiling and permanently trap.
   - **Persistent Storage (`env.storage().persistent()`)** and **Instance Storage** require explicit `extend_ttl(threshold, extend_to)` calls (`min_persistent_entry_ttl = 4,096` ledgers, `max_entry_ttl = 3,110,400` ledgers).
   - **Temporary Storage (`env.storage().temporary()`)** (`min_temp_entry_ttl = 16` ledgers) is **permanently deleted** from the ledger upon TTL expiration and cannot be restored via `RestoreFootprintOp`.

2. **In-Place WASM Bytecode Upgrades (`update_current_contract_wasm`) & `ScVal` Serialization:**
   - Soroban serializes named `#[contracttype]` structs as key-sorted `ScMap`s (keyed by field name `ScSymbol`), tuple structs as positional `ScVec`s, data enums as `ScSpecUdtUnionV0` tagged vectors, and unit enums as `u32` discriminants (`ScSpecUdtEnumV0`).
   - Mutating field names, field types, tuple ordering, or enum variants between `v1` and `v2` without an explicit state migration causes host deserialization traps when reading historical ledger entries.

3. **Zero-Conflict Extensibility & Registry Invariants:**
   - Every AST rule (`AstRule`), diff rule (`DiffRule`), SEP interface (`SepInterfaceSpec`), and CLI output formatter (`DiagnosticFormatter`) lives in an isolated module behind a clean trait or declarative table.
   - `crates/sorark-cli/tests/rule_registry.rs` enforces 1:1 parity (IDs, categories, and default severities) between `builtin_rule_catalog()` and all rule engines so an unregistered or undocumented rule fails CI immediately.

---

## 2. Data Flow & Workspace Layout

```text
sorark/
├── crates/
│   ├── sorark-ir/                  # Source-agnostic ContractModule IR, SEP engine, QuickFix, Diagnostics & Config
│   ├── sorark-ast/                 # Two-Pass syn v3 AST Semantic Analyzer (17 AstRule modules + fuzz target)
│   ├── sorark-wasm/                # wasmparser + stellar-xdr v30 SEP-0048 Decoder (5 WASM rules + fuzz target)
│   ├── sorark-diff/                # v1 -> v2 Storage-Layout, Event & Auth Upgrade Diff Engine (8 DiffRule modules)
│   ├── sorark-cli/                 # CLI (`sorark`), RPC client, Git-rev loader, & DiagnosticFormatter strategies
│   └── sorark-lsp/                 # Stdio JSON-RPC Language Server (diagnostics, codeAction, hover)
├── editors/vscode/                 # VS Code extension (lint-on-save, WASM inspect webview, schema linkage)
├── schemas/sorark.toml.json        # JSON Schema for `sorark.toml` autocomplete & validation
├── docs/                           # Architecture, benchmarks, and `docs/rules/ARK-*.md` reference pages
├── examples/                       # Real #![no_std] Soroban contracts (vault, upgrade v1/v2, SEP-41, SEP-40)
├── action.yml                      # Composite GitHub Action for `lint` and `diff`
└── .pre-commit-hooks.yaml          # Pre-commit hook definition (`sorark-lint`)
```

---

## 3. Crate Responsibilities

### 3.1 `sorark-ir` (Normalized Contract Representation, SEP Engine & Quick Fixes)
Provides a source-agnostic intermediate representation (`ContractModule`) populated identically from either Rust source files (`sorark-ast`) or compiled `.wasm` SEP-0048 custom sections (`sorark-wasm`):
- **Contract Model (`model/`):** `StructSpec` (`ScMap`), `TupleStructSpec` (`ScVec`), `EnumSpec` (`ScSpecUdtEnumV0`), `UnionSpec` (`ScSpecUdtUnionV0`), `ErrorEnumSpec` (`ScSpecUdtErrorEnumV0`), `EventSpec` (`ScSpecEventV0`), `FunctionSpec` (`ScSpecFunctionV0`), cycle-safe `UnboundedAnalyzer`, and `FootprintEstimator` (exact `ScVal` XDR byte size calculation).
- **Declarative SEP Conformance Engine (`model/sep_conformance.rs`):** Shared `SepInterfaceSpec` / `check_sep_interface` engine powering `ARK-SEP-040` (Price Feed Oracle), `ARK-SEP-041` (Token Interface + standard `transfer`/`approve`/`burn` events), and `ARK-SEP-050` (NFT Interface).
- **Diagnostics & Catalog (`diagnostic/`):** `Diagnostic`, `DiagnosticBuilder`, `Severity`, `Confidence`, `SourceSpan`, and `builtin_rule_catalog()` (33 built-in rules organized by owning engine).
- **Single Source of Truth for Quick Fixes (`quick_fix.rs`):** Generates structured `QuickFix` edits (`ARK-STOR-002` `extend_ttl`, `ARK-UPG-001` `require_auth` scaffold, and `// sorark-ignore:` suppressions) plus `render_suggested_patches()` unified diffs consumed by both `sorark-cli` and `sorark-lsp`.
- **Configuration (`config/`):** `SorarkConfig` (`sorark.toml`), Mainnet archival limits, `balanced` / `strict` templates, and per-rule `[rules.<RULE_ID>]` severity/enablement overrides.

### 3.2 `sorark-ast` (Two-Pass Semantic AST Engine)
Uses `syn` v3 (`visit` + `full` + `extra-traits`) and `proc-macro2` (`span-locations`):
- **Pass 1 (`parser/`):**
  - Collects `#[contracttype]`, `#[contracterror]`, `#[contractevent]`, and `#[contractimpl]` items across single files or multi-file crates.
  - Classifies functions with the `FunctionKind` enum (`ContractEntrypoint | PublicHelper | PrivateHelper`) and resolves cross-file module-qualified helper call graphs for `extend_ttl`, `require_auth`, and event publishing.
  - Evaluates constant integer expressions (`const_eval.rs`) for static TTL bound verification and parses inline `// sorark-ignore: <RULE_ID>` suppressions (`suppression.rs`).
- **Pass 2 (`rules/`):**
  - Executes 17 isolated `AstRule` modules: `ARK-STOR-001`..`ARK-STOR-007`, `ARK-UPG-001`, `ARK-UPG-002`, `ARK-FOOT-001`, `ARK-INIT-001`, `ARK-AUTH-003`, `ARK-CRYPTO-001`, `ARK-EVT-001`, `ARK-XCALL-001`, `ARK-PANIC-001`, and `ARK-ARITH-001`.
- **Fuzzing (`fuzz/`):** Includes a `cargo-fuzz` target (`fuzz_parse_source`) verifying the parser never panics on arbitrary inputs.

### 3.3 `sorark-wasm` (Binary WASM & `stellar-xdr` SEP-0048 Decoder)
Uses `wasmparser` and `stellar-xdr` v30:
- Walks WebAssembly sections (`sections.rs`) and decodes `contractspecv0`, `contractenvmetav0`, and `contractmetav0` streams with bounded `stellar-xdr` depth/length limits (`Limits { depth: 64, len }`) to harden against malformed binaries.
- Converts decoded `ScSpecEntry` items into `sorark_ir::ContractModule` (`convert.rs`).
- Evaluates 5 compiled-WASM rules (`budget.rs`): `ARK-WASM-001` (48 KiB / 64 KiB byte ceiling & SEP-0048 sections), `ARK-WASM-002` (initial linear memory pages & export count), `ARK-WASM-003` (IEEE-754 floating-point instructions), `ARK-WASM-004` (unstripped Rust panic/debug strings), and `ARK-WASM-005` (host-function import budget).
- **Fuzzing (`fuzz/`):** Includes `parse_wasm_bytes`, smoke-tested in CI on every push.

### 3.4 `sorark-diff` (Upgrade & Storage-Layout Compatibility Engine)
Compares `old: &ContractModule` and `new: &ContractModule` via the `DiffRule` trait (`default_diff_rules()`):
- Because both `sorark-ast` and `sorark-wasm` lower into `ContractModule`, `sorark diff` seamlessly compares `.rs` vs `.rs`, `.wasm` vs `.wasm`, `.rs` vs `.wasm`, Git revisions (`--old-rev` / `--new-rev`), and live on-chain bytecode (`--old-contract <C...> --network <NET>`).
- Executes 8 isolated `DiffRule` modules: `ARK-DIFF-001` (`ScMap`/`ScVec` struct layout), `ARK-DIFF-002` (`Enum`/`Union` layout), `ARK-DIFF-003` (entrypoint ABI), `ARK-DIFF-004` (`#[contracterror]` codes), `ARK-DIFF-005` (Soroban protocol version), `ARK-DIFF-006` (`#[contractevent]` / `EventV0` schema), `ARK-DIFF-007` (authorization regression), and `ARK-UPG-003` (`__constructor` change without `migrate`).

### 3.5 `sorark-cli` (`sorark` Binary)
- **Subcommands (`cli.rs`, `commands.rs`):** `lint`, `diff`, `inspect`, `rules`, and `init` with deterministic CI exit codes (`0` clean, `1` blocking diagnostics, `2` usage/parse error) governed by `--fail-on-severity`, `--deny-warnings`, and `sorark.toml` `fail_on_warnings`.
- **Source Loaders (`git_rev.rs`, `rpc.rs`):** Extracts `.rs` trees from Git revisions and fetches live on-chain `.wasm` bytecode via Soroban RPC `getLedgerEntries` (SEP-0023 StrKey decoding).
- **Formatter Strategy (`format/`):** Implements the zero-allocation `DiagnosticFormatter` trait across `text` (ANSI color + `NO_COLOR`), `json`, `sarif` (v2.1.0), `markdown`, `github`, and `gitlab` (Code Quality JSON), plus `inspect` text/markdown/JSON renderers.

### 3.6 `sorark-lsp` (Editor Language Server)
- Speaks `Content-Length`-framed JSON-RPC over stdio (`main.rs`, `backend.rs`, `convert.rs`).
- Handles `initialize`, `shutdown`, `exit`, `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, `textDocument/codeAction` (powered by `sorark_ir::quick_fixes_for`), and `textDocument/hover` (powered by `sorark_ir::find_rule_descriptor`).
