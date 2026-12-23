# SORARK (`sorark`)

[![CI](https://github.com/sorark-labs/sorark/actions/workflows/ci.yml/badge.svg)](https://github.com/sorark-labs/sorark/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/sorark-cli.svg)](https://crates.io/crates/sorark-cli)
[![Release v0.5.0](https://img.shields.io/github/v/release/sorark-labs/sorark?label=Release&color=brightgreen)](https://github.com/sorark-labs/sorark/releases/tag/v0.5.0)
[![Rust 1.87+ (2024 Edition)](https://img.shields.io/badge/Rust-1.87%2B_(2024_Edition)-orange.svg)](https://www.rust-lang.org/)
[![Stellar Soroban SEP-0048](https://img.shields.io/badge/Stellar-Soroban_SEP--0048_XDR-blue.svg)](https://developers.stellar.org/)
[![Drips Stellar Wave](https://img.shields.io/badge/Drips_Wave-Stellar_Ecosystem-7047EB.svg)](https://www.drips.network/wave/stellar)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-green.svg)](./LICENSE)

**SORARK** (`sorark`) is a static analysis, **State Archival** verification, and **in-place WASM upgrade compatibility** engine built specifically for **Stellar Soroban** smart contracts.

Unlike generic Rust syntax linters, **SORARK** models Soroban's exact **Three-Tier State Archival mechanics** (`Instance`, `Persistent`, `Temporary`), **64 KiB ledger entry limits**, and **`stellar-xdr` v30 (`ScVal` / `ScMap` / `ScVec` / `ScSpecEntry`) binary serialization rules** across both Rust source code (`syn` v3 AST) and compiled WebAssembly (`.wasm`) binaries.

---

## Table of Contents

- [Why SORARK Exists (The Stellar Problem It Solves)](#why-sorark-exists-the-stellar-problem-it-solves)
- [Architecture & Modular Workspace Layout](#architecture--modular-workspace-layout)
- [Quick Start (Under 2 Minutes)](#quick-start-under-2-minutes)
- [Real CLI Output Examples](#real-cli-output-examples)
- [CLI Command & Exit-Code Reference](#cli-command--exit-code-reference)
- [Built-In Rule Matrix (`sorark rules`)](#built-in-rule-matrix-sorark-rules)
- [Configuration (`sorark.toml`) & Inline Suppressions](#configuration-sorarktoml--inline-suppressions)
- [Bundled `#![no_std]` Soroban Example Contracts](#bundled-no_std-soroban-example-contracts)
- [Documentation, Roadmap & Contributing](#documentation-roadmap--contributing)

---

## Why SORARK Exists (The Stellar Problem It Solves)

Stellar Soroban smart contracts have two unique, consensus-enforced failure modes that do not exist in EVM or CosmWasm environments:

### 1. Three-Tier State Archival & The 64 KiB Instance Storage Bomb
* **64 KiB Instance Storage Ceiling (`ARK-STOR-001`):** Every key stored via `env.storage().instance()` shares **one single `ContractData` ledger entry** alongside the contract instance itself, capped at **64 KiB (`65,536` bytes)** on Stellar Mainnet and loaded into memory on *every* invocation. Storing an unbounded `Vec<T>`, `Map<K, V>`, `Bytes`, `String`, or a `#[contracttype]` struct that transitively embeds one inside `instance()` creates a time-bomb: once the shared entry exceeds 64 KiB, **every function in the contract permanently traps**.
* **Missing TTL Extensions (`ARK-STOR-002`) & Invalid Bounds (`ARK-STOR-004`):** Writing to `persistent()` or `instance()` without extending time-to-live via `extend_ttl(threshold, extend_to)` leaves state vulnerable to archival, while passing `threshold > extend_to` or `extend_to > 3,110,400` (`max_entry_ttl`) triggers an immediate Soroban host trap.
* **Ephemeral `Temporary` Storage Exploits (`ARK-STOR-003`):** `env.storage().temporary()` is designed strictly for replaceable caches and price quotes. When a `temporary()` entry's TTL expires (minimum 16 ledgers / ~80 seconds), it is **permanently deleted from the ledger** and cannot be restored. Storing `Admin`, `Owner`, `Balance`, `Nonce`, or `Paused` state in `temporary()` allows an attacker to wait for TTL expiration and bypass access control or re-initialize the contract.

### 2. In-Place WASM Upgrades (`update_current_contract_wasm`) & `ScVal` Deserialization Traps
* Soroban serializes named `#[contracttype]` structs on-chain as key-sorted `ScMap`s (keyed by `ScSymbol(field_name)`), positional tuple structs as `ScVec`s, integer enums as `ScVal::U32` (`ScSpecUdtEnumV0`), and `DataKey` enums with tuple payloads as tagged `ScSpecUdtUnionV0` vectors (`[ScSymbol(variant_name), ...payload]`).
* If a `v2` upgrade renames a struct field, adds a required field without migration, changes a field's type, shifts an enum discriminant, or alters a `DataKey` variant payload, calling `env.deployer().update_current_contract_wasm(new_wasm_hash)` succeeds—but subsequent calls that read historical `v1` ledger entries **trap at host deserialization time**.

---

## Architecture & Modular Workspace Layout

```mermaid
flowchart LR
    RS["Soroban Rust Source (.rs)"] --> AST["sorark-ast\n(Two-Pass syn v3 Engine)"]
    WASM["Compiled Contract (.wasm)"] --> BIN["sorark-wasm\n(wasmparser + stellar-xdr v30)"]
    AST --> IR["sorark-ir\n(Unified ContractModule IR)"]
    BIN --> IR
    AST --> DIAG["DiagnosticBuilder\n(Structured Findings)"]
    BIN --> DIAG
    IR --> DIFF["sorark-diff\n(v1 vs v2 ScVal Layout & ABI Diff)"]
    DIFF --> DIAG
    DIAG --> CLI["sorark-cli\n(Text / JSON / SARIF v2.1.0 / Markdown)"]
```

### Workspace Crates & Module Hierarchy

```text
sorark/
├── crates/
│   ├── sorark-ir/                  # Source-agnostic IR, Diagnostics & Config
│   │   └── src/
│   │       ├── model/              # ContractModule, TypeRef, SourceOrigin, UnboundedAnalyzer
│   │       ├── diagnostic/         # Diagnostic, DiagnosticBuilder, Severity, SourceSpan, Catalog
│   │       └── config/             # SorarkConfig (sorark.toml) & Stellar Mainnet ledger limits
│   ├── sorark-ast/                 # Two-Pass Rust AST Static Analyzer (syn v3)
│   │   └── src/
│   │       ├── parser/             # Pass 1: context, items, body visitor, const_eval, suppressions
│   │       ├── rules/              # Pass 2: isolated single-rule modules (ARK-STOR-*, ARK-UPG-*)
│   │       └── scanner.rs          # Recursive workspace .rs discovery & rule runner
│   ├── sorark-wasm/                # WebAssembly & SEP-0048 XDR Binary Inspector
│   │   └── src/
│   │       ├── sections.rs         # wasmparser visitor & contractspecv0/envmetav0/metav0 decoders
│   │       ├── convert.rs          # stellar-xdr ScSpecEntry -> sorark-ir ContractModule converter
│   │       ├── budget.rs           # ARK-WASM-001 64 KiB ledger ceiling & custom section checks
│   │       └── fixture.rs          # Synthetic SEP-0048 .wasm encoder for deterministic testing
│   ├── sorark-diff/                # v1-to-v2 Storage-Layout & ABI Upgrade Compatibility Engine
│   │   └── src/
│   │       ├── rule.rs             # DiffRule trait & default rule registry
│   │       ├── report.rs           # DiffReport & compare_contract_modules
│   │       └── rules/              # Isolated diff rules (struct_layout, enum_union, function_abi, ...)
│   ├── sorark-cli/                 # Command-Line Interface (`sorark`)
│   │   └── src/
│   │       ├── cli.rs              # Clap CLI definition (lint, diff, inspect, rules, init)
│   │       ├── commands.rs         # Subcommand execution handlers & exit-code logic
│   │       ├── git_rev.rs          # Git-revision `.rs` tree loader (`--old-rev` / `--new-rev`)
│   │       ├── rpc.rs              # On-chain Soroban RPC client (`diff --old-contract --network`)
│   │       └── format/             # `DiagnosticFormatter` strategies (text, json, sarif, markdown, github, gitlab, inspect)
│   └── sorark-lsp/                 # Language Server (`sorark-lsp`) over stdio for editors
│       └── src/
│           ├── main.rs             # Content-Length framed JSON-RPC stdio server loop
│           ├── backend.rs          # initialize / didOpen / didChange / didSave / codeAction / hover dispatch
│           └── convert.rs          # sorark_ir::Diagnostic, QuickFix & RuleDescriptor -> LSP conversions
├── editors/vscode/                 # VS Code extension (lint-on-save, inspect webview, schema)
├── schemas/sorark.toml.json        # JSON Schema for `sorark.toml` autocomplete & validation
└── examples/                       # Real #![no_std] Soroban smart contracts (soroban-sdk v22)
    ├── vulnerable-vault/           # Deliberately exhibits storage bombs, missing TTL & open upgrade
    ├── upgrade-v1/                 # Production-safe baseline vault (passes --deny-warnings)
    ├── upgrade-v2-broken/          # Incompatible v2 upgrade candidate for `sorark diff`
    ├── sep41-token/                # Complete SEP-41 compliant `#![no_std]` reference token
    └── sep40-oracle/               # Complete SEP-40 compliant `#![no_std]` price feed oracle
```

---

## Quick Start (Under 2 Minutes)

### Prerequisites
* **Rust `1.87+` (2024 Edition)** (`rustup update stable`)

### Install the `sorark` CLI from [crates.io](https://crates.io/crates/sorark-cli)

```bash
cargo install sorark-cli
sorark --version
```

*(Or build the latest stable `main` branch directly from GitHub: `cargo install --git https://github.com/sorark-labs/sorark --branch main sorark-cli`. Active contributor work is integrated on `develop` before each release.)*

### Pre-Commit Hook

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/sorark-labs/sorark
    rev: main
    hooks:
      - id: sorark-lint
```

### Build & Run Against Bundled Soroban Contracts

```bash
# 1. Clone the repository
git clone https://github.com/sorark-labs/sorark.git
cd sorark

# 2. Run all unit, integration, and doc tests across the workspace
cargo test --workspace

# 3. Lint the vulnerable Soroban vault example
cargo run -p sorark-cli -- lint examples/vulnerable-vault

# 4. Verify the production-safe v1 vault contract passes with 0 errors and 0 warnings
cargo run -p sorark-cli -- --deny-warnings lint examples/upgrade-v1

# 5. Diff v1 against the broken v2 upgrade candidate (.rs or .wasm interchangeably)
cargo run -p sorark-cli -- diff --old examples/upgrade-v1 --new examples/upgrade-v2-broken

# 5b. Diff a local v2 candidate directly against the live on-chain bytecode
cargo run -p sorark-cli -- diff --old-contract CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA --network testnet --new examples/upgrade-v2-broken

# 5c. Start the editor Language Server over stdio (VS Code, Neovim, Zed, Helix)
cargo run -p sorark-lsp

# 6. Export findings in GitHub Code Scanning SARIF v2.1.0 or PR Markdown format
cargo run -p sorark-cli -- lint examples/vulnerable-vault --format sarif
cargo run -p sorark-cli -- diff --old examples/upgrade-v1 --new examples/upgrade-v2-broken --format markdown
```

---

## Real CLI Output Examples

### 1. Static Storage & Archival Analysis (`sorark lint`)

```text
$ sorark lint examples/vulnerable-vault

error[ARK-STOR-001]: Unbounded Type Stored in Instance Storage
  --> examples/vulnerable-vault/src/lib.rs:28:9
   |
28 |         env.storage().instance().set(&DataKey::State, &state);
   |
   = note: Function `initialize` writes key `&DataKey::State` with unbounded value type `VaultState` into `env.storage().instance()`. All `instance()` keys share a single 64 KiB ledger entry loaded on every contract call; unbounded growth will permanently brick the contract.
   = help: Move dynamically sized data (`Vec`, `Map`, `Bytes`, `String`, or structs containing them) into `env.storage().persistent()` with per-item `DataKey` variants.

error[ARK-STOR-003]: Security-Critical State Stored in Temporary Storage
  --> examples/vulnerable-vault/src/lib.rs:30:9
   |
30 |         env.storage().temporary().set(&DataKey::TempAdmin, &admin);
   |
   = note: Function `initialize` writes sensitive key `&DataKey::TempAdmin` to `env.storage().temporary()`. When a `temporary()` TTL expires, the entry is permanently deleted from the ledger and cannot be restored, enabling re-initialization or authorization bypass attacks.
   = help: Store administrative, balance, allowance, and nonce keys in `env.storage().instance()` or `env.storage().persistent()`.

error[ARK-STOR-004]: Invalid or Trap-Inducing `extend_ttl` Ledger Bounds
  --> examples/vulnerable-vault/src/lib.rs:37:9
   |
37 |         env.storage().instance().extend_ttl(50_000, 10_000);
   |
   = note: In `bad_ttl_extension`, `extend_ttl` is called with `threshold` (50000 ledgers) > `extend_to` (10000 ledgers). The Soroban host environment will trap at runtime.
   = help: Ensure `threshold <= extend_to` (typically `threshold = extend_to / 2` or `extend_to - DAY_IN_LEDGERS`).

error[ARK-UPG-001]: Unprotected Contract WASM Upgrade (`update_current_contract_wasm`)
  --> examples/vulnerable-vault/src/lib.rs:42:9
   |
42 |         env.deployer().update_current_contract_wasm(new_wasm_hash);
   |
   = note: Function `upgrade` invokes `update_current_contract_wasm` without calling `require_auth()` (directly or via a helper function). Any network account can replace the contract bytecode.
   = help: Load the stored admin `Address` from `instance()` or `persistent()` storage and invoke `admin.require_auth()` before `update_current_contract_wasm`.
```

### 2. Upgrade Compatibility Diff (`sorark diff --old v1 --new v2`)

Pass `--old-contract <C...> --network testnet|mainnet|futurenet [--rpc-url <URL>]` instead of
`--old` to fetch the exact `.wasm` bytes currently deployed on-chain (via Soroban RPC
`getLedgerEntries` over the `LedgerKey::ContractData` / `LedgerKey::ContractCode` entries) and
diff them against a local `--new` candidate without manually downloading the live binary first.

```text
$ sorark diff --old examples/upgrade-v1 --new examples/upgrade-v2-broken

error[ARK-DIFF-001]: Incompatible #[contracttype] Struct Storage Layout Mutation
  --> examples/upgrade-v2-broken/src/lib.rs:10:1
   |
   = note: Field `VaultPosition.collateral` (type `I128`) was removed or renamed in v2. Because Soroban serializes named `#[contracttype]` structs as `ScMap` keyed by `ScSymbol("collateral")`, reading or migrating historical entries without this key breaks storage compatibility.
   = help: Retain field `VaultPosition.collateral: I128` or introduce a versioned struct (`VaultPositionV2`) and migrate state explicitly.

error[ARK-DIFF-002]: Incompatible #[contracttype] Enum or Tagged Union Mutation
  --> examples/upgrade-v2-broken/src/lib.rs:18:1
   |
   = note: Union/DataKey variant `DataKey::Position` changed payload layout from `(Address)` in v1 to `(Address, U32)` in v2, breaking ledger key lookup and deserialization.
   = help: Create a new variant (e.g. `DataKey::PositionV2(...)`) rather than mutating `DataKey::Position` in place.

warning[ARK-DIFF-003]: Breaking Public Contract Entrypoint Signature Change
  --> examples/upgrade-v2-broken/src/lib.rs:36:5
   |
   = note: Entrypoint `deposit` changed parameters from `(user: Address, amount: I128)` in v1 to `(user: Address, amount: U64)` in v2.
   = help: Add a new versioned entrypoint (e.g. `deposit_v2`) if callers still depend on `deposit`.
```

---

## CLI Command & Exit-Code Reference

```text
sorark [OPTIONS] <COMMAND>

Global Options:
  --config <PATH>            Path to an optional `sorark.toml` configuration file
  --deny-warnings            Treat warning-level diagnostics as non-zero exit code failures
  --fail-on-severity <SEV>   Exit non-zero on findings at or above `info`, `warning`, or `error`
  --no-color                 Disable ANSI colors in text output (also honours `NO_COLOR`)
  -h, --help                 Print help
  -V, --version              Print version
```

| Subcommand | Usage | Description |
| :--- | :--- | :--- |
| **`lint`** | `sorark lint [PATH] [--format <FMT>] [--rule <ID>] [--min-severity <SEV>] [--sep41] [--sep40] [--sep050] [--suggest-patch] [--exclude <PAT>] [-o <PATH>]` | Analyzes a Soroban Rust directory, `.rs` file, or compiled `.wasm` binary for storage-tier, TTL, resource-budget, SEP conformance, and upgrade-auth hazards. Supports `text`, `json`, `sarif`, `markdown`, `github`, and `gitlab` formats. |
| **`diff`** | `sorark diff (--old <V1> --new <V2> \| --old-contract <C...> --network <NET> --new <V2> \| --old-rev <REF> --new-rev <REF>) [--format <FMT>] [--min-severity <SEV>] [--rpc-url <URL>] [-o <PATH>]` | Compares `v1` and `v2` contracts (Rust source directories, git revisions, live on-chain bytecode fetched via Soroban RPC, or `.wasm` binaries) for `ScVal` storage layout corruption, event schema changes, authorization regressions, and ABI breakages. |
| **`inspect`** | `sorark inspect <WASM> [--format <FMT>] [-o <PATH>]` | Decodes a `.wasm` binary's SEP-0048 `contractspecv0`, `contractenvmetav0`, and `contractmetav0` XDR sections and checks the 64 KiB ledger byte budget (`text`, `json`, `markdown`). |
| **`rules`** | `sorark rules [--explain <RULE_ID>] [--category <CAT>] [--format <FMT>]` | Lists all 33 built-in analysis rules (optionally filtered by category), or explains a specific rule with vulnerable vs. fixed code examples. |
| **`init`** | `sorark init [--profile balanced\|strict] [--output <PATH>] [--force]` | Generates a documented `sorark.toml` configuration file (`balanced` or `strict` profile) in the project root. |

### Deterministic CI Exit Codes
* **`0`**: Analysis completed cleanly with no blocking diagnostics.
* **`1`**: One or more `Error` diagnostics were emitted (or `Warning` diagnostics when `--deny-warnings` / `fail_on_warnings = true` is active).
* **`2`**: Invalid CLI arguments, unreadable path, syntax error, or malformed configuration file.

---

## Built-In Rule Matrix (`sorark rules`)

| Rule ID | Category | Default Severity | Engine | Summary |
| :--- | :--- | :--- | :--- | :--- |
| **`ARK-STOR-001`** | `storage-safety` | **Error** | `sorark-ast` | Unbounded collection (`Map`, `Vec`, `Bytes`, `String`) or transitive `#[contracttype]` struct stored in `env.storage().instance()` (64 KiB brick hazard). |
| **`ARK-STOR-002`** | `state-archival` | **Warning** | `sorark-ast` | Entrypoint mutates `persistent()` or `instance()` storage without calling `extend_ttl` directly or via a local helper function. |
| **`ARK-STOR-003`** | `storage-safety` | **Error** | `sorark-ast` | Security-critical state key (`Admin`, `Owner`, `Balance`, `Allowance`, `Nonce`, `Paused`, `Role`, `Council`, `Treasury`) written to ephemeral `temporary()` storage. |
| **`ARK-STOR-004`** | `state-archival` | **Error** | `sorark-ast` | Invalid `extend_ttl(threshold, extend_to)` bounds (`threshold > extend_to` host trap, `extend_to == 0`, or `> 3,110,400` Mainnet `max_entry_ttl`). |
| **`ARK-STOR-005`** | `resource-budget` | **Warning** | `sorark-ast` | Redundant ledger lookup: `env.storage().<tier>().has(&k)` immediately followed by `.get(&k)` on the identical key. |
| **`ARK-STOR-006`** | `resource-budget` | **Warning** | `sorark-ast` | Storage read, write, or TTL extension inside a `for`, `while`, or `loop` body (ledger footprint exhaustion hazard). |
| **`ARK-STOR-007`** | `storage-safety` | **Error** | `sorark-ast` | Invalid Soroban `Symbol` literal length (`symbol_short!` > 9 chars or `Symbol::new` > 32 chars) or characters outside `[a-zA-Z0-9_]`. |
| **`ARK-UPG-001`** | `upgrade-auth` | **Error** | `sorark-ast` | `env.deployer().update_current_contract_wasm(...)` invoked without a dominating `require_auth()` check. |
| **`ARK-UPG-002`** | `upgrade-auth` | **Info** | `sorark-ast` | Stateful contract defines administrative storage mutations but exposes no `update_current_contract_wasm` upgrade handler. |
| **`ARK-FOOT-001`** | `resource-budget` | **Warning / Error** | `sorark-ast` | Fixed-size `#[contracttype]` struct/tuple serialized XDR footprint exceeds `struct_warn_xdr_bytes` (4 KiB default) or 64 KiB ledger entry ceiling. |
| **`ARK-INIT-001`** | `upgrade-auth` | **Error** | `sorark-ast` | `initialize()` / `init()` entrypoint overwrites `instance()` or `persistent()` state without checking whether the contract is already initialized. |
| **`ARK-UPG-003`** | `upgrade-auth` | **Warning** | `sorark-diff` | `v2` adds or modifies `__constructor` parameters relative to `v1` without exposing a `migrate` entrypoint. |
| **`ARK-WASM-001`** | `resource-budget` | **Warning / Error** | `sorark-wasm` | Compiled `.wasm` binary exceeds ledger byte budget (48 KiB warning / 64 KiB error) or lacks SEP-0048 `contractspecv0` / `contractenvmetav0` sections. |
| **`ARK-WASM-002`** | `resource-budget` | **Warning** | `sorark-wasm` | Compiled `.wasm` binary requests excessive initial linear memory pages (> 16 pages / 1 MiB) or exports > 64 symbols. |
| **`ARK-WASM-003`** | `resource-budget` | **Warning** | `sorark-wasm` | IEEE-754 floating-point (`f32`/`f64`) instructions detected in compiled Soroban WASM code sections, introducing precision rounding bugs. |
| **`ARK-WASM-004`** | `resource-budget` | **Warning** | `sorark-wasm` | Rust panic and source-path strings left in compiled `.wasm` data segments; strip symbols and optimize the release profile. |
| **`ARK-WASM-005`** | `resource-budget` | **Warning** | `sorark-wasm` | Compiled `.wasm` binary imports more host functions than the configured `wasm_max_host_imports` budget (default: 128). |
| **`ARK-CRYPTO-001`** | `storage-safety` | **Warning** | `sorark-ast` | Randomness derived from `env.ledger().timestamp()` or `env.ledger().sequence()` modulo arithmetic, which is predictable and validator-manipulable. |
| **`ARK-EVT-001`** | `upgrade-auth` | **Info** | `sorark-ast` | Public privileged entrypoint (`upgrade`, `set_admin`, `transfer_admin`, `pause`, `unpause`, `set_owner`) mutates storage or upgrades WASM without publishing a contract event. |
| **`ARK-XCALL-001`** | `storage-safety` | **Warning** | `sorark-ast` | Storage `set`/`update`/`remove` executed after an external contract call (`env.invoke_contract` or a `*Client` method) in the same function (CEI violation). |
| **`ARK-PANIC-001`** | `storage-safety` | **Info** | `sorark-ast` | `.unwrap()` / `.expect()` chained on `env.storage().<tier>().get(...)` in a public entrypoint; a missing or archived key traps the invocation. |
| **`ARK-ARITH-001`** | `storage-safety` | **Info** | `sorark-ast` | Unchecked `+`, `-`, `*` (or compound assignment) on `i128` / `u128` locals in public entrypoints; overflow traps with partially applied state. |
| **`ARK-SEP-041`** | `abi-compatibility` | **Error / Warning** | `sorark-ir` | Contract fails to implement one or more required Stellar SEP-41 `TokenInterface` entrypoints (`--sep41`), or warns when the standard `transfer` / `approve` / `burn` token events are missing. |
| **`ARK-SEP-040`** | `abi-compatibility` | **Error** | `sorark-ir` | Contract fails to implement the SEP-0040 price feed oracle interface (`base`, `assets`, `decimals`, `resolution`, `price`, `lastprice`) with conformant signatures (`--sep40`). |
| **`ARK-SEP-050`** | `abi-compatibility` | **Error** | `sorark-ir` | Contract fails to implement all 11 required Stellar SEP-50 NFT interface entrypoints (`--sep050`). |
| **`ARK-AUTH-003`** | `upgrade-auth` | **Error** | `sorark-ast` | Soroban Custom Account `__check_auth` takes a non-conformant parameter list (must be exactly `signature_payload`, `signatures`, `auth_contexts`) or omits cryptographic signature verification (`ed25519_verify`, `secp256r1_verify`, `secp256k1_recover`, BLS12-381), enabling full account takeover. |
| **`ARK-DIFF-001`** | `storage-compatibility` | **Error** | `sorark-diff` | Incompatible `#[contracttype]` struct (`ScMap`) field removal/rename/type change or positional tuple struct (`ScVec`) mutation between `v1` and `v2`. |
| **`ARK-DIFF-002`** | `storage-compatibility` | **Error** | `sorark-diff` | Incompatible `#[contracttype]` enum (`ScSpecUdtEnumV0`) discriminant shift or tagged union (`ScSpecUdtUnionV0`) `DataKey` payload mutation. |
| **`ARK-DIFF-003`** | `abi-compatibility` | **Warning** | `sorark-diff` | Breaking public contract entrypoint signature change (removed function, altered parameter types, or changed return type). |
| **`ARK-DIFF-004`** | `abi-compatibility` | **Warning** | `sorark-diff` | Mutated or removed `#[contracterror]` variant or shifted numeric error code (`ScSpecUdtErrorEnumV0`). |
| **`ARK-DIFF-005`** | `abi-compatibility` | **Warning / Error** | `sorark-diff` | Soroban environment protocol version regression (`Error`) or advance (`Info`) in `contractenvmetav0` between `v1` and `v2` WASM builds. |
| **`ARK-DIFF-006`** | `abi-compatibility` | **Warning** | `sorark-diff` | Breaking `#[contractevent]` / `ScSpecEventV0` schema mutation (removed event, changed prefix topics, or mutated topic/data fields). |
| **`ARK-DIFF-007`** | `upgrade-auth` | **Error** | `sorark-diff` | An entrypoint that had a direct or helper `require_auth` guard in `v1` loses it in `v2`, enabling unauthorized privileged state changes. |

---

## Configuration (`sorark.toml`) & Inline Suppressions

Generate a documented configuration file in your Soroban workspace:

```bash
sorark init
```

```toml
# sorark.toml — SORARK Configuration for Stellar Soroban Smart Contracts
min_persistent_ttl = 4096               # Mainnet minimum persistent TTL (~5.6 hours)
min_temp_ttl = 16                       # Mainnet minimum temporary TTL (~80 seconds)
max_entry_ttl = 3110400                 # Mainnet maximum TTL (~180 days)
wasm_warn_bytes = 49152                 # 48 KiB warning threshold
wasm_max_bytes = 65536                  # 64 KiB Stellar Mainnet ledger entry limit
wasm_max_initial_memory_pages = 16      # 1 MiB initial linear memory budget
wasm_max_exports = 64                   # Exported WASM symbol budget
wasm_max_host_imports = 128             # Host-function import budget (ARK-WASM-005)
struct_warn_xdr_bytes = 4096            # 4 KiB fixed-struct XDR footprint threshold
fail_on_warnings = false
disabled_rules = []
exclude_paths = ["target", ".git"]

# Optional per-rule severity or enablement overrides:
# [rules.ARK-STOR-002]
# severity = "error"
```

### Inline Rule Suppressions

To suppress a specific rule on an intentional line in Rust source code, place a `// sorark-ignore:` comment on the same line or the immediately preceding line:

```rust
// sorark-ignore: ARK-STOR-002 -- TTL is extended once per batch by the router contract
env.storage().persistent().set(&DataKey::Order(id), &order);
```

---

## Bundled `#![no_std]` Soroban Example Contracts

| Example Contract | Path | Purpose |
| :--- | :--- | :--- |
| **`vulnerable-vault`** | [`examples/vulnerable-vault`](./examples/vulnerable-vault) | Demonstrates `ARK-STOR-001` (transitive `Map` inside `instance()`), `ARK-STOR-002` (missing `extend_ttl`), `ARK-STOR-003` (`TempAdmin` in `temporary()`), `ARK-STOR-004` (`threshold > extend_to` trap), and `ARK-UPG-001` (unauthenticated `update_current_contract_wasm`). |
| **`upgrade-v1`** | [`examples/upgrade-v1`](./examples/upgrade-v1) | Production-safe Soroban vault contract with proper `persistent()` per-user keys, helper-delegated `extend_ttl`, and authenticated admin upgrades. Passes `sorark --deny-warnings lint`. |
| **`upgrade-v2-broken`** | [`examples/upgrade-v2-broken`](./examples/upgrade-v2-broken) | Candidate `v2` upgrade containing `ScMap` field renames, `DataKey` union payload mutations, shifted `#[contracterror]` codes, and altered entrypoint parameters for testing `sorark diff`. |
| **`sep41-token`** | [`examples/sep41-token`](./examples/sep41-token) | Complete, production-safe Stellar SEP-41 compliant `#![no_std]` token contract implementing all 10 `TokenInterface` entrypoints with helper-delegated `extend_ttl` and admin-guarded upgrades. Passes `sorark --deny-warnings lint examples/sep41-token --sep41`. |
| **`sep40-oracle`** | [`examples/sep40-oracle`](./examples/sep40-oracle) | Complete Stellar SEP-40 compliant `#![no_std]` price feed oracle contract implementing `base`, `assets`, `decimals`, `resolution`, `price`, and `lastprice`. |

---

## VS Code Extension

A VS Code extension is scaffolded under [`editors/vscode/`](./editors/vscode/). It provides:

* **Lint on save** — runs `sorark lint --format json` automatically when any Rust file is saved and surfaces findings in the Problems panel.
* **`SORARK: Run Lint on Workspace`** command — manually trigger a full workspace lint.
* **`SORARK: Inspect WASM Binary`** command — pick a `.wasm` file and view the markdown inspection report in a VS Code webview.
* **`sorark.toml` JSON validation** — links the published [`schemas/sorark.toml.json`](./schemas/sorark.toml.json) schema so TOML keys are validated with inline error highlighting (requires a TOML language extension that honours `jsonValidation`).

**Settings:**

| Setting | Default | Description |
| :--- | :--- | :--- |
| `sorark.binaryPath` | `"sorark"` | Path to the sorark binary (or just `"sorark"` if it is on `PATH`). |
| `sorark.lintOnSave` | `true` | Enable/disable automatic lint on Rust file save. |
| `sorark.minSeverity` | `"info"` | Minimum severity level to show in the Problems panel. |

**Building the extension locally:**

```sh
cd editors/vscode
npm install
npm run compile
# Press F5 in VS Code to open the Extension Development Host
```

---

## `sorark.toml` JSON Schema

A machine-readable JSON Schema for `sorark.toml` is published at [`schemas/sorark.toml.json`](./schemas/sorark.toml.json). To enable schema-driven auto-complete and validation in VS Code, add the following to your workspace `.vscode/settings.json`:

```json
{
  "evenBetterToml.schema.associations": {
    "sorark.toml": "https://raw.githubusercontent.com/sorark-labs/sorark/main/schemas/sorark.toml.json"
  }
}
```

---

## Documentation, Roadmap & Contributing

* **Internal Architecture:** Read [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) for a deep dive into the two-pass AST engine, SEP-0048 XDR decoder, and `ContractModule` intermediate representation.
* **Ecosystem Benchmarks:** Read [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) for real-world static analysis results and timing across all 36 official [`stellar/soroban-examples`](https://github.com/stellar/soroban-examples) contract workspaces.
* **Roadmap:** Browse [`ROADMAP.md`](./ROADMAP.md) for completed releases (`v0.2.0` – `v0.5.0`) and upcoming milestones (`v0.6.0` – `v1.0.0`).
* **Contributing & Stellar Wave:** Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) for local setup, Rust 2024 coding standards, and step-by-step instructions on adding a new `AstRule` or `DiffRule` in its own isolated module. SORARK is an approved participant in the **[Drips Stellar Wave Program](https://www.drips.network/wave/stellar)**.

## License

Licensed under either of **MIT License** ([`LICENSE`](./LICENSE)) or **Apache License, Version 2.0** at your option.
