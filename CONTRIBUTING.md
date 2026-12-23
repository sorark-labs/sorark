# Contributing to SORARK (`sorark`)

Thank you for contributing to **SORARK**! This guide covers everything you need to set up your environment, implement new static analysis or upgrade diff rules, and submit a pull request.

---

## 1. Development Environment Setup

### Requirements
* **Rust:** `1.87+` (Rust **2024 Edition**). Verify via `rustc --version`.
* **Clippy & Rustfmt:** `rustup component add clippy rustfmt`
* **Optional WASM Target (for compiling `examples/` contracts to `.wasm`):**
  ```bash
  rustup target add wasm32-unknown-unknown
  ```

### Verification Commands (Run Before Opening Any PR)
All three commands are enforced by GitHub Actions CI and **must pass with zero warnings**:

```bash
# 1. Check formatting across all workspace crates
cargo fmt --all -- --check

# 2. Run strict Clippy lints across all workspace crates and tests
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 3. Run all unit, integration, and doc tests
cargo test --workspace
```

---

## 2. How to Add a New Rule (Zero Merge-Conflict Design)

`sorark` is architected so each contributor can implement a new rule in its own single-responsibility module without colliding with other contributors:

### Adding an AST Storage / TTL / Security Rule (`sorark-ast`)
1. Create a new file under [`crates/sorark-ast/src/rules/`](./crates/sorark-ast/src/rules/) (for example, `crates/sorark-ast/src/rules/redundant_has.rs`).
2. Implement the [`AstRule`](./crates/sorark-ast/src/rules/mod.rs) trait (`id()`, `title()`, `category()`, `default_severity()`, `check()`) and construct findings using [`Diagnostic::builder`](./crates/sorark-ir/src/diagnostic/builder.rs).
3. Respect inline suppressions by checking `ctx.is_suppressed(&func.file, line, self.id())`.
4. Export and register your rule in `default_ast_rules()` inside [`crates/sorark-ast/src/rules/mod.rs`](./crates/sorark-ast/src/rules/mod.rs), and add its descriptor to `ast_rule_descriptors()` in [`crates/sorark-ir/src/diagnostic/catalog.rs`](./crates/sorark-ir/src/diagnostic/catalog.rs).
5. Add unit tests inside your rule module or [`crates/sorark-ast/src/lib.rs`](./crates/sorark-ast/src/lib.rs) covering both positive detection and safe/negative cases.

### Adding an Upgrade Compatibility Diff Rule (`sorark-diff`)
1. Create a new file under [`crates/sorark-diff/src/rules/`](./crates/sorark-diff/src/rules/) (for example, `crates/sorark-diff/src/rules/constructor_migration.rs`).
2. Implement the [`DiffRule`](./crates/sorark-diff/src/rule.rs) trait (`check_diff(&self, old: &ContractModule, new: &ContractModule, config: &SorarkConfig) -> Vec<Diagnostic>`).
3. Because [`ContractModule`](./crates/sorark-ir/src/model/contract_module.rs) is normalized across both Rust AST and `.wasm` `contractspecv0` XDR sections, your rule automatically works on both `.rs` and `.wasm` inputs!
4. Export the rule in [`crates/sorark-diff/src/rules/mod.rs`](./crates/sorark-diff/src/rules/mod.rs), register it in `default_diff_rules()` in [`crates/sorark-diff/src/rule.rs`](./crates/sorark-diff/src/rule.rs) and `diff_rule_descriptors()` in [`crates/sorark-ir/src/diagnostic/catalog.rs`](./crates/sorark-ir/src/diagnostic/catalog.rs), and add unit tests in your rule module or [`crates/sorark-diff/src/lib.rs`](./crates/sorark-diff/src/lib.rs).

### Adding a Stellar SEP Interface Checker (`sorark-ir`)
1. Create a declarative [`SepInterfaceSpec`](./crates/sorark-ir/src/model/sep_conformance.rs) table (see [`sep40.rs`](./crates/sorark-ir/src/model/sep40.rs), [`sep41.rs`](./crates/sorark-ir/src/model/sep41.rs), or [`sep050.rs`](./crates/sorark-ir/src/model/sep050.rs)) and delegate signature checking to `check_sep_interface(...)`.
2. Register the new rule ID in `SEP_RULE_IDS` ([`crates/sorark-ir/src/model/mod.rs`](./crates/sorark-ir/src/model/mod.rs)) and `builtin_rule_catalog()`.

### Adding a CLI Output Formatter (`sorark-cli`)
1. Create a new formatter module under [`crates/sorark-cli/src/format/`](./crates/sorark-cli/src/format/) (for example, `html.rs` or `checkstyle.rs`).
2. Implement the [`DiagnosticFormatter`](./crates/sorark-cli/src/format/mod.rs) strategy trait and add a variant to `OutputFormat` + `OutputFormat::formatter`.
3. Add integration tests in [`crates/sorark-cli/tests/formats_and_snapshots_cli.rs`](./crates/sorark-cli/tests/formats_and_snapshots_cli.rs).

### Adding a Quick Fix (`sorark-ir` -> CLI & LSP)
1. Implement the fix generator in [`crates/sorark-ir/src/quick_fix.rs`](./crates/sorark-ir/src/quick_fix.rs) and wire it into `remediation_quick_fix(...)`.
2. Both `sorark lint --suggest-patch` and `sorark-lsp` (`textDocument/codeAction`) automatically expose the new fix.

### Registry Invariants & Integration Test Suites
* [`crates/sorark-cli/tests/rule_registry.rs`](./crates/sorark-cli/tests/rule_registry.rs) enforces that every rule in `builtin_rule_catalog()` is registered in an engine (and vice versa) with matching category and default severity.
* CLI integration tests are split by domain under `crates/sorark-cli/tests/`: [`lint_cli.rs`](./crates/sorark-cli/tests/lint_cli.rs), [`diff_and_inspect_cli.rs`](./crates/sorark-cli/tests/diff_and_inspect_cli.rs), [`formats_and_snapshots_cli.rs`](./crates/sorark-cli/tests/formats_and_snapshots_cli.rs), [`rules_and_init_cli.rs`](./crates/sorark-cli/tests/rules_and_init_cli.rs), and [`rule_registry.rs`](./crates/sorark-cli/tests/rule_registry.rs).

---

## 3. Coding Standards (Rust 2024 Best Practices)

* **`unsafe_code = "forbid"`**: No `unsafe` blocks are permitted anywhere in the workspace.
* **Single Responsibility & Small Functions**: Keep modules focused on a single concern and decompose complex passes or checks into small, well-named helper functions.
* **Documentation Comments**: Every module (`//!`), public struct/enum/trait, and function (`///`) should include clear Rustdoc comments explaining its role.
* **Error Handling**:
  * Library crates (`sorark-ir`, `sorark-ast`, `sorark-wasm`, `sorark-diff`) must return structured `Result<T, E>` using `thiserror` (`ConfigError`, `AstEngineError`, `WasmEngineError`). Never call `.unwrap()` or `.expect()` in non-test library code.
  * Only `sorark-cli` (`crates/sorark-cli`) uses `anyhow::Result` for top-level command execution.
* **Commit Messages**: Use Conventional Commits (`feat(ast): add ARK-STOR-005 ...`, `fix(diff): handle optional fields ...`, `refactor(wasm): ...`, `test(cli): ...`).

---

## 4. Pull Request Workflow & Branching Model

* **`develop` (default branch):** Active development and Wave integration branch. **All contributor Pull Requests must target `develop`.**
* **`main` (stable branch):** Reserved strictly for maintainer-reviewed releases matching the latest version published on [`crates.io`](https://crates.io/crates/sorark-cli).

1. Check open issues or [`ROADMAP.md`](./ROADMAP.md) and comment on the issue you are working on.
2. Branch off `develop` and open your Pull Request against **`develop`**.
3. Reference the issue number (`Closes #<id>`) in your Pull Request description.
4. Ensure every new feature or rule includes unit tests and updates `sorark rules` catalog metadata if applicable.
5. Keep PRs focused on a single feature or bug fix for straightforward review.
