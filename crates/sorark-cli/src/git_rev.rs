//! Git-revision contract extraction for `sorark diff --old-rev <REF> --new-rev <REF>`.

use anyhow::{Context, Result, bail};
use sorark_ast::scan_rust_path;
use sorark_ir::{ContractModule, SorarkConfig};
use std::path::Path;
use std::process::Command;

/// Extracts `.rs` files from a Git revision (`git ls-tree` + `git show`) into a temporary
/// directory and parses them into a [`ContractModule`].
///
/// # Errors
///
/// Returns an error if `git ls-tree` or `git show` fails, the revision contains no `.rs`
/// source files, or the extracted Rust sources fail to parse.
pub fn load_contract_module_from_git_rev(
    repo_path: &Path,
    rev: &str,
    config: &SorarkConfig,
) -> Result<ContractModule> {
    let ls_out = Command::new("git")
        .current_dir(repo_path)
        .args(["ls-tree", "-r", "--name-only", rev])
        .output()
        .context("Failed to invoke `git ls-tree`")?;

    if !ls_out.status.success() {
        bail!(
            "`git ls-tree -r --name-only {rev}` failed: {}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        );
    }

    let tmp_dir = tempfile::tempdir().context("Failed to create temporary git extraction dir")?;
    let listing = String::from_utf8_lossy(&ls_out.stdout);
    let mut extracted_count = 0usize;

    for rel_file in listing.lines().filter(|l| {
        Path::new(l)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
    }) {
        let spec = format!("{rev}:{rel_file}");
        let show_out = Command::new("git")
            .current_dir(repo_path)
            .args(["show", &spec])
            .output()
            .with_context(|| format!("Failed to invoke `git show {spec}`"))?;

        if !show_out.status.success() {
            bail!(
                "`git show {spec}` failed: {}",
                String::from_utf8_lossy(&show_out.stderr).trim()
            );
        }

        let dest = tmp_dir.path().join(rel_file);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, &show_out.stdout)?;
        extracted_count += 1;
    }

    if extracted_count == 0 {
        bail!("Git revision `{rev}` contains no `.rs` source files");
    }

    let mut report = scan_rust_path(tmp_dir.path(), config)?;
    report.context.module.name = rev.to_string();
    Ok(report.context.module)
}
