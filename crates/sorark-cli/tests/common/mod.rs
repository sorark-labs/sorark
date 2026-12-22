//! Shared helpers for `sorark-cli` integration tests.

use std::path::PathBuf;

/// Returns the workspace root directory.
#[allow(dead_code)]
#[must_use]
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

/// Returns the compiled `sorark` binary path provided by Cargo.
#[must_use]
pub fn sorark_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sorark"))
}

/// Minimal valid WASM binary (header only) with no SEP-0048 custom sections.
#[allow(dead_code)]
#[must_use]
pub fn minimal_wasm_no_sections() -> Vec<u8> {
    vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
}
