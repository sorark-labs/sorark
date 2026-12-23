//! Fuzz target for the SORARK AST Rust source parser.
//!
//! # What is verified
//!
//! **Safety invariant:** `parse_single_source` and `run_rules_on_context` must
//! never panic or abort on arbitrary byte input. They are expected to return
//! `Ok(_)` or `Err(_)` for any input string, however malformed.
//!
//! # Running
//!
//! ```bash
//! # Install cargo-fuzz once
//! cargo install cargo-fuzz
//!
//! # Run from the sorark-ast crate directory
//! cd crates/sorark-ast
//! cargo fuzz run fuzz_parse_source
//!
//! # With a specific corpus or seed directory
//! cargo fuzz run fuzz_parse_source -- corpus/
//!
//! # With address sanitizer (recommended)
//! cargo fuzz run fuzz_parse_source -- -sanitize=address
//! ```
//!
//! Fuzz corpora and crash reproducers are written to
//! `crates/sorark-ast/fuzz/artifacts/fuzz_parse_source/`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sorark_ast::{parse_single_source, scanner::run_rules_on_context};
use sorark_ir::SorarkConfig;

fuzz_target!(|data: &[u8]| {
    // Accept any byte sequence; replace invalid UTF-8 with U+FFFD so we
    // exercise the parser on the widest possible input space while keeping
    // the call signature simple.
    let source = String::from_utf8_lossy(data);

    // --- Invariant 1: parsing must not panic ---
    let Ok(ctx) = parse_single_source("fuzz", "src/lib.rs", &source) else {
        // A parse error (Err) is acceptable — a panic is not.
        return;
    };

    // --- Invariant 2: rule evaluation on a valid context must not panic ---
    let _diagnostics = run_rules_on_context(&ctx, &SorarkConfig::default());
});
