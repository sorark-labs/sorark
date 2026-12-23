#![no_main]

use libfuzzer_sys::fuzz_target;
use sorark_ir::SorarkConfig;
use sorark_wasm::inspect_wasm_bytes;

// Feed arbitrary byte slices to `inspect_wasm_bytes` and assert it never panics.
// Valid WASM blobs are decoded and inspected; invalid ones return an `Err`.
fuzz_target!(|data: &[u8]| {
    let _ = inspect_wasm_bytes("fuzz", "fuzz.wasm", data, &SorarkConfig::default());
});
