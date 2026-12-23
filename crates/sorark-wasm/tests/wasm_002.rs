use sorark_ir::SorarkConfig;
use sorark_wasm::inspect_wasm_bytes;

// Small, generated WebAssembly fixtures. Exports all refer to one memory,
// which makes their count independent of the amount of memory requested.
fn leb(mut value: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        out.push(if value == 0 { byte } else { byte | 0x80 });
        if value == 0 {
            return out;
        }
    }
}

fn section(wasm: &mut Vec<u8>, id: u8, bytes: &[u8]) {
    wasm.push(id);
    wasm.extend(leb(bytes.len() as u32));
    wasm.extend(bytes);
}

fn fixture(imported: Option<u32>, defined: &[u32], exports: usize) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    if let Some(pages) = imported {
        let mut body = vec![1, 3, b'e', b'n', b'v', 3, b'm', b'e', b'm', 2, 0];
        body.extend(leb(pages));
        section(&mut wasm, 2, &body);
    }
    if !defined.is_empty() {
        let mut body = leb(defined.len() as u32);
        for pages in defined {
            body.push(0);
            body.extend(leb(*pages));
        }
        section(&mut wasm, 5, &body);
    }
    if exports > 0 {
        let mut body = leb(exports as u32);
        for i in 0..exports {
            let name = format!("m{i}");
            body.extend(leb(name.len() as u32));
            body.extend(name.as_bytes());
            body.extend([2, 0]); // memory export, index 0
        }
        section(&mut wasm, 7, &body);
    }
    wasm
}

fn rule_count(wasm: &[u8], config: &SorarkConfig) -> usize {
    inspect_wasm_bytes("fixture", "fixture.wasm", wasm, config)
        .unwrap()
        .diagnostics
        .iter()
        .filter(|d| d.rule_id == "ARK-WASM-002")
        .count()
}

#[test]
fn vulnerable_and_fixed_fixtures_straddle_memory_and_export_budgets() {
    let cfg = SorarkConfig::default();
    let fixed = fixture(None, &[16], 64);
    let vulnerable = fixture(None, &[17], 65);
    assert_eq!(rule_count(&fixed, &cfg), 0);
    assert_eq!(rule_count(&vulnerable, &cfg), 2);
}

#[test]
fn detects_imported_memory_and_larger_earlier_memory() {
    let cfg = SorarkConfig::default();
    assert_eq!(rule_count(&fixture(Some(17), &[], 0), &cfg), 1);
    assert_eq!(rule_count(&fixture(None, &[17, 1], 0), &cfg), 1);
    assert_eq!(rule_count(&fixture(Some(17), &[1], 0), &cfg), 1);
}

#[test]
fn no_memory_and_maximum_only_do_not_trigger_initial_memory_warning() {
    let cfg = SorarkConfig::default();
    assert_eq!(rule_count(&fixture(None, &[], 0), &cfg), 0);
    // Memory min=1, max=100. The limit applies to the initial value.
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 5, &[1, 1, 1, 100]);
    assert_eq!(rule_count(&wasm, &cfg), 0);
}

#[test]
fn configurable_thresholds_and_disabled_rule_are_honoured() {
    let wasm = fixture(None, &[5], 2);
    let mut cfg = SorarkConfig {
        wasm_max_initial_memory_pages: 4,
        wasm_max_exports: 1,
        ..Default::default()
    };
    assert_eq!(rule_count(&wasm, &cfg), 2);
    cfg.wasm_max_initial_memory_pages = 5;
    cfg.wasm_max_exports = 2;
    assert_eq!(rule_count(&wasm, &cfg), 0);
    cfg.wasm_max_initial_memory_pages = 0;
    cfg.wasm_max_exports = 0;
    cfg.disabled_rules.push("ARK-WASM-002".into());
    assert_eq!(rule_count(&wasm, &cfg), 0);
}

#[test]
fn large_memory64_page_values_do_not_overflow_diagnostic() {
    // Memory64 with u64::MAX pages, and a small warning threshold.
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut body = vec![1, 4];
    body.extend([0xff; 9]);
    body.push(1);
    section(&mut wasm, 5, &body);
    assert_eq!(rule_count(&wasm, &SorarkConfig::default()), 1);
}
