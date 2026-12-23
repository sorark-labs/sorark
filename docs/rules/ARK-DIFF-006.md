# ARK-DIFF-006 — Breaking Contract Event Schema Change

**Category:** `abi-compatibility`  
**Default severity:** Warning  
**Applies to:** Rust source (`.rs`) and WASM binary (`.wasm`) targets

## Risk

Soroban contract events are consumed by off-chain indexers, analytics pipelines, and dApps that subscribe to specific topic prefixes and decode data fields by position. Any of the following mutations silently break downstream consumers without an on-chain error:

- **Removing an event** that was previously emitted.
- **Changing prefix topics** that indexers use to filter events.
- **Flipping a parameter between topic and data** (changes XDR encoding position).
- **Changing a parameter type** (breaks ABI decoding on the subscriber side).

## Vulnerable case

```rust
// v1
#[contractevent]
pub struct TransferEvent {
    #[topic]
    pub from: Address,  // topic slot 0
    pub amount: i128,   // data slot 0
}

// v2 — breaking: `from` moved out of topic position
#[contractevent]
pub struct TransferEvent {
    pub from: Address,  // data slot 0 (was topic)
    pub amount: i128,   // data slot 1
}
```

sorark reports:

```
warning[ARK-DIFF-006]: Breaking Contract Event Schema Change (`#[contractevent]` / `EventV0`)
  Contract event `TransferEvent` changed schema from ... (topics: ["transfer"]) in v1
  to ... (topics: ["transfer"]) in v2.
  help: Keep `TransferEvent` topic and data field layouts immutable across minor upgrades,
        or introduce a versioned event struct (e.g. `TransferEventV2`).
```

## Fixed case

Preserve the existing event definition and introduce an additive versioned variant instead:

```rust
// v2 — safe: original event kept, new variant added alongside
#[contractevent]
pub struct TransferEvent {
    #[topic]
    pub from: Address,
    pub amount: i128,
}

#[contractevent]
pub struct TransferEventV2 {
    #[topic]
    pub from: Address,
    pub amount: i128,
    pub fee: i128, // new field added in v2 variant
}
```

## Limitations

- **Source analysis only checks struct-level parity.** It does not track whether the event is actually emitted in a code path that may be guarded by a feature flag.
- **WASM analysis decodes `ScSpecEntry::EventV0` XDR sections.** If the contract strips spec sections at build time, no event entries are present and ARK-DIFF-006 produces no diagnostics.
- **Additive new events are not flagged.** A v2 contract that emits additional events not present in v1 is considered safe; only removals and mutations of existing events are reported.
