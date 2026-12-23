# ARK-DIFF-005 — Soroban Environment Protocol Version Mismatch

| Field      | Value                    |
|------------|--------------------------|
| ID         | `ARK-DIFF-005`           |
| Category   | ABI Compatibility        |
| Severity   | Error (downgrade) / Info (advance) |
| Confidence | High                     |

## What this rule checks

Sorark reads the `contractenvmetav0` custom section embedded in each compiled Soroban `.wasm` binary to discover the minimum Stellar network protocol version the contract requires. This rule compares that value between the **old** (deployed) binary and the **new** (candidate) binary and flags any change.

- **Downgrade** (new protocol < old protocol): emitted as an **Error**. Deploying a binary compiled against an older `soroban-sdk` over a contract that already required a higher protocol version causes the host to reject every invocation immediately after the upgrade.
- **Advance** (new protocol > old protocol): emitted as an **Info** diagnostic. The contract will work correctly once the target network has upgraded to the new protocol, but the deployment will silently fail or trap on networks that have not yet reached that protocol.

If either binary lacks a `contractenvmetav0` section (e.g. it was stripped or compiled outside the standard Soroban toolchain) the rule produces no diagnostic.

## Risk

A protocol downgrade is a **silent, immediate breaking change**. The contract appears to deploy successfully — `update_current_contract_wasm` does not revert — but every subsequent invocation is rejected by the host with an environment-version error. Because the old code is now gone, the only recovery path is a second upgrade to a correctly compiled binary, which requires a governance round if the contract is admin-gated.

A protocol advance is lower-risk but still requires coordination: the new binary cannot be safely activated until every network node the application targets has completed the protocol upgrade.

## Vulnerable case

```rust
// v1 contract — compiled with soroban-sdk targeting Protocol 21
// contractenvmetav0 encodes protocol_version = 21
#[contract]
pub struct MyContract;

#[contractimpl]
impl MyContract {
    pub fn value(env: Env) -> u32 { 42 }
}
```

```rust
// v2 contract — accidentally compiled with an older soroban-sdk
// contractenvmetav0 encodes protocol_version = 20
#[contract]
pub struct MyContract;

#[contractimpl]
impl MyContract {
    pub fn value(env: Env) -> u32 { 42 }
}
```

Running `sorark diff v1.wasm v2.wasm` on this pair emits:

```
error[ARK-DIFF-005]: Soroban Environment Protocol Version Mismatch
  --> v2.wasm:1:1
   |
   = WASM upgrade downgrades Soroban environment protocol version from Protocol 21 (v1) to Protocol 20 (v2).
   = help: Compile the v2 contract with a `soroban-sdk` version targeting at least the v1 protocol version.
```

## Fixed case

Ensure the new contract is compiled with a `soroban-sdk` version that targets **at least** the same protocol version as the old contract:

```toml
# Cargo.toml — pin to a release that targets Protocol 21+
[dependencies]
soroban-sdk = "21.x.y"
```

After recompiling, `contractenvmetav0.protocol_version` in the new binary will be ≥ 21, and ARK-DIFF-005 will not fire.

## Limitations

- **Source-only builds**: the rule requires compiled `.wasm` binaries. It cannot be evaluated against Rust source alone.
- **Stripped sections**: if the `contractenvmetav0` custom section is absent from either binary (e.g. a manual `wasm-strip` pass removed it) the rule silently skips the check rather than producing a false positive.
- **Multi-network deployments**: a protocol advance is flagged as Info, not Warning or Error, because it is only a problem for networks that have not yet upgraded. Sorark cannot determine the target network's current protocol at analysis time; that check remains the operator's responsibility.
- **Non-standard toolchains**: contracts not compiled via the official Soroban SDK may embed incorrect or absent protocol metadata; the rule trusts whatever value is present in the section.
