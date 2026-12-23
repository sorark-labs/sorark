# ARK-SEP-041 — SEP-41 Token Interface Conformance

| Field      | Value                                                        |
|------------|--------------------------------------------------------------|
| ID         | `ARK-SEP-041`                                                |
| Category   | ABI Compatibility                                            |
| Severity   | Error (entrypoints) / Warning (events)                       |
| Confidence | High                                                         |
| Enabled by | `sorark lint --sep41`                                        |

## What this rule checks

When `--sep41` is passed, Sorark verifies that a token contract (Rust source or a compiled `.wasm` binary, read from its `contractspecv0` section) implements the Stellar SEP-41 token interface.

**Entrypoints (Error).** All 10 `TokenInterface` functions must exist with exactly these parameter types and return type:

| Entrypoint      | Parameters                                                       | Returns |
|-----------------|------------------------------------------------------------------|---------|
| `allowance`     | `from: Address`, `spender: Address`                              | `i128`  |
| `approve`       | `from: Address`, `spender: Address`, `amount: i128`, `expiration_ledger: u32` | none |
| `balance`       | `id: Address`                                                    | `i128`  |
| `transfer`      | `from: Address`, `to: Address`, `amount: i128`                   | none    |
| `transfer_from` | `spender: Address`, `from: Address`, `to: Address`, `amount: i128` | none  |
| `burn`          | `from: Address`, `amount: i128`                                  | none    |
| `burn_from`     | `spender: Address`, `from: Address`, `amount: i128`              | none    |
| `decimals`      | none                                                             | `u32`   |
| `name`          | none                                                             | `String` |
| `symbol`        | none                                                             | `String` |

A function that is absent, or present with different parameter types or a different return type, produces one Error per entrypoint.

**Events (Warning).** The contract should declare or publish the `transfer`, `approve` and `burn` events. An event counts as present when the contract has a `#[contractevent]` struct named `Transfer` / `TransferEvent` (likewise `Approve` and `Burn`), or an event whose prefix topics include the name (case-insensitive), for example `env.events().publish((symbol_short!("transfer"), ...), ...)`. Each missing event produces one Warning.

## Risk

Wallets, exchanges, indexers and other contracts call a token through the standard interface. If `balance` returns `u64` instead of `i128`, or `approve` omits `expiration_ledger`, a caller that follows the standard decodes the wrong type or traps on the call. If the standard events are missing, balances and allowances can be moved without indexers and wallets seeing it. Neither problem is visible in the contract's own tests.

## Vulnerable case

```rust
#[contractimpl]
impl Token {
    // Returns u64, but SEP-41 requires i128.
    pub fn balance(env: Env, id: Address) -> u64 {
        env.storage().persistent().get(&DataKey::Balance(id)).unwrap_or(0)
    }
    // ... the other nine entrypoints are not implemented
}
```

Sorark reports an Error for `balance` ("Entrypoint `balance` has signature `balance(env: Env, id: Address) -> u64`, which does not match the SEP-41 specification"), an Error for each of the other nine missing entrypoints, and a Warning for each of the three missing events. A mismatched entrypoint is reported at its own file and line. A missing entrypoint or event is reported at line 1, column 1 of the scanned file.

## Fixed case

```rust
#[contractevent]
pub struct Transfer {
    #[topic]
    pub from: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
}
// Declare Approve and Burn the same way.

#[contractimpl]
impl Token {
    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage().persistent().get(&DataKey::Balance(id)).unwrap_or(0)
    }
    // ... allowance, approve, transfer, transfer_from, burn, burn_from,
    //     decimals, name and symbol with the signatures in the table above
}
```

Implementing `soroban_sdk::token::TokenInterface` is the simplest way to get all 10 signatures right. `examples/sep41-token` is a complete contract that passes `sorark --deny-warnings lint examples/sep41-token --sep41` with no findings.

## Configuration

Disable the rule with `disabled_rules = ["ARK-SEP-041"]` in `sorark.toml`, or change its severity with a `[rules.ARK-SEP-041]` table and a `severity` value.

## Limitations

- **Types only.** Parameter names are not compared, so `balance(env, owner: Address)` conforms. Extra functions (`mint`, `total_supply`, ...) are ignored.
- **No behavior checks.** The rule does not check that `transfer` authorizes `from`, that balances are updated, or that an event is emitted from the right function. It only checks that the signature exists and that the event is declared or published somewhere.
- **Events are matched by name.** The topics and fields of a `transfer`, `approve` or `burn` event are not compared with the SEP-41 event shapes.
- **Opt-in.** The check only runs with `--sep41`, so a normal `sorark lint` never reports it.
