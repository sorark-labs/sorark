# ARK-DIFF-001 — Incompatible `#[contracttype]` Struct Storage Layout Mutation

| Field      | Value |
|------------|-------|
| ID         | `ARK-DIFF-001` |
| Category   | Storage Compatibility |
| Severity   | Error |
| Confidence | High |

## What this rule checks

`ARK-DIFF-001` compares `#[contracttype]` struct definitions between the old (v1) and new (v2) contract snapshots and reports breaking layout mutations.

It covers:

- **Named structs** (Soroban `ScMap`, keyed by field `ScSymbol`):
  - field removed or renamed
  - field type changed
  - new field added (historical entries do not contain the new key)
- **Tuple structs** (Soroban `ScVec`, positional):
  - element count changed
  - positional element type changed
- **Representation change**:
  - named struct (`ScMap`) converted to tuple struct (`ScVec`) with the same type name

The rule compares matching type names across versions. If a named struct is missing in v2 but a tuple struct with the same name exists, it is reported as a representation change.

## Risk

`#[contracttype]` values persisted in contract storage are decoded using the current type layout. When a layout changes incompatibly, deserializing existing ledger entries can fail/trap, making old state unreadable after upgrade.

This can break core contract flows (reads, migrations, withdrawals) and may effectively strand state unless a deliberate migration strategy was used.

## Vulnerable case

```rust
// v1
#[contracttype]
#[derive(Clone)]
pub struct UserVault {
    pub owner: Address,      // ScSymbol("owner")
    pub collateral: i128,    // ScSymbol("collateral")
}
```

```rust
// v2 (breaking)
#[contracttype]
#[derive(Clone)]
pub struct UserVault {
    pub owner: Symbol,       // type changed
    pub amount: i128,        // renamed field (key changed to "amount")
    pub bonus: i128,         // added field (missing from old entries)
}
```

What breaks:
- `owner` type changes from `Address` to `Symbol` (`ScVal` type mismatch on decode).
- `collateral` is renamed to `amount` (`ScMap` key `collateral` disappears, `amount` is unexpected/missing depending on path).
- `bonus` is added, but historical v1 entries do not contain `ScSymbol("bonus")`.

`sorark diff` reports `ARK-DIFF-001` errors for the incompatible field mutations.

## Fixed case

Keep the original layout stable and introduce a versioned type/key for new state:

```rust
// v1 (deployed)
#[contracttype]
#[derive(Clone)]
pub struct UserVault {
    pub owner: Address,
    pub collateral: i128,
}

// v2 (safe migration pattern)
#[contracttype]
#[derive(Clone)]
pub struct UserVaultV2 {
    pub owner: Address,
    pub collateral: i128,
    pub bonus: i128,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Vault(Address),      // legacy v1 entries
    VaultV2(Address),    // new v2 entries
}
```

Migration approach (high level):
- read legacy `Vault` entries as `UserVault`
- transform into `UserVaultV2`
- write to `VaultV2`
- keep backward-compat reads/migration path until old entries are migrated

This preserves old on-chain entries while allowing the new schema.

## Limitations

- **Name-based matching:** types are matched by type name. Renaming a type and reintroducing a different one with the old name may be interpreted as mutation.
- **No automatic migration verification:** the rule detects layout incompatibility but cannot prove that your contract performs a safe runtime migration.
- **No semantic intent inference:** it cannot tell whether a rename was intended to be compatible; it reports the on-chain encoding risk.
- **Tuple field semantics are positional:** for tuple structs, only arity and positional types are compared (there are no field names).
- **Scope is `#[contracttype]` structs/tuple structs:** enum/union/error-enum/event/schema changes are handled by other `ARK-DIFF-*` rules.

## Related

- `ARK-DIFF-002` (enum/union storage layout mutation)
- `ARK-DIFF-003` (public function ABI breakage)
- `docs/ARCHITECTURE.md` (diff engine overview)
