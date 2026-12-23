# ARK-WASM-002 — WASM memory and export footprint

**Category:** resource-budget  
**Default severity:** Warning  
**Applies to:** compiled WebAssembly

## Risk

Excessive initial linear memory increases the resource footprint requested by a
module. An unusually large number of exports can expose unnecessary entrypoints
and increase interface and audit complexity. These are configurable budget
warnings, not proof that a contract is vulnerable or will fail on a network.

The rule warns when the largest declared initial memory is **greater than**
`wasm_max_initial_memory_pages` (default 16 pages, or 1 MiB) or when the total
number of exports is **greater than** `wasm_max_exports` (default 64). One
WebAssembly page is 64 KiB. Both warnings can be emitted for the same binary.

## Vulnerable case

This minimal WebAssembly text module exceeds the default memory threshold:

```wat
(module
  (memory (export "memory") 17)
)
```

A module with more than 64 exported symbols independently triggers the export
warning.

## Fixed case

Reduce the initial memory requirement and keep only required exports:

```wat
(module
  (memory (export "memory") 16)
)
```

Use host-managed collections where suitable, remove unnecessary public
entrypoints, or set intentional budgets in `sorark.toml`:

```toml
wasm_max_initial_memory_pages = 16
wasm_max_exports = 64
```

## Limitations

- The check compares declared initial sizes, including imported and defined
  memories; it does not predict runtime memory growth, rent or execution costs.
  For multiple memories, it reports the largest initial declaration, not their
  sum.
- All WebAssembly exports count, including memories, tables and globals as well
  as functions. It does not determine which exports are contract entrypoints.
- The threshold is a project policy, not a claim about current network limits.
  Exactly meeting either threshold does not trigger a warning.
- A warning does not establish that a module is deployable or valid on a
  particular Soroban network; verify against the target network separately.

