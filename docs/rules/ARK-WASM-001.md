# ARK-WASM-001: Unbounded Recursive Contract Types

## Risk

Recursive `#[contracttype]` structs without caller-enforced bounds can generate unbounded WASM bytecode during compilation, exhausting memory or exceeding instruction limits on the Stellar network.

## Vulnerable Example

```rust
#[contracttype]
pub struct Node {
    child: Option<Box<Node>>,
}
```

The compiler may unroll this recursion indefinitely, bloating the WASM module.

## Fixed Example

```rust
#[contracttype]
pub struct BoundedNode {
    depth: u32,
    child: Option<Box<BoundedNode>>,
}
```

Add a `depth` field that callers enforce to break recursion at a known maximum.

## Limitations

- This check detects syntactic recursion; it does not prove runtime depth bounds.
- Mutual recursion between multiple types is detected as a cycle in the type graph.
- Performance of the fix depends on caller discipline; the contract must validate depth before each recursive step.
