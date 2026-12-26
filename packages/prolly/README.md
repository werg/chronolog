# `@chronolog/prolly`

History-independent, content-defined Merkle search trees (Prolly trees) for Chronolog with O(Δ) structural diffs and compact selective-disclosure inclusion/absence proofs (`hash-keyed` for zero-plaintext-leakage revocations/capabilities, `order-keyed` for range queries).

Zero external dependencies. Runs identically in Node.js, browsers, and edge runtimes (Cloudflare Workers, Deno, Bun).

## Exports

- `@chronolog/prolly`: Prolly tree construction, lookup, mutation, and structural diffing over `ContentAddressedStore` or any key-value backing.
- `@chronolog/prolly/sync`: the same trees over a store that answers synchronously.
- `@chronolog/prolly/proof`: Pure-JS selective-disclosure inclusion and absence proof generation and verification.
