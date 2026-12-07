# `@chronolog/datalog`

Stratifiable Biscuit-style Datalog authority engine for Chronolog with bit-identical evaluation across the pure-JS reference interpreter, incremental SQL/DBSP + DRed engine, and the compiled Rust zero-import WASM jet (`authority-jet.wasm`).

Zero native C/C++ builds. Runs in Node.js, browsers, and edge runtimes (pass pre-compiled `WebAssembly.Module` from `@chronolog/datalog/authority-jet.wasm` on Cloudflare Workers).

## Exports

- `@chronolog/datalog`: Datalog parser, stratifier, evaluator, all 7 standard authority presets, Prolly-tree commitment bridge, and `WasmAuthorityJet`.
- `@chronolog/datalog/authority-jet.wasm`: Pre-built zero-import WebAssembly authority jet binary.
