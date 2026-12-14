# `@chronolog/datalog`

Stratifiable Biscuit-style Datalog authority engine for Chronolog with bit-identical evaluation across the pure-JS reference interpreter and the incremental SQL/DBSP + DRed engine.

Zero native C/C++ builds and no WebAssembly. Runs in Node.js, browsers, and edge runtimes.

## Exports

- `@chronolog/datalog`: Datalog parser, stratifier, evaluator, all 7 standard authority presets, Prolly-tree commitment bridge, and the delegation workload used by differential tests and benchmarks.
