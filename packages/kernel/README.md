# `@chronolog/kernel`

Core sovereign-log kernel primitives: height-stratified settlement clocks with monotonic takeover fences, sovereign 3-layer fuel/gas metering (`CostSchedule`, `SovereignFuelMeter`, `FeePolicyHook`), content-intrinsic Negentropy set reconciliation, multi-log deterministic 2PC/sagas, 2027-ready PQ-MLS (`MLS_256_MLKEM768_AES256GCM_SHA256_MLDSA65`), and the pure-WASM `rich-doc.wasm` CRDT reducer.

Zero native C/C++ builds. Runs in Node.js, browsers, and edge runtimes.

## Exports

- `@chronolog/kernel`: Kernel domain folds, codecs, clocks, fuel metering, Negentropy sync, PQ-MLS, and crypto suite registry.
- `@chronolog/kernel/rich-doc.wasm`: Pre-built pure-WASM rich-document CRDT reducer binary.
