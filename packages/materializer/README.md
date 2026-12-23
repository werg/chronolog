# `@chronolog/materializer`

Deterministic QuickJS-NG and pure-WASM sandboxes, derivation evaluation and pinned standard programs for page logs.

## `QuickJsSandbox` (`quickjs-sandbox.ts`)

- Deep-frozen inputs and `ctx` with `ctx.logId`, `ctx.topic()`, `ctx.query()`, `ctx.can(capability[, actor])` (for example `ctx.can('writer')` or `ctx.can('scope:billing')`), `ctx.reject()`, `ctx.effectId(slot, generation = 0)`, immutable `ctx.views`, `ctx.opOutcome()`, `ctx.topicLastOpId()`, `ctx.authorLastOpId()`, `ctx.config`. `Date`, `Math.random` and `Intl` are removed.
- Reducers and their nested queries are functions of the operation and explicit visible state. `ReducerInvocationInput.executionState` supplies immutable partition roots; it contains no operation-history callback. `ctx.opOutcome`, topic revisions and author heads are lazy lookups into those committed maps. Standard guards and SQL scalar equivalents use the same values. SQL `chronolog_history` is a local top-level query diagnostic and is empty during consensus or nested queries.
- Two-argument scoped loader for `chronolog-pkg/v1` packages (`pkg:<hash>/<path>`, relative imports, package-scoped `dependencies`) with per-package `builtins` attenuation. A missing CAS node raises an uncatchable `MissingDependencyError` until it is fetched.
- Builtins: `chronolog:crypto` (`crypto@5`: `sha256`, `hmacSha256`, `verifyMLDSA65`, `verifyP256(pub, msg, sig, 'der' | 'compact')`, `canonicalJson`, `applicationEffectId`), `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`.
- **Fuel:** one `FuelMeter` per invocation, sized by the binding's fuel policy (by default the signed genesis `limits.maxFuel`, capped at `CONTROL_INHERITED_MAX_FUEL` for control topics), is shared by QuickJS interrupt ticks, nested `ctx.query()` calls, host bridges (charged per byte), WASM instructions, and SQLite (one unit per 1,000 VDBE opcodes and per 32 KiB of page I/O). Exhaustion ends the call as `vm:fuel_exhausted`.
- **Stack:** a deterministic QuickJS stack budget (`QUICKJS_STACK_BYTES`, `QUICKJS_NESTED_STACK_BYTES`) ends deep recursion as `vm:stack_exhausted` at the same point on every engine.
- **Watchdog:** deterministic calls use their pinned fuel and memory budgets. Explicitly allowlisted unmetered code also has a local wall-clock watchdog; a timeout suspends progress and never becomes a deterministic rejection. Local reads may use operational deadlines. Warm VM images preserve the same isolated-call semantics and exact fuel boundary as fresh contexts.

## `WasmSandbox` (`wasm-sandbox.ts`)

Runs standalone `runtime: 'wasm-pure'` reducers (`chronolog-wasm/v1` ABI) and `chronolog:wasm` `invoke` / `invokeJson` calls. Each module is rewritten once per CAS hash before compilation:

- injected fuel metering at every function entry, loop header and branch join, plus dynamic charges for bulk memory ops;
- a call-depth cap (`WASM_MAX_CALL_DEPTH = 1024`, `vm:stack_exhausted`);
- exactly one memory at most, which must declare a maximum no larger than genesis `maxMemoryBytes` (`vm:limit`);
- NaN canonicalization after every float op whose NaN payload is platform-dependent;
- rejection of SIMD, threads/atomics, shared or 64-bit memory, multi-memory, exceptions, tail calls, GC and start functions (`vm:module_rejected`). Imports are limited to `chronolog.{sha256, cas_put, cas_get}`.

## Fuel and the SQLite driver contract (`@chronolog/materializer/fuel`, `/sqlite-driver`)

`FuelMeter`, `FuelExhaustedError` and the host bridges' fuel prices (`HOST_CALL_FUEL`, `HOST_BYTES_PER_FUEL`, `hostBytesFuel`) live in `fuel.ts`, and the interfaces a `chronolog:sqlite` driver implements (`SqliteBuiltinDriver` and its handle, options and results) in `sqlite-driver.ts`, types only. Both are subpaths of their own, so a driver such as `chronolog-db` charges an invocation's fuel without loading the sandbox, the compiler or the standard programs the package index loads. The index exports them too.

## Derivations and attestations (`derivation.ts`, `wasi-cas-runner.ts`, `wasi-process-runner.ts`)

`evaluateDerivation()`, `verifyDerivationOutput()`, `createBytesStoreDerivationMemo()`, `createWasiCasRunner()`, `createWasiProcessRunner()`, salted private inputs (`derivationInputs`, `openSaltedDerivationInput`). Execution adapters register by profile and pinned function in `runners[profile][fn]`; a wildcard stays inside its profile. See [Derivations, claims, challenges and sanctions](../../docs/DERIVATIONS.md).

`wasi-proc-v2` derivations bind a command's Wasm bytes, explicit argv/environment, input files/stdin/page roots, logical time, RNG intent and limits. The canonical runner returns streams, final files, committed page roots, exit code and usage in one linked CAS result. It isolates failed guest writes, bounds input hydration, and reuses only a bounded private compilation cache. `putWasiProcessDescriptor()` grants that same execution to a reducer through `chronolog:derive`, so the reducer can commit the result in its ordinary atomic transition. The shared derivation table preserves claim verification and effect boundaries. See [Deterministic WASI processes](../../docs/WASI_PROCESSES.md).

## Finite computation prefixes (`continuation-chain.ts`)

`ContinuationChain` uses the existing `DerivationTable` to extend an application-authorized
checkpoint through a bounded number of independently executed steps. A definition pins the
descriptor, interpreted revision, process incarnation, immutable input roots, logical work and
clock. `advance()` returns a finite frontier even for an endless computation; `verifyCandidate()`
checks every intermediate step before adopting a received tail atomically. Waiting and terminated
states return immediately. `advanceContinuationRound()` gives already discovered runnable chains
one step each under a bounded round-robin policy.

The host must supply its existing seed-acceptance policy and the same public CAS used by the
derivation table. These helpers create neither log operations nor effect authority. A descriptor
must implement the continuation output ABI under a separately qualified execution profile; this
API does not register native Linux. See [verified finite computation prefixes](../../docs/CONTINUATION_CHAINS.md).

## Standard modules (`@chronolog/materializer/std-modules`)

`STANDARD_MODULE_IMPORTS` pins the application, control and interpretation modules without loading
one, and `STANDARD_PROGRAMS` tells of each its release, imports and builtins. A program's text loads on
demand: `standardProgramSource()` gives one, `seedStandardModules(cas, names)` puts the named ones with all
they import into a content store and returns their import map (without names: all), and
`standardModulesIn(source)` names those a program of your own uses. `seedStandardPackages()` seeds them as
packages. Application exports use named commands/queries and the shared executable
schema validator; explicit `*Component` exports provide reusable internal logic. See the
[standard module catalog](../../docs/ARCHITECTURE.md#standard-modules) for the complete list.
