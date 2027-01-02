# `@chronolog/materializer`

Deterministic QuickJS-NG sandbox, WASI process derivations, and pinned standard programs for page logs.

## `QuickJsSandbox` (`quickjs-sandbox.ts`)

- Deep-frozen inputs and `ctx` with `ctx.logId`, `ctx.topic()`, `ctx.query()`, `ctx.can(word, { at, who })` (for example `ctx.can('bind')` or `ctx.can('crm.sales', { at: 'crm' })`), `ctx.need(word, { at, who })`, `ctx.only(word, { at, who })` (what a narrowed right is for), `ctx.inCircle(id, who)` ([how](../../docs/RIGHTS_IN_PROGRAMS.md)), `ctx.reject()`, `ctx.effectId(slot)`, `ctx.before(time)`, `ctx.deadline(time)`, `ctx.topicLastOpId()`, `ctx.authorLastOpId()`, `ctx.config`. `Date`, `Math.random` and `Intl` are removed.
- Reducers and their nested queries are functions of the operation and explicit visible state. A topic's last write and an author's last write are the heads the fold keeps (`ReducerInvocationInput.foldHeads`); SQL answers the same values.
- Two-argument scoped loader for `chronolog-pkg/v1` packages (`pkg:<hash>/<path>`, relative imports, package-scoped `dependencies`) with per-package `builtins` attenuation. A missing CAS node raises an uncatchable `MissingDependencyError` until it is fetched.
- Builtins: `chronolog:crypto` (`crypto@6`: `sha256`, `hmacSha256`, `verifyMLDSA65`, `verifyP256(pub, msg, sig, 'der' | 'compact')`, `canonicalJson`), `chronolog:cas`, `chronolog:sqlite`.
- **Fuel:** one `FuelMeter` per invocation, sized by the domain's fuel per fact, is shared by QuickJS interrupt ticks, nested `ctx.query()` calls, host bridges (charged per byte), WASM instructions, and SQLite (one unit per 1,000 VDBE opcodes and per 32 KiB of page I/O). Exhaustion ends the call as `vm:fuel_exhausted`.
- **Stack:** a deterministic QuickJS stack budget (`QUICKJS_STACK_BYTES`, `QUICKJS_NESTED_STACK_BYTES`) ends deep recursion as `vm:stack_exhausted` at the same point on every engine.
- **Watchdog:** deterministic calls use their pinned fuel and memory budgets. Explicitly allowlisted unmetered code also has a local wall-clock watchdog; a timeout suspends progress and never becomes a deterministic rejection. Local reads may use operational deadlines. Warm VM images preserve the same isolated-call semantics and exact fuel boundary as fresh contexts.

## Fuel and the SQLite driver contract (`@chronolog/materializer/fuel`, `/sqlite-driver`)

`FuelMeter`, `FuelExhaustedError` and the host bridges' fuel prices (`HOST_CALL_FUEL`, `HOST_BYTES_PER_FUEL`, `hostBytesFuel`) live in `fuel.ts`, and the interfaces a `chronolog:sqlite` driver implements (`SqliteBuiltinDriver` and its handle, options and results) in `sqlite-driver.ts`, types only. Both are subpaths of their own, so a driver such as `chronolog-db` charges an invocation's fuel without loading the sandbox, the compiler or the standard programs the package index loads. The index exports them too.

## Derivations and attestations (`derivation.ts`, `wasi-cas-runner.ts`, `wasi-proc-v3-derivation.ts`)

`evaluateDerivation()`, `verifyDerivationOutput()`, `createBytesStoreDerivationMemo()`, `createWasiCasRunner()`, `putWasiProcV3Derivation()`, salted private inputs (`derivationInputs`, `openSaltedDerivationInput`). Execution adapters register by profile and pinned function in `runners[profile][fn]`; a wildcard stays inside its profile. See [Derivations, claims, challenges and sanctions](../../docs/DERIVATIONS.md).

`putWasiProcV3Derivation()` stores one run of a Wasm program (arguments, environment, standard input, drive, time and random seed) that `evaluateDerivation()` runs on the canonical engine with the output a log records for the same request. A run the program or its limits refused throws `DerivationRefusedError`. See [Deterministic WASI processes](../../docs/WASI_PROCESSES.md).

## Standard modules (`@chronolog/materializer/std-modules`)

`STANDARD_MODULE_IMPORTS` pins the application, control and interpretation modules without loading
one, and `STANDARD_PROGRAMS` tells of each its release, imports and builtins. A program's text loads on
demand: `standardProgramSource()` gives one, `seedStandardModules(cas, names)` puts the named ones with all
they import into a content store and returns their import map (without names: all), and
`standardModulesIn(source)` names those a program of your own uses. `seedStandardPackages()` seeds them as
packages. Application exports use named commands/queries and the shared executable
schema validator; explicit `*Component` exports provide reusable internal logic. See the
[standard module catalog](../../docs/ARCHITECTURE.md#standard-modules) for the complete list.
