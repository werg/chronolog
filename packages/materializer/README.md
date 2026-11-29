# `@chronolog/materializer`

The deterministic Chronolog kernel: `TopicKernel`, the QuickJS-NG and pure-WASM sandboxes, the derivation evaluator, and the 24 standard ES modules. Every peer (browser, Node, Worker, blind host) runs this exact code over the same `$reducers`.

## `TopicKernel` (`kernel.ts`)

- **Ordering and replay:** folds a flat set of signed operations in `(authorTimestampMs, author, opId)` order and replays only the suffix after a late earlier arrival (`materialize`, `materializeAt`, `queryAt`, `gcRoots` pins every reducer package active in the replay window).
- **Partitioned roots:** per-topic hashes combine into one state root per partition (`public`, `default`, and each key group), and those combine into the log's `stateRoot` (`chronolog/state/v4`). History digests are kept per partition the same way (`chronolog/history/v2`). `partitionRoots()` exposes both; a blind host and a full replica agree on `public`.
- **Control partition and key groups:** on private logs, `public` ops may touch only `$*` topics, and encrypted ops only application topics. Each application topic belongs to one key group (`$reducers.topics[t].group`, immutable on private logs: `reducers:group_binding_immutable`). An encrypted op must use its topics' group (`group:mismatch`), may read only `$*` topics plus its own group (`group:foreign_assumption`), and is limited by the group's `maxOpsPerEpoch` (`epoch_op_budget_exhausted`).
- **Branch targeting:** `$admission.authorizeLogTarget(state, tx, ctx)` runs for every operation, including admission-only changes. `tx.logId` is the signed target and `ctx.logId` the destination. Missing hooks preserve exact-log matching. Standard rules and `$branches` status admit explicit foreign sources without granting author roles. Verified imports expose `tx.importedFrom`; their original operation hashes deduplicate accepted imports. See [Branching and merging](../../docs/BRANCHING.md).
- **`$admission`:** `authorize(state, tx, ctx)` gates operations that update non-admission topics fail-closed before their reducers run (a topic reducer can only tighten it); `verify(before, after, tx, ctx)` checks cross-topic post-conditions; `admit(state, { logId, ops, evidence, pinnedFrontier }, ctx)` decides history admission (`createAdmissionEvaluator()`); `signalPolicy(author, atMs?)` resolves the first-match signal rules that apply to one author (roles, scopes, `agent`, keys). The attested policy changes field by field (`setMode`, `setOwnerGrant`, `setAgentGrant`, `pinHostKey`, `addAccount`/`removeAccount`, `createInvite`/`revokeInvite`), attestation-backed admissions grant exactly the policy's role for the attested subject, and invite caps (`maxUses`) are counted in canonical order; see the [CRDT contract](../../docs/CRDT_CONTRACT.md#attested-policy-roles-and-invites). On every preset an administrator's `setSnapshotTrust { mode }` (`verify` | `administrators` | `none`, read with `query({ kind: 'snapshotTrust' })`) sets whose snapshot bundles replicas adopt without replay ([snapshot trust](../../docs/CRDT_CONTRACT.md#snapshot-trust)).
- **`$seals`:** checked before every commit. A sealed reducer pins the topic's binding tag, which covers the module reference, export, config, runtime, and the full import map, so sealing any reducer freezes the import map (`seal:reducer_locked`). Path seals reject changes to `frozen` paths (`seal:path_frozen`) and non-appending changes to `append-only` paths (`seal:path_append_only`); seals can never be weakened (`seal:cannot_weaken`). On private logs, public `$seals.paths` may name only `$*` topics (`seal:private_path_public`); application paths are sealed in the encrypted `chronolog.seals.<group>` topic and enforced inside that group's partition (`seal:private_path_foreign_group` otherwise).
- **Replay:** passes run one at a time per kernel and yield to the event loop every ~20 ms (nothing commits until a pass ends, so yielding never changes an outcome). Kernels of one replica can share a `publicEvaluations` store (`createPublicEvaluationStore()`): on a private log a public op's evaluation depends only on the public partition, so it runs in QuickJS once per pre-state. Pure nested queries (`ctx.can`) are memoized with their exact fuel.
- **Also:** `simulate(op)` (zero side effects), `query`, `describe`, `snapshot`, `bootstrapFromCheckpoint`, `exportMaterializedCache` / `restoreMaterializedCache`, `commitSeenOpsRoot`.

## `QuickJsSandbox` (`quickjs-sandbox.ts`)

- Deep-frozen inputs and `ctx` with `ctx.logId`, `ctx.topic()`, `ctx.query()`, `ctx.can(capability[, actor])` (for example `ctx.can('writer')` or `ctx.can('scope:billing')`), `ctx.reject()`, `ctx.mount()`, `ctx.mountQuery()`, `ctx.opOutcome()`, `ctx.topicLastOpId()`, `ctx.authorLastOpId()`, `ctx.config`. `Date`, `Math.random` and `Intl` are removed.
- Two-argument scoped loader for `chronolog-pkg/v1` packages (`pkg:<hash>/<path>`, relative imports, package-scoped `dependencies`) with per-package `builtins` attenuation. A missing CAS node raises an uncatchable `MissingDependencyError` until it is fetched.
- Builtins: `chronolog:crypto` (`crypto@2`: `sha256`, `hmacSha256`, `verifyEd25519`, `verifyP256(pub, msg, sig, 'der' | 'compact')`, `canonicalJson`), `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`.
- **Fuel:** one `FuelMeter` per invocation, sized by the signed genesis `limits.maxFuel`, is shared by QuickJS interrupt ticks, nested `ctx.query()` calls, host bridges (charged per byte), WASM instructions, and SQLite (one unit per 1,000 VDBE opcodes and per 32 KiB of page I/O). Exhaustion ends the call as `vm:fuel_exhausted`.
- **Stack:** a deterministic QuickJS stack budget (`QUICKJS_STACK_BYTES`, `QUICKJS_NESTED_STACK_BYTES`) ends deep recursion as `vm:stack_exhausted` at the same point on every engine.
- **Watchdog:** only local reads (`local: true`, such as UI `query()` and `describe()`) get a wall-clock watchdog (`OperationalTimeoutError`) and pooled runtimes. Consensus calls (reduce, authorizeLogTarget, authorize, verify, admit, assumption queries) are bounded by fuel alone and run in a fresh runtime.

## `WasmSandbox` (`wasm-sandbox.ts`)

Runs standalone `runtime: 'wasm-pure'` reducers (`chronolog-wasm/v1` ABI) and `chronolog:wasm` `invoke` / `invokeJson` calls. Each module is rewritten once per CAS hash before compilation:

- injected fuel metering at every function entry, loop header and branch join, plus dynamic charges for bulk memory ops;
- a call-depth cap (`WASM_MAX_CALL_DEPTH = 1024`, `vm:stack_exhausted`);
- exactly one memory at most, which must declare a maximum no larger than genesis `maxMemoryBytes` (`vm:limit`);
- NaN canonicalization after every float op whose NaN payload is platform-dependent;
- rejection of SIMD, threads/atomics, shared or 64-bit memory, multi-memory, exceptions, tail calls, GC and start functions (`vm:module_rejected`). Imports are limited to `chronolog.{sha256, cas_put, cas_get}`.

## Derivations and attestations (`derivation.ts`, `wasi-cas-runner.ts`)

`evaluateDerivation()`, `verifyDerivationOutput()`, `createBytesStoreDerivationMemo()`, `createWasiCasRunner()`, and Ed25519 `chronolog-attestation/v1` helpers (`signBuildAttestation`, `verifyBuildAttestation`, `signAuditAttestation`, `verifyAuditAttestation`).

`createReplayCheckpoint()` compiles a state derivation with profile `chronolog-replay-v1`: exact signed history, genesis, admission context, and declared CAS dependencies produce a committed materialized cache. `evaluateDerivation()` re-executes it through the shared derivation API, and `readReplayCheckpoint()` loads its output. Private state replay inputs/outputs remain in private CAS; control replay contains public operations only. Build and checkpoint attestations share the protocol's computation envelope while retaining their distinct `$builders` and `$admission` trust policies. See [Branching and merging](../../docs/BRANCHING.md#a-checkpoint-is-a-replay-derivation).

## Standard modules (`@chronolog/materializer/std-modules`)

`STANDARD_MODULE_SOURCES`, `STANDARD_MODULE_IMPORTS`, `STANDARD_MODULE_BUILTINS`, `seedStandardModules()` and `seedStandardPackages()` cover the 24 modules: `chronolog/{admission, branches, seals, reducer, groups, keybox, publications, mounts, builders, registry, sql, rls, sqlite-helpers, guards, quotas, queue, votes, schema, audit, crdt, text, ledger, workflow, fs}`. See the [root README](../../README.md#standard-modules) for what each provides.
