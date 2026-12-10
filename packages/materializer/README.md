# `@chronolog/materializer`

The deterministic Chronolog kernel: `TopicKernel`, the QuickJS-NG and pure-WASM sandboxes, the derivation evaluator, and the pinned standard module library. Peers, browser Workers, candidate verifiers and native protocol hosts share this executor. See [pinned interpretation and complete revisions](../../docs/INTERPRETATION.md).

## `TopicKernel` (`kernel.ts`)

- **Interpretation and replay:** a pinned program selects exact facts and derives immutable context. The chronological default uses `(authorTimestampMs, author, opId)`; custom public interpreters execute in the same deterministic sandbox. `materialize`, simulation, historical queries, cache verification and prepared candidates all use the shared kernel. A changed context reexecutes affected computation, and retained roots include every required original and code dependency.
- **Partitioned roots:** each partition root commits its topic hashes and explicit execution-state root (`public`, `default`, and each key group), and those combine into the log's `stateRoot` (`chronolog/state/v4`). The execution state holds receipt, idempotency, effect-coverage, revision, author-head and epoch-counter maps. History digests remain separate audit commitments (`chronolog/history/v2`). `partitionRoots()` exposes both; a blind host and a full replica agree on `public`.
- **Control partition and key groups:** on private logs, `public` ops may touch only `$*` topics, and encrypted ops only application topics. Each application topic belongs to one key group (`$reducers.topics[t].group`, immutable on private logs: `reducers:group_binding_immutable`). An encrypted op must use its topics' group (`group:mismatch`), may read only `$*` topics plus its own group (`group:foreign_assumption`), and is limited by the group's `maxOpsPerEpoch` (`epoch_op_budget_exhausted`).
- **Log targeting:** `$admission.authorizeLogTarget(state, tx, ctx)` runs for every operation, including admission-only changes. `tx.logId` is the signed target and `ctx.logId` the destination. Missing hooks preserve exact-log matching. Standard rules and `$forks` status admit explicit foreign sources without granting author roles. Verified imports expose `tx.importedFrom`; their original operation hashes deduplicate accepted imports. See [Forking and merging](../../docs/FORKS.md).
- **`$admission`:** `authorize(state, tx, ctx)` gates operations that update non-admission topics fail-closed before their reducers run (a topic reducer can only tighten it); `verify(before, after, tx, ctx)` checks cross-topic post-conditions; `admit(state, { logId, ops, evidence, pinnedFrontier }, ctx)` decides history admission (`createAdmissionEvaluator()`); `signalPolicy(author, atMs?)` resolves the first-match signal rules that apply to one author (roles, scopes, `agent`, keys). The attested policy changes field by field (`setMode`, `setOwnerGrant`, `setAgentGrant`, `pinHostKey`, `setPasses`, `addAccount`/`removeAccount`, `createInvite`/`revokeInvite`), attestation-backed admissions grant exactly the policy's role for the attested subject, host passes (`grant: 'pass'` records under `passes`) let public-log authors act as writers without membership ([host passes](../../docs/CRDT_CONTRACT.md#attested-policy-roles-and-invites); the kernel rejects attestations on private logs), and invite caps (`maxUses`) are counted in canonical order; see the [CRDT contract](../../docs/CRDT_CONTRACT.md#attested-policy-roles-and-invites).
- **`$seals`:** checked before every commit. A sealed reducer pins the topic's binding tag, which covers the module reference, export, config, runtime, and the full import map, so sealing any reducer freezes the import map (`seal:reducer_locked`). Path seals reject changes to `frozen` paths (`seal:path_frozen`) and non-appending changes to `append-only` paths (`seal:path_append_only`); seals can never be weakened (`seal:cannot_weaken`). On private logs, public `$seals.paths` may name only `$*` topics (`seal:private_path_public`); application paths are sealed in the encrypted `chronolog.seals.<group>` topic and enforced inside that group's partition (`seal:private_path_foreign_group` otherwise).
- **Replay:** passes run one at a time per kernel and yield to the event loop every ~20 ms (nothing commits until a pass ends, so yielding never changes an outcome). Kernels of one replica can share a `publicEvaluations` store (`createPublicEvaluationStore()`): on a private log a public op's evaluation depends only on the public partition, so it runs in QuickJS once per pre-state. Pure nested queries (`ctx.can`) are memoized with their exact fuel.
- **Also:** `simulate(op)` (zero side effects), `query`, `describe`, `snapshot`, `bootstrapFromCheckpoint`, `exportMaterializedCache` / `restoreMaterializedCache`, and the committed `executionState` roots.

`executionHandle()` delegates to the canonical `commandRequestKey`: signed log, application owner,
immutable privacy scope, author and command ID. The scope is `public` or `encrypted/<group>`; key
epochs and signed attempts do not create a new logical request. The execution ledger stores the
original request key with each receipt so partition projections cannot change its namespace.
Equivalent retries reuse their receipt, while conflicting semantic inputs reject. Effects derive
from that exact key plus a declared slot and generation. Receipt reads retain their CAS partition
checks, missing-dependency behavior and deterministic read charges.

## `QuickJsSandbox` (`quickjs-sandbox.ts`)

- Deep-frozen inputs and `ctx` with `ctx.logId`, `ctx.topic()`, `ctx.query()`, `ctx.can(capability[, actor])` (for example `ctx.can('writer')` or `ctx.can('scope:billing')`), `ctx.reject()`, `ctx.effectId(slot, generation = 0)`, immutable `ctx.views`, `ctx.mount()`, `ctx.mountQuery()`, `ctx.opOutcome()`, `ctx.topicLastOpId()`, `ctx.authorLastOpId()`, `ctx.config`. `Date`, `Math.random` and `Intl` are removed.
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

## Derivations and attestations (`derivation.ts`, `wasi-cas-runner.ts`, `wasi-process-runner.ts`)

`evaluateDerivation()`, `verifyDerivationOutput()`, `createBytesStoreDerivationMemo()`, `createWasiCasRunner()`, `createWasiProcessRunner()`, salted private inputs (`derivationInputs`, `openSaltedDerivationInput`), and `ClaimVerifier` (independent recomputation of `chronolog-attestation/v1` claims from `@chronolog/protocol`'s `signClaim` / `verifyClaim`). Execution adapters register by profile and pinned function in `runners[profile][fn]`; a wildcard stays inside its profile. See [Derivations, claims, challenges and sanctions](../../docs/DERIVATIONS.md).

`wasi-proc-v2` derivations bind a command's Wasm bytes, explicit argv/environment, input files/stdin/page roots, logical time, RNG intent and limits. The canonical runner returns streams, final files, committed page roots, exit code and usage in one linked CAS result. It isolates failed guest writes, bounds input hydration, and reuses only a bounded private compilation cache. `putWasiProcessDescriptor()` grants that same execution to a reducer through `chronolog:derive`, so the reducer can commit the result in its ordinary atomic transition. The shared derivation table preserves claim verification and effect boundaries. See [Deterministic WASI processes](../../docs/WASI_PROCESSES.md).

### Experimental Linux steps in public page-log reducers

`putWasmLinuxStepDescriptor(cas, { format: WASM_LINUX_STEP_DESCRIPTOR_FORMAT, profile: WASM_LINUX_STEP_PROFILE, program, maxMemoryBytes, maxFuel })` stores a descriptor linking the pinned machine definition. The limit is 224 MiB of guest memory and continuation stacks (in 64 KiB pages) and 1,000,000,000 fuel per transition. The application supplies a local deterministic adapter for this exact descriptor. It must check the machine definition, validate the predecessor and enforce both limits before publishing a complete successor.

Grant the descriptor in the topic binding's `config.derive.descriptors` and pass `derive: { policy: { mode: 'execute' }, linuxStepRunners: { [descriptor]: runner } }` when opening each `LogApplicationSession`. The reducer calls `derive({ fn: descriptor, inputs: { state: previousStateRef } })` and receives `{ derivationRef, resultRef }`. The runner receives the descriptor as `drv.fn`, a single public `state` input and empty parameters. The result reference names the next state. Keep the initial state in the binding or fact and each subsequent state in the reducer's own state. The adapter verifies one transition; the log establishes the accepted sequence of predecessors.

An unsupported request shape returns `{ rejected: 'linux:invalid_input' }`. Missing content, an absent exact runner, or an unavailable local executor interrupts the fold. This experimental profile has no built-in runner, wildcard registration, or trust/claims-only execution path.

### Replay checkpoints

`createReplayCheckpoint()` compiles a state derivation with profile `chronolog-replay-v1`: exact signed history, genesis, admission context, and declared CAS dependencies produce a committed materialized cache. `evaluateDerivation()` re-executes it through the shared derivation API, and `readReplayCheckpoint()` loads its output. Private state replay inputs/outputs remain in private CAS; control replay contains public operations only. Signatures authenticate provenance and history-inclusion decisions; they never establish the correctness of a computed output. See [Forking and merging](../../docs/FORKS.md#a-checkpoint-is-a-replay-derivation).

A compiler may resume with `base: { computation }`. Both compilation and evaluation independently replay its complete ancestry from signed original operations. No state-only base, caller trust declaration, builder signature or persisted memo can replace that computation. Changed admission decisions and late earlier operations fall back to complete replay when the original history is available; missing history leaves verification unavailable. Fork origins remain unsupported as independent replay ancestry until source-computation verification is implemented.

Replay ancestry is bounded to 64 recursive levels. An evaluator does not accept a signer-authorized boundary to bypass that limit. Checkpoint coverage and operation metadata remain O(history count), and cold verification retains and replays original signed bodies. Process-local opaque kernel frontier receipts allow safe reuse of locally computed state; serialized caches are checked against original facts. Generic derivation memos are storage hints: only outputs independently produced in the same process and execution context may be reused.

`TopicKernel.evaluateTransition()` and replay step proofs check a conditional transition from a supplied pre-state. They do not authenticate that pre-state as log truth, and cannot produce a verified frontier receipt or install live state. This preserves bounded step checks without a state-trust bootstrap path.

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

`STANDARD_MODULE_SOURCES`, `STANDARD_MODULE_IMPORTS`, `STANDARD_MODULE_BUILTINS`,
`seedStandardModules()` and `seedStandardPackages()` expose pinned application, control and
interpretation modules. Application exports use named commands/queries and the shared executable
schema validator; explicit `*Component` exports provide reusable internal logic. See the
[standard module catalog](../../docs/ARCHITECTURE.md#standard-modules) for the complete list.


Bounded replay step proofs currently require a source without `$admission` state or binding and refuse `$admission`/`$reducers` mutations. An empty evidence list alone does not establish open history admission; custom admission needs an exact policy-state witness before this proof profile can support it. Full independent replay still supports history-admission policies.
