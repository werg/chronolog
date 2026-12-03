# Chronolog Verification Architecture

Verification in Chronolog uses the same core model as builds, publications, and replay checkpoints ([Derivations](DERIVATIONS.md)): **a verification check is a deterministic `chronolog-drv/v2` derivation** producing a canonical `chronolog-verify-result/v1` CAS node, vouched for by a `chronolog-attestation/v1` claim (`kind: 'verify'`), challengeable in `$builders`, and ratchetable through `$seals.specs`.

**Core principle:** everyday applications (such as an agentic shopping list or note app) incur zero workflow ceremony beyond extra compute that holds human and AI-authored reducers to a higher bar, while high-assurance logs can monotonically tighten all the way to constitutional, admin-binding, proof-carrying enforcement.

---

## 1. Ergonomic Progression

| Tier | Default DX | On-Log Gate | On Refuted Claim |
|---|---|---|---|
| **Tier 0: Everyday Default** | `packReducers()` automatically runs deterministic `chronolog-prop-qjs` (`quickjs-inline`) checks on reducer bundles (opt out with `verify: false`) and emits unsigned `verifyDrvRef` + `verifyResultRef` in `chronolog.lock.json`. Devices sign `kind: 'verify'` claims at deploy time (`session.signVerificationClaim`). | Advisory (`$builders` records claims; `sample`/`full` clients re-derive off the fast path). | **`advisory`**: surfaces `session.status.refutedBindings`; admins decide whether to replace, quarantine, or override. |
| **Tier 1: Governed Spec Seals** | Seal a property suite (`prop-suite`) or TLA+ model (`tla-check` / `tla-prove`) in `$seals.specs` (`governance: 'builders'`, `onRefuted: 'advisory'`). | Immediate in-loop `$reducers` / `$seals` gate binds effective reducer identity (`closedImports: true` avoids freezing unrelated `$reducers.imports`). | **`advisory`** by default (admins decide), or tightened to **`freeze`**. |
| **Tier 2: Paranoid / Constitutional** | Tighten `$seals.specs` monotonically to `governance: 'sealed'` (immutable `engineRef` + pinned `verifierKeys` + `threshold`), `onRefuted: 'freeze'`, `requireVerifiable: true`, and/or enable `$admission.mode = 'paranoid'`. Optional `lean-cert` proof-carrying reducers (`nanoda.wasm`). | Constitutional: binds *even compromised administrators*. No unilateral `fault` swap; no weakening. | **`freeze`** (also automatically enforced while `$admission.mode === 'paranoid'`): `TopicKernel` rejects writes to the topic (`verification_refuted`) until replaced or overturned. |

---

## 2. Canonical CAS Formats & Verdict Semantics

Defined in `@chronolog/records` (`verification-objects.ts`):

- **`chronolog-verify-engine/v1`**: Pinned verifier descriptor (`tool`, `version`, `protocol`, `files` SHA-256 map), mirroring `chronolog-builder/v1`.
- **`chronolog-verify-result/v1`**: Canonical JSON node (zero wall-clock times or host paths) carrying `engineRef`, `kind`, 4-valued `verdict` (`'proved' | 'passed-bounded' | 'refuted' | 'inconclusive'`), `bindingIdentity`, `targetRef`, `specRef`, `scope`, `obligations`, and `counterexampleRef`.
  - **Salted private-input privacy:** When `targetRef` or `specRef` is a `salted:sha256-<hex>` commitment (`chronolog/drv-salt/v1`), `counterexampleRef` is forced to `null` in public CAS so blind hosts never learn private bytes or traces.
  - **Per-evidence acceptance:** `prop-suite` emits `'passed-bounded'`; `tla-check` / `tla-prove` / `lean-cert` emit `'proved'` only on complete exploration/proof (budget exhaustion or unsupported obligations emit `'inconclusive'`); `tla-trace` is strictly diagnostic and rejected by `$seals.specs` (`seal_trace_not_eligible`).
- **`chronolog-trace/v1`**: Canonical action/state trace format emitted by `TraceRecorder` for closed-loop TLA+ trace validation.
- **`chronolog-proof-cert/v1`**: Binds `{ translatorRef, srcRef, exportName, contractHash, bodyLeanRef, leanExportRef, axioms, theorems }`, tying Stage A's body-stripped contract hash AND full body-derived Lean module of `exportName` to Stage B's kernel-checked `lean4export`.

---

## 3. Control-Plane Rules (`$seals.specs`, `$builders`, `TopicKernel`)

- **Public partition invariant:** Only public `$seals.specs` entries gate public `$reducers` transitions (blind hosts and full replicas reach identical decisions). Encrypted `chronolog.seals.<group>` (`privateSeals`) remains strictly for private path seals inside its key group.
- **Immediate in-loop enforcement:** `TopicKernel` validates `$seals.specs` immediately when a `$reducers` or `$seals` update executes inside the update loop (including any mutation or removal of `binding.verifications` even when `module` stays unchanged), cryptographically verifies `prop-suite` harness packages (`dependencies.__engine__`, `__target__`, `__suite__`, pinned `chronolog/*` std deps, canonical harness entry source, `drv.inputs`, and `drv.params.{engineRef,publicTargetRef,publicSpecRef,exportName,config}`), checks monotonic `seal.scope` (`seal:spec_scope_unmet`, `seal_cannot_weaken`), and rejects any `(drvRef, outputRef)` already refuted in `$builders` regardless of which verifier re-submits it (`seal:spec_claim_refuted`).
- **Single canonical control-topic schemas & pure sync kernel core:** `@chronolog/protocol` provides shared `seals-schema.ts` and `builders-schema.ts` validators; `@chronolog/materializer` provides `kernel-core.ts` (`stepOperationCore`, `computeFrozenTopicsPure`, `KernelTraceEvent`) and `reduceMonotonicSealsCore` (proved 1-to-1 equivalent to QuickJS `chronolog/seals` via `fast-check`).
- **Effective binding identity & closed-imports isolation:** Uses `effectiveBindingIdentity()` in `@chronolog/materializer` (full `reducerBindingTag()` by default, or closed `{ module, export, config, runtime, closedImports: true }` when `closedImports: true` forbids fallback to ambient `$reducers.imports` inside `QuickJsSandbox` — included in VM image cache keys, phase-1 fuel keys, nested query memo keys, and nested `ctx.query()` bindings). For `lean-cert`, also verifies `binding.derivation` (`verifiable: true` build derivation) links `srcRef` to the deployed `moduleRef` and `exportName`, and pins `result.specRef` to the immutable contract descriptor (`contractRef`, with per-revision `certRef` recorded in `scope.certRef`) so contract-preserving source upgrades satisfy existing seals.
- **Pure-state refutation, reopen safety & eviction pinning:** Refutation status is derived purely from `$builders.challenges` (`claim-refuted`, `both-refuted`, AND `open` challenges reopened from a refuted prior round so writes stay frozen until overturned). `$builders` eviction never drops a settled refutation covering an active `$reducers.topics[*].verifications` entry. In `governance: 'sealed'`, only the seal's pinned `verifierKeys` (meeting `seal.threshold`) or an in-consensus proof can trigger OR overturn a freeze; mutable `$builders` quorum reversals cannot clear a pinned-verifier freeze, and `fault` requires matching `seal.engineRef` (`fault_engine_mismatch`).
- **Tightened `fault`:** Administrators cannot declare `fault` with an empty `challenges: []` list against an `engineRef` pinned by any `$seals.specs` entry (`fault_requires_challenges_for_sealed_engine`), nor fault a `governance: 'sealed'` challenge with an unrelated `fn` hash (`fault_engine_mismatch`).
- **Persisted snapshot rejections & non-interfering live TLA+ trace sinks:** `SessionSnapshots` persists disproved bundle digests durably in `BytesStore` (`rejected-snapshots`) so forged bundles are never re-adopted after cold reopen, mirrors its pure `SnapshotFsmState` (`@chronolog/peer-session`) 1-to-1 with `SnapshotTrust.tla`, and exposes opt-in post-commit `try/catch`-isolated trace sinks (`onSnapshotTrace`, `onKernelTrace`, `onKeyGroupTrace`) validated directly against `SnapshotTrust.tla`, `BuildersAndSpecSeals.tla`, and `KeyGroupsAndRewrap.tla` via `tla-ts`.
- **Fuel-metered `wasi-cas-v1`:** `createWasiCasRunner()` pipes dynamic WASI binaries through `instrumentWasmModule(..., { allowWasiImports: true })` (deterministic fuel & call-depth traps: `WASI_FUEL_EXHAUSTED`), enforces `maxMemoryBytes`, implements deterministic `fd_filestat_get`, requires static `precompiledModules` (for Cloudflare Workers `workerd`) to be pre-instrumented via `compileInstrumentedWasiModule()` (`WASI_UNINSTRUMENTED_PRECOMPILED_MODULE`), and skips CAS/fs binary fetches when a static precompiled module is supplied.

---

## 4. Shared Tooling (`@chronolog/verify`) & Chronolog's Internal 4-Layer Suite

`@chronolog/verify` shares the same verification engines between Chronolog's own repository and downstream applications:

1. **Layer 1 — TLA+ Protocol Models (`specs/tla/`, checked via bounded `tla-ts` in `pnpm test`):**
   - `SnapshotTrust.tla`, `StrictReplayAncestry.tla`, `PrivateProjectionCoverage.tla`, `PartitionParity.tla`, `KeyGroupsAndRewrap.tla`, `BranchingAndInclusion.tla`, `BuildersAndSpecSeals.tla`, `UpgradeGovernance.tla`.
   - `createTlaTsDerivationRunner()` parses the checked `.cfg` (`INVARIANT`/`PROPERTY`) so any declared obligation not checked by the `.cfg` (or disabled by `livenessCheck: 'off'`) is reported `'inconclusive'` (never `'proved'`).
2. **Layer 2 — Off-Log Cryptographic Protocol Models (`specs/crypto/`, run via `pnpm verify:crypto`):**
   - Tamarin models (`key_chain_and_groups.spthy`, `treekem_epochs.spthy`, `branch_scope_isolation.spthy`) and ProVerif models (`anonymous_envelopes.pv`, `key_exposure.pv`). The runner checks proof outcomes, not just process exit codes. Key-chain and branch models use distinct device roles, bind history claims to the actual predecessor key, and include reachable compromise/decryption lemmas to guard against vacuous secrecy. These are symbolic abstractions, not proofs of the complete implementation.
3. **Layer 3 — Implementation Equivalence, Security Islands & Byzantine DST (`@chronolog/verify/reducer`, `@chronolog/verify/dst`):**
   - `observation-coverage.test.ts` checks reordered and duplicate evidence, source-wide revocation knowledge, and contradictory equal-coverage results. The private projection model learns coverage from verified evidence even for a false predicate; a mutation test requires the checker to refute forgetting that coverage. Key-exposure mutation checks bind Ed25519, X25519 and X-Wing recipient keys.
   - `replay-ancestry.test.ts` checks strict multi-step replay against complete replay over generated signed histories, then attempts to launder forged asserted prefixes through compatibility replay and a populated derivation memo.
   - Stateful & differential `fast-check` suites across `LiveExecutionPartition`, `KeyedMap`, `json-tree`, `vm-json-bridge` (lazy Proxy views + `Object.getOwnPropertyDescriptor` vs deep-frozen clones), `sqlite-cas` + `chronolog/rls` (`validateExpr` injection fuzzing, user-mode authorizer isolation, Merkle-paged VFS equivalence), Key-Tagged TreeKEM (X25519 + hybrid PQ X-Wing), `replay-steps` adversarial prover/challenger (including interior `omitted`-op chunk mutations), `signals` + `$admission` end-to-end rule grammar, `maxOpsPerEpoch` canonical budget exhaustion, deep nested `historyInclusion` (frozen `ctx.can`, atomic rollback, cross-mechanism applied-effect deduplication, private `contentScopes`/`sealedKeyScopes` isolation), corrupt CAS mirrors, `fact-packs` eviction + late backdated ops, `stepOperationCore`, `reduceMonotonicSealsCore`, and `SnapshotFsmState`.
   - Reusable discrete-event `DstCluster` (virtual clock skew, partitionable/lossy/reordering network, sudden crash & cold store reopen, blind-host parity, Byzantine removed-admin forged snapshots, mid-replay CAS GC with late backdated ops, offline epoch rotation + reconnect rewrap) with closed-loop TLA+ trace validation.
4. **Layer 4 — Real Dependent-Type Lean 4 WASI Kernel (`@chronolog/verify/lean`, `specs/lean/`):**
   - Unbounded Lean 4 core theorems (`specs/lean/ChronologCore.lean`, 16 theorems verified zero-`sorry` under Lean 4 v4.36.0) exported to `specs/lean/chronolog-core.export` (417 declarations, Lean export 3.1.0), plus reducer proof fixtures (`specs/lean/LedgerProofV1.lean` / `LedgerProofV2.lean` → `ledger-v1.export` / `ledger-v2.export`).
   - Real upstream Rust `nanoda_lib` v0.4.33 dependent-type Lean 4 kernel compiled to `wasm32-wasip1` (`specs/lean/wasi-checker/` → `packages/verify/wasm/nanoda-lean4.wasm`, SHA-256 pinned in `NANODA_VERIFIER_DESCRIPTOR.files`) and executed by `verifyLeanCertificate()` / `createLeanCertDerivationRunner()` inside fuel-metered `wasi-cas-v1` (both dynamic and zero-`fs` static precompiled `WebAssembly.Module` paths).
   - For reducer `lean-cert` proofs, `nanoda-lean4.wasm` checks both theorem namespace (`Chronolog.Verified.<exportName>.*`) and `BIND_CONST` string definitions (`Chronolog.Verified.<exportName>.contractHash` and `bodyHash`) inside the type-checked export. Note on scope: Stage A currently checks `//@` contract + normalized body hash linkage to the Lean export rather than performing a verified TypeScript-to-Lean AST translation; semantic equivalence between JS body and Lean model remains under reviewer/quorum audit unless a future verified translator is pinned as `translatorRef`.

### Verification Commands

```sh
pnpm test                             # Runs Layer 1 TLA+ specs, fast-check equivalence, islands, DST, and on-log seal suites
pnpm test:verify-determinism --require-browser # Cross-host (Node x2 + Chromium) byte-identical hash check for quickjs-inline + bounded tla-ts
pnpm verify:lean                      # Machine-checks all unbounded theorems in specs/lean/ChronologCore.lean (Lean 4)
pnpm verify:crypto                    # Reports explicit skips for missing native tools
pnpm verify:crypto --require-tools    # Requires all native proofs; counterexamples/inconclusive results fail
```

The package/browser workflow installs Chromium and runs the required-browser determinism gate. A missing browser fails that gate; the optional local invocation without `--require-browser` reports an explicit skip. Shared-store isolation and ownership checks exercise generated private DAGs, independent log grants, interrupted publication, and competing garbage collection. Peer-round verification delays fact export and background materialization to check that completion cannot overtake required processing. Key-publication checks collect during generated rotations, admissions, and removals, including tree and bucketed flat grants. Read-lane checks suspend replay while queries and multi-topic descriptions capture one committed revision, advance the state, and collect old graphs only after every captured reader releases them.
