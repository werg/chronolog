# Chronolog Verification Architecture

Verification in Chronolog uses the same core model as builds, publications, and replay checkpoints ([Derivations](DERIVATIONS.md)): **a verification check is a deterministic `chronolog-drv/v2` derivation** producing a canonical `chronolog-verify-result/v1` CAS node, vouched for by a `chronolog-attestation/v1` claim (`kind: 'verify'`), challengeable in `$builders`, and ratchetable through `$seals.specs`.

**Core principle:** everyday applications (such as an agentic shopping list or note app) incur zero workflow ceremony beyond extra compute that holds human and AI-authored reducers to a higher bar, while high-assurance logs can monotonically tighten all the way to constitutional, admin-binding, proof-carrying enforcement.

---

## 1. Ergonomic Progression

| Tier | Default DX | On-Log Gate | On Refuted Claim |
|---|---|---|---|
| **Tier 0: Everyday Default** | `packReducers({ verify: true })` runs deterministic `chronolog-prop-qjs` (`quickjs-inline`) checks and emits unsigned `verifyDrvRef` + `verifyResultRef` in `chronolog.lock.json`. Devices sign `kind: 'verify'` claims at deploy time (`session.signVerificationClaim`). | Advisory (`$builders` records claims; `sample`/`full` clients re-derive off the fast path). | **`advisory`**: surfaces `session.status.refutedBindings`; admins decide whether to replace, quarantine, or override. |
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
- **Immediate in-loop enforcement:** `TopicKernel` validates `$seals.specs` immediately when a `$reducers` or `$seals` update executes inside the update loop, preventing speculative execution of unverified bindings in multi-update operations and enforcing seals when first installed or tightened.
- **Effective binding identity:** Uses `effectiveBindingIdentity()` in `@chronolog/materializer` (full `reducerBindingTag()` by default, or closed `{ module, export, config, runtime, closedImports: true }` when `closedImports: true` forbids fallback to ambient `$reducers.imports` inside `QuickJsSandbox`). For `lean-cert`, also verifies `binding.derivation` (`verifiable: true` build derivation) links `srcRef` to the deployed `moduleRef` and `exportName`.
- **Pure-state refutation & unfreezing:** Refutation status is derived purely from current `$builders.challenges` (`claim-refuted` or `both-refuted`). Overturning a verdict via `reopen` or pardoning it via `fault` automatically clears `refutedBindings` and unfreezes the topic. In `governance: 'sealed'`, only the seal's pinned `verifierKeys` (or an in-consensus proof) can trigger a freeze.
- **Tightened `fault`:** Administrators cannot declare `fault` with an empty `challenges: []` list against an `engineRef` pinned by any `$seals.specs` entry (`fault_requires_challenges_for_sealed_engine`).

---

## 4. Shared Tooling (`@chronolog/verify`) & Chronolog's Internal 4-Layer Suite

`@chronolog/verify` shares the same verification engines between Chronolog's own repository and downstream applications:

1. **Layer 1 — TLA+ Protocol Models (`specs/tla/`, checked via bounded `tla-ts` in `pnpm test`):**
   - `SnapshotTrust.tla`, `PartitionParity.tla`, `KeyGroupsAndRewrap.tla`, `BranchingAndInclusion.tla`, `BuildersAndSpecSeals.tla`.
2. **Layer 2 — Off-Log Cryptographic Protocol Models (`specs/crypto/`, run via `pnpm verify:crypto`):**
   - Tamarin models (`key_chain_and_groups.spthy`, `treekem_epochs.spthy`, `branch_scope_isolation.spthy`) and ProVerif observational-equivalence model (`anonymous_envelopes.pv`).
3. **Layer 3 — Implementation Equivalence & Byzantine DST (`@chronolog/verify/reducer`, `@chronolog/verify/dst`):**
   - Stateful `fast-check` equivalence models (`LiveExecutionPartition`, `KeyedMap`, `json-tree`, pure reducers).
   - Reusable discrete-event `DstCluster` (virtual clock skew, partitionable/lossy/reordering network, sudden crash & cold store reopen, blind-host parity) with closed-loop TLA+ trace validation.
4. **Layer 4 — Pure-Core Code Proofs (`@chronolog/verify/lean`, `specs/lean/`):**
   - LemmaScript `//@` contract pilot on pure deterministic cores (`std/seals.ts`, `fuel-policy.ts`, `std/keyed-map.ts`) + unbounded Lean 4 core theorems (`specs/lean/ChronologCore.lean`), backed by Stage A (`contractHash` + `bodyLeanRef`) and Stage B (`nanoda.wasm` / static precompiled `WebAssembly.Module` via `workerd-plugin.ts`).

### Verification Commands

```sh
pnpm test                             # Runs Layer 1 TLA+ specs, fast-check equivalence, DST, and on-log seal suites
pnpm test:verify-determinism          # Cross-process byte-identical hash check for quickjs-inline + bounded tla-ts
pnpm verify:crypto                    # Runs Tamarin Prover & ProVerif crypto models when installed
```
