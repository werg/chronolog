# Chronolog Verification Architecture

Verification in Chronolog uses the same core model as builds, publications, and replay checkpoints ([Derivations](DERIVATIONS.md)): **a verification check is a deterministic `chronolog-drv/v2` derivation** producing a canonical `chronolog-verify-result/v1` CAS node, vouched for by a `chronolog-attestation/v1` claim (`kind: 'verify'`), challengeable in `$builders`, and ratchetable through `$seals.specs`.

**Core principle:** everyday applications (such as an agentic shopping list or note app) incur zero workflow ceremony beyond extra compute that holds human and AI-authored reducers to a higher bar, while high-assurance logs can monotonically tighten all the way to constitutional, admin-binding, proof-carrying enforcement.

---

## 1. Ergonomic Progression

| Tier | Default DX | On-Log Gate | On Refuted Claim |
|---|---|---|---|
| **Tier 0: Everyday Default** | `packReducers()` automatically runs deterministic `chronolog-prop-qjs` (`quickjs-inline`) checks on reducer bundles (opt out with `verify: false`) and emits unsigned `verifyDrvRef` + `verifyResultRef` in `chronolog.lock.json`. Devices sign `kind: 'verify'` claims at deploy time (`session.signVerificationClaim`). | Advisory (`$builders` records claims; clients independently re-derive off the fast path). | **`advisory`**: surfaces `session.status.refutedBindings`; admins decide whether to replace, quarantine, or override. |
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
- **Single canonical control-topic schemas & pure sync kernel core:** `@chronolog/protocol` provides shared `seals-schema.ts` and `builders-schema.ts` validators; `@chronolog/materializer` provides `reference-model.ts` (`stepReferenceOperation`, `computeFrozenTopicsPure`, `KernelTraceEvent`) and `reduceMonotonicSealsCore` (proved 1-to-1 equivalent to QuickJS `chronolog/seals` via `fast-check`).
- **Effective binding identity & closed-imports isolation:** Uses `effectiveBindingIdentity()` in `@chronolog/materializer` (full `reducerBindingTag()` by default, or closed `{ module, export, config, runtime, closedImports: true }` when `closedImports: true` forbids fallback to ambient `$reducers.imports` inside `QuickJsSandbox` — included in VM image cache keys, nested query memo keys, and nested `ctx.query()` bindings). For `lean-cert`, also verifies `binding.derivation` (`verifiable: true` build derivation) links `srcRef` to the deployed `moduleRef` and `exportName`, and pins `result.specRef` to the immutable contract descriptor (`contractRef`, with per-revision `certRef` recorded in `scope.certRef`) so contract-preserving source upgrades satisfy existing seals.
- **Pure-state refutation, reopen safety & eviction pinning:** Refutation status is derived purely from `$builders.challenges` (`claim-refuted`, `both-refuted`, AND `open` challenges reopened from a refuted prior round so writes stay frozen until overturned). `$builders` eviction never drops a settled refutation covering an active `$reducers.topics[*].verifications` entry. In `governance: 'sealed'`, only the seal's pinned `verifierKeys` (meeting `seal.threshold`) or an in-consensus proof can trigger OR overturn a freeze; mutable `$builders` quorum reversals cannot clear a pinned-verifier freeze, and `fault` requires matching `seal.engineRef` (`fault_engine_mismatch`).
- **Tightened `fault`:** Administrators cannot declare `fault` with an empty `challenges: []` list against an `engineRef` pinned by any `$seals.specs` entry (`fault_requires_challenges_for_sealed_engine`), nor fault a `governance: 'sealed'` challenge with an unrelated `fn` hash (`fault_engine_mismatch`).
- **Persisted snapshot rejections & non-interfering live TLA+ trace sinks:** `SessionSnapshots` persists disproved bundle digests durably in `BytesStore` (`rejected-snapshots`) so forged bundles are never re-adopted after cold reopen, mirrors its pure `SnapshotFsmState` (`@chronolog/peer-session`) 1-to-1 with `SnapshotTrust.tla`, and exposes opt-in post-commit `try/catch`-isolated trace sinks (`onSnapshotTrace`, `onKernelTrace`, `onKeyGroupTrace`) validated directly against `SnapshotTrust.tla`, `BuildersAndSpecSeals.tla`, and `KeyGroupsAndRewrap.tla` via `tla-ts`.
- **Fuel-metered `wasi-cas-v1`:** `createWasiCasRunner()` pipes dynamic WASI binaries through `instrumentWasmModule(..., { allowWasiImports: true })` (deterministic fuel & call-depth traps: `WASI_FUEL_EXHAUSTED`), clamps module memory to `maxMemoryBytes` at instrumentation, implements deterministic `fd_filestat_get`, requires static `precompiledModules` (for Cloudflare Workers `workerd`) to be pre-instrumented via `compileInstrumentedWasiModule(bytes, { maxMemoryBytes })` (`WASI_UNINSTRUMENTED_PRECOMPILED_MODULE`), and skips CAS/fs binary fetches when a static precompiled module is supplied.

---

## 4. Shared Tooling (`@chronolog/verify`) & Chronolog's Internal 4-Layer Suite

`@chronolog/verify` shares the same verification engines between Chronolog's own repository and downstream applications:

1. **Layer 1 — TLA+ Protocol Models (`specs/tla/`, checked via bounded `tla-ts` in `pnpm test`):**
   - The [mutation registry](../packages/verify/src/tla-specs.test.ts) must match every [model and configuration](../specs/tla) in both directions. Each model must reach its state floor and prove its configured obligations. Each deliberate mutation must produce a trace for the named violation. Empty state spaces, checks with no active obligations and skipped constant invariants are inconclusive.
   - [PageLogCheckpoint](../specs/tla/PageLogCheckpoint.tla) checks signer eligibility at the linked authority height, the chain and content checks, explicit trust-off replay and tail-only work on boot and reopen. It assumes that eligible signers honestly computed the checkpoint. [Page-log checkpoint tests](../packages/peer-session/src/log-checkpoint.test.ts) measure actual work.
   - Trace validation respects strict and stuttering modes. With a salted trace it reads the opened trace privately and includes only the commitment in public evidence, omitting the schema, count and private diagnostic.
   - `createTlaTsDerivationRunner()` parses the checked `.cfg` (`INVARIANT`/`PROPERTY`) so any declared obligation not checked by the `.cfg` (or disabled by `livenessCheck: 'off'`) is reported `'inconclusive'` (never `'proved'`).
   - `OwnershipFences.tla` checks both stale-read rejection through A→B→A changes and non-interference from unrelated cache maintenance. Mutations refute value-only guards and guards tied to cache identity. Tendriller checks the corresponding metadata transitions and real admission notifications against DO storage.
   - `ControlMirrorDelivery.tla` checks durable intent, revision-fenced remote writes and revision-bound acknowledgments through arbitrary completion order, duplication, failure and crash (three committed revisions, including an A→B→A value cycle). Mutation checks refute unfenced writes, stale acknowledgments and non-durable intent. Tendriller exercises the corresponding SQL and transaction boundaries against real D1/DO storage; the model is a bounded protocol abstraction, not a proof of its adapter implementation.
   - `QuorumGovernance.tla` models page-log quorum governance (`propose`/`endorse`/`withdraw_proposal`): a gated change applies only when the distinct accounts among its still-eligible endorsers reach the threshold, never after it lapses, never directly while a quorum is set, and no fact leaves fewer approver accounts than the threshold. Mutations refute device counting, stale endorsers, expired endorsements, direct governance and both lockout guards. `NoUnilateralGovernance` refutes admitting a device into the approver set without the quorum (binding a key to an approver account directly, the rule before the fix) and a quorum naming an approver role below `admin`; `datalog-authority.ts` enforces both (`QUORUM_APPROVER_ROLES`, `AUTHORITY_QUORUM_REQUIRED`).
   - `DelegatedRoles.tla` models cross-log delegation (`import` with grants, `delegate`, `revoke_device`): a device holds a delegated role iff the page's current cut lists its account or key, unexpired and fresh at authority time, capped at `maxRole`, and not removed on the page; a delegated cut never moves backwards and only members advance it. Mutations refute older relays, re-pointing a delegated import, revocation losing to the source, uncapped roles, relays without grants, grants that never lapse and non-member relays.
   - `PeerFactDelivery.tla` models page-log facts reaching members over peer links as well as from the service: members hold only facts the notary receipted (a forged entry is refused, `OnlyReceipted`), a private fact reaches only members of its key group (`PrivateOnlyToReaders`), and a member settles only at or below the watermark it pulled from the service, holding every fact it reads below it (`SettledBelowServiceWatermark`, `SettledComplete`, `SettledAgreement`). Mutations refute a peer-delivered fact advancing the watermark, a peer-delivered fact advancing the pull cursor (the next pull would skip facts no peer gave), sending a private fact outside its group and accepting an entry without checking its receipt. Layer 3 (`log-peer-mesh-scale.test.ts`) and the peer-session mesh tests run real sessions over an in-memory WebRTC network.
   - `PageLogFold.tla` models a page-log domain fold on a fault-free replica and on one that may lack the content a fact's program reads or suffer a host fault, then fetch and recover: the faulty replica's committed outcomes are always the deterministic ones (`NoFaultDecides`, `ReplicaAgreement`), its fold is a prefix that stops before the fact it waits on (`PrefixFold`, `WaitingIsNextFact`), replicas folded as far hold the same outcomes, and a checkpoint covers only decided facts. Content reads are declared: a fact's program reads only content the fact declares, reaching for other content is its deterministic refusal, and the service settles a fact only holding what it declares, so a settled fact's fold never waits on content the service lacks (`SettledContentHeld`, `NoWaitOnUnpublished`, `FaultFreeNeverBlocks`). Mutations refute committing a missing node or host fault as a refusal (the split-brain bug before `FoldInterruptedError`), skipping the stuck fact, a checkpoint past the fold, settling a fact whose declared content the service lacks, a fold reading content its fact does not declare, and an undeclared read decided by what the device holds. Layer 3 (`page-log-fold-interruption.property.test.ts`) runs real sessions: random writes (reading content nodes or not, some refused), one replica with random unfetchable nodes and sandbox crashes healed in random steps, agreeing with a fault-free replica after every sync and ending at its state root; `page-log-declared-content.property.test.ts` has random writes on a public or a private domain (where references are sealed content declared in clear on the envelope) name published, unpublished, undeclared, privately held and state-held content: the service refuses the unpublished declarations, undeclared reads are `content:undeclared` on the writer and a fresh reader alike, neither waits and both end at one state root, and a replica executing a derivation and one trusting a claim for it never fold differently on a read the run did not declare (the executor waits). `log-private-content.test.ts` (peer-session) runs each private-page flow that names content (a Git push's trees, an attachment a program opens, a release record and its tree node, a `chronolog/vfs` file reference, a `cas:` node a sealed write declares by name) and checks the envelope's clear declarations are signed and bound to the sealed fact; `sandbox-host-faults.test.ts` (peer-session) injects a storage error into every host callback kind and `quickjs-memory-growth.test.ts` (materializer) refuses memory growth below and at the limit.
   - `GuardianRecovery.tla` models page-log guardian recovery (`guardians`, `recovery_request`, `recovery_share`, `cancel_recovery`, `recover`) against an adversary that may sign as any guardian, removed or not, and as every retired recovery keyring: a device is recovered only with shares of at least the threshold of the current guardian set, none given before the delay, never for a cancelled request and never by a retired keyring, a pending request holds only current guardians' shares, a flood of other keys' requests (bounded by the queue cap) never drops an answered request, and guardians of an account take no request from a device not signed in as it. Mutations refute a recover below the threshold, an early share, a cancel that leaves the request pending, a retired keyring recovering, a removed guardian's share, a replacement that keeps requests, a full queue that evicts, an answered request lapsing and requests from other accounts. Layer 3 (`authority-recovery.property.test.ts`) checks the authority against a reference model of the same machine, with and without an account on the guardians, under random requests (signed in as the account, another, or none), shares, cancels, replacements, time steps and recover attempts, and that replay reaches the same registers.
   - `SequenceProofComposition.tla` requires local qualification of the current program semantics in addition to cryptographic validity and source coverage. A frozen historical receipt does not qualify changed native authorization semantics; the mutation suite requires that shortcut to be refuted.

2. **Layer 2 — Off-Log Cryptographic Protocol Models (`specs/crypto/`, run via `pnpm verify:crypto`):**
   - Tamarin models (`key_chain_and_groups.spthy`, `treekem_epochs.spthy`, `branch_scope_isolation.spthy`) and ProVerif models (`anonymous_envelopes.pv`, `key_exposure.pv`, `mlkem_secrecy.pv`, `group_recipient.pv`, `opaque_partition_settlement.pv`). Native Tamarin 1.12.0/Maude 3.5.1 and ProVerif 2.05 check nine lemmas and eight ProVerif obligations across eight files, plus deliberate parent-key disclosure and missing digest comparison controls, including blind-host opaque group-partition settlement secrecy & binding (`opaque_partition_settlement.pv`). The runner requires tools and successful proof outcomes, not just process exit codes; the dedicated CI job installs pinned, checksum-verified official tools. The models use distinct device roles, bind history claims to the actual predecessor key, require ML-KEM-768 and include four reachable compromise/decryption lemmas to guard against vacuous secrecy. The pure ML-KEM model states ideal-primitive secrecy without a classical component. These are symbolic abstractions, not proofs of the complete implementation. See [model scope, installation and results](../specs/crypto/README.md).
3. **Layer 3 — Implementation Equivalence, Security Islands & Byzantine DST (`@chronolog/verify/reducer`, `@chronolog/verify/dst`):**
   - `log-rtc-signaling.property.test.ts` runs page-log WebRTC signalling (`logPeerSignaling`, under `connectLogPeer` and `connectWorkerLogPeer`) between two members, each with the real signal engine (`LogSignals`), over a relay that drops, duplicates, delays, rewrites (the same frame signature over another body, sequence or nonce), impersonates (a member's name in a frame another device signed, or a non-member's own frame) and replays every frame it saw, earlier attempts included: what either attempt's signalling yields is an in-order subsequence, without repeats, of what the other member sent in that attempt, and over a relay that only duplicates and delays in order every message arrives.
   - `log-peer-mesh-scale.test.ts` runs the page-log peer mesh with twelve members on an in-memory WebRTC network: the links equal the ring overlay the members compute, each member has at most eight, and a fact crosses the ring in several hops while every other member's service pull is paused.
   - `page-log-assumptions.property.test.ts` folds random multi-topic page-log writes with true, stale and `null` topic assumptions and refused parts: each write is accepted iff every assumption names the topic's last accepted write in a reference model and its parts succeed, a topic moves only by an accepted write, and a reader resuming from an exported checkpoint decides every later write as the full replay does. `log-history-export.property.test.ts` exports random ranges of a public and a sealed domain (`exportHistory`) and checks them with `verifyLogHistory`: untampered, each verifies as exactly its range (one linked chain with all its entries); after any one change to a statement, an entry, a fact, an envelope, the authority chain, the takeovers or the genesis, it does not. `page-log-sql-branch.property.test.ts` runs random statement sequences (some refused) on SQL branches: a branch never changes the log, a merge while the topic did not move leaves it with the branch's exact database root on every replica, and a merge after the topic moved is refused whole. `authority-display-names.property.test.ts` runs random attested and open joins (with and without wrap keys and carried names), approval toggles, approvals, declines and renames: a join with a carried name is accepted exactly when the same join without it is and leaves the same registers apart from names, an accepted one names only the joining member (or its request while it waits), an approval gives the member its request's name, and replay reproduces every name. A guest fact with a `guest_name` part has exactly the standing of the same fact without it, plus the name only for a signed-in guest (valid credential): anyone's write is never named.
   - `private-fork-projection.test.ts` generates selections across default and restricted private groups and checks the signed origin, exact copied state/seals/module set, public-byte confidentiality and independently selected reader keys. Mutated plaintext and a valid state presented under the wrong group must fail bootstrap verification. Session regressions cover clean forks, hidden-name removal and rejection of the public follow preset before checkpoint/publication writes.
   - `observation-coverage.test.ts` checks reordered and duplicate evidence, source-wide revocation knowledge, and contradictory equal-coverage results. The private projection model learns coverage from verified evidence even for a false predicate; a mutation test requires the checker to refute forgetting that coverage. Key-exposure mutation checks bind ML-DSA-65 identities and ML-KEM-768 recipient keys and reject classical key sizes and the removed parallel wrapping identity.
   - `replay-ancestry.test.ts` checks strict multi-step replay against complete replay over generated signed histories, then attempts to launder forged asserted prefixes through compatibility replay and a populated derivation memo.
   - Experimental portable Wasm continuations (`wasm-continuation-prototype.test.ts`) compare automatically instrumented fresh-instance quanta with the original metered program, including numeric state bits, indirect calls, varying schedules, lifetime and renewable per-transition fuel, depth, metadata bounds and rejection of unsupported hidden state. A separate cross-module fixture checks a reentrant kernel/user chain and serialized host entropy/events under one executor. These are isolated execution experiments, not accepted derivation profiles or verified ancestry. See [scope, commands and the next kernel gate](WASM_CONTINUATIONS.md).
   - Source-pinned native metering (`native-wasm-metering.test.ts`) shares one fuel ledger across instances and one weighted-depth ledger across a task's kernel/user reentry. Generated schedules check fresh shared-memory restoration with live vector values and constructor accounting. `native-program-inventory.property.test.ts` compares the independent emitted-byte inventory with actual engine declarations and guest/control aliases, and checks refusal of incomplete or reassigned slots. `wasm-metering-compatibility.test.ts` pins pre-refactor production bytecode, costs and forbidden features; native admission remains an internal audited-fixture seam.
   - Stateful & differential `fast-check` suites across `LiveExecutionPartition`, `KeyedMap`, `json-tree`, `vm-json-bridge` (lazy Proxy views + `Object.getOwnPropertyDescriptor` vs deep-frozen clones), `sqlite-cas` + `chronolog/rls` (`validateExpr` injection fuzzing, user-mode authorizer isolation, Merkle-paged VFS equivalence), Key-Tagged TreeKEM (mandatory ML-KEM-768 for leaves and internal nodes), `replay-steps` adversarial prover/challenger (including interior `omitted`-op chunk mutations), `signals` + `$admission` end-to-end rule grammar, `maxOpsPerEpoch` canonical budget exhaustion, deep nested `historyInclusion` (frozen `ctx.can`, atomic rollback, cross-mechanism applied-effect deduplication, private `contentScopes`/`sealedKeyScopes` isolation), corrupt CAS mirrors, `fact-packs` eviction + late backdated ops, `stepReferenceOperation`, `reduceMonotonicSealsCore`, and `SnapshotFsmState`.
   - Exact-cut interpretation suites compare pinned QuickJS selection with the optimized chronological path, discovery-order permutations, changed retrospective context, historical reads, simulation isolation and checkpoint continuation. Authenticated continuation tests cover missing/unlinked resources, original signature substitution, private groups, fork seeds, real SQLite roots, observation re-verification, stale adoption and lost acknowledgments.
   - Real Rust Stateright adapters execute the production `RaftHost` (raft-rs) and `BftHost` (Malachite), not independent toy consensus implementations. The bounded Raft run explores 1,241 unique states through depth 7 after an elected-leader/proposal seed, with reordering, loss, duplication and one crash. The BFT run explores 37,460 states through depth 7 with authenticated vote scheduling and crash/recovery; adversarial tests also cover equivocation, withholding, invalid signatures and unavailable candidates. These are bounded safety/reachability checks, not unbounded liveness proofs; see [precise bounds and commands](../protocols/README.md).
   - Reusable discrete-event `DstCluster` (virtual clock skew, partitionable/lossy/reordering network, sudden crash & cold store reopen, blind-host parity, Byzantine removed-admin forged snapshots, mid-replay CAS GC with late backdated ops, offline epoch rotation + reconnect rewrap) with closed-loop TLA+ trace validation.
4. **Layer 4 — Real Dependent-Type Lean 4 WASI Kernel (`@chronolog/verify/lean`, `specs/lean/`):**
   - Unbounded Lean 4 core theorems (`specs/lean/ChronologCore.lean`, Lean 4 v4.36.0) exported to `specs/lean/chronolog-core.export` (Lean export 3.1.0), including computation/evidence identity separation, deterministic cuts, checkpoint continuation, rejection atomicity, request-ledger preservation, monotonic post-genesis consensus activation, epoch handover, closed-prefix stability, partition-scope disjoint isolation, `order-key(primary: 'authorTimestampMs')` prefix stability, `append-only` SMR prefix preservation, effect-delivery at-most-once safety and the decided prefix, retry and recovery laws for interrupted page folds. These prove the stated abstract contracts, not source-level equivalence of the complete TypeScript/Rust implementation. The generated export is checked byte-for-byte by `pnpm verify:lean-export`, alongside reducer proof fixtures (`specs/lean/LedgerProofV1.lean` / `LedgerProofV2.lean` → `ledger-v1.export` / `ledger-v2.export`).
   - Real upstream Rust `nanoda_lib` v0.4.33 dependent-type Lean 4 kernel compiled to `wasm32-wasip1` (`specs/lean/wasi-checker/` → `packages/verify/wasm/nanoda-lean4.wasm`, SHA-256 pinned in `NANODA_VERIFIER_DESCRIPTOR.files`) and executed by `verifyLeanCertificate()` / `createLeanCertDerivationRunner()` inside fuel-metered `wasi-cas-v1` (both dynamic and zero-`fs` static precompiled `WebAssembly.Module` paths).
   - The verifier checks the exact source tree or its authenticated salted commitment, including when two trees have the same entry file. For reducer `lean-cert` proofs, `nanoda-lean4.wasm` checks both theorem namespace (`Chronolog.Verified.<exportName>.*`) and `BIND_CONST` string definitions (`Chronolog.Verified.<exportName>.contractHash` and `bodyHash`) inside the type-checked export. Note on scope: Stage A currently checks `//@` contract + normalized body hash linkage to the Lean export rather than performing a verified TypeScript-to-Lean AST translation; semantic equivalence between JS body and Lean model remains under reviewer/quorum audit unless a future verified translator is pinned as `translatorRef`.

### Verification commands

Run `pnpm verify:changes` early. It compares the merge base of `origin/main` and HEAD with the working tree, including staged and untracked files. Use `--base <ref>` to select a different base. CI supplies the PR base SHA. The [path rules](../tools/verify-changes.mjs) accumulate. A key-group transition, for example, needs a changed implementation test, a TLA+ model and a symbolic protocol. Blank files, permission changes, whitespace edits and deletion-only diffs cannot satisfy a requirement. File matching catches omissions. Reviewers still need to check that each assertion exercises the changed behavior.

For Linux x86-64, install Node 24, pnpm 10.12.4, rustup, the [pinned Rust toolchain](../rust-toolchain.toml), `zstd` and the [native proof dependencies](../specs/crypto/README.md#pinned-tool-installation). Commit your changes and fetch `origin/main` first. The WebRTC qualification checks that the working tree stays clean throughout its run. Keep the downloaded tools outside the checkout.

```sh
pnpm install --frozen-lockfile
tools_dir="$(cd .. && pwd)/chronolog-verification-tools"
bash tools/install-lean.sh "$tools_dir/lean"
bash tools/install-crypto-provers.sh "$tools_dir/crypto"
export PATH="$tools_dir/lean/bin:$tools_dir/crypto:$tools_dir/crypto/maude:$tools_dir/crypto/proverif2.05:$PATH"
pnpm exec playwright install --with-deps chromium firefox webkit
pnpm verify:all
```

| Command | What must pass |
| --- | --- |
| `pnpm verify:formal --json artifacts/formal-summary.json` | Standard sources and reducer declarations, all symbolic proofs, Lean and all exports, every `packages/verify/src/**/*.test.ts` file, including the independent WASI checker |
| `pnpm test:mutations --json artifacts/mutations.json` | Every [mutation group](#implementation-and-proof-mutations) must fail at its named assertions or theorems |
| `pnpm verify:crypto` | Every declared lemma and query with matching native results, plus both negative controls |
| `pnpm verify:lean` and `pnpm verify:lean-export` | Core proofs, then warning-checked compilation and exact regeneration of the core and both ledger exports |
| `pnpm test:strict` and `pnpm test:tools` | Serial Vitest run with every test file and assertion accounted for, plus Node tool tests including peer subprocesses and local loopback transport |
| `pnpm test:coverage` | Instrumented suite with statement, branch, function and line thresholds, run separately in CI |
| `pnpm test:fuzz` | All fuzz and chaos suites, including the peer-session multi-replica scenarios |
| `pnpm test:protocols` | Pinned native builds, Rust tests including Stateright, and native/WASI integration tests |
| `pnpm test:verify-determinism --require-browser` | Two independent Node processes and real Chromium with identical observations and verification outputs |
| `pnpm test:browser-consensus` | Raft and BFT in a browser worker, strict persistence, fresh reads, shutdown and recovery from IndexedDB |
| `pnpm test:quickjs-stack --require-all` | Identical stack boundaries on Node, Chromium, Firefox, WebKit and workerd. A missing host fails the check |
| `pnpm test:session-webrtc` | Real Chromium worker and native peer, reconnect, host shutdown, offline writes, content, signals, local reopen and checkpoint |
| `pnpm verify:all` | Change review, commit checks, tools, all four layers, mutation tests, the full serial suite including fuzz cases, protocol and browser checks, build and documentation links |

The [formal workflow](../.github/workflows/crypto-verification.yml) runs the mutation suite and the strict four-layer command as separate steps. It retains both logs and JSON reports. Each report must be both `ok` and `complete`. A missing file, empty suite, repeated title in a file, skipped assertion, missing tool, stale export or failed control fails verification. The diagnostic options `verify:formal --skip-crypto --skip-lean` and `verify:crypto --allow-missing-tools` cannot qualify a change. The former still runs all JS verification tests, including the WASI checker.

The [quality workflow](../.github/workflows/ci.yml) separately enforces the change review, coverage thresholds, native protocol tests, portable runtimes, packaging and benchmarks. The ordinary test run treats all unhandled errors as failures. Only the instrumented pass tolerates Vitest 3's known worker update timeout. The [browser workflow](../.github/workflows/webrtc.yml) requires all three browsers and workerd. It retains the four-phase consensus report and the WebRTC session report. CI also exercises WebKit storage, cross-platform WASM, post-quantum interoperability and, on matching paths, reproducible SQLite and sequence proof builds. The local command cannot reproduce all runner operating systems.

The strict commands reject incomplete Vitest reports. Keep the [verification baselines](../tools/lib/verification-report.mjs) and [full and native inventories](../tools/run-fast-tests.mjs) in sync with new coverage. Use `pnpm test` for a focused run or `pnpm test:fast` for an ordinary serial run. The latter can run on platforms that lack some required tools. Keep the strict CI checks required in the protected branch rules.

### Implementation and proof mutations

`pnpm test:mutations` runs 67 deliberate defects in addition to the TLA+ and symbolic controls. It runs each original suite or Lean file first. A **killed** mutant means the named test detected the defect. A **survivor** means the tests passed despite the edit. An **invalid** result means the run did not demonstrate the intended failure. Survivors and invalid results both fail CI. These counts describe the selected defects only.

| Group | Edits | Behavior the tests must catch |
| --- | ---: | --- |
| [reducer](../tools/mutations/reducer.json) | 6 | Empty budgets, shared inputs or results, modified upgrade state and ignored or interfering invariants |
| [quickjs](../tools/mutations/quickjs.json) | 5 | Delayed result capture, reset after rejection, skipped last steps, incorrect counterexample coordinates and truthy verdicts |
| [recovery](../tools/mutations/recovery.json) | 7 | Stale writers or deltas, writes after lost acknowledgments, incorrect splice replay and cross-partition writes |
| [lean](../tools/mutations/lean.json) | 5 | Truncated theorem checks, unearned proof credit, incorrect source or body binding and disclosure of private references |
| [proofs](../tools/mutations/proofs.json) | 4 | Dropped pending facts, inclusion outside the selected scope and extra debits in both ledger versions |
| [wasm](../tools/mutations/wasm.json) | 8 | Duplicate WASI child reaping, exception landing depth, `inflate_raw` bounds/backend, ignored user-read changes, and undeclared or unmetered `topic_write` |
| [guests](../tools/mutations/guests.json) | 14 | Guest budget accounting, admission to native commands, decider policy/bans, and stale warm claim reuse |
| [peers](../tools/mutations/peers.json) | 5 | Unchecked peer receipts, a private domain sent to a non-reader, ignored signal signatures, group frames sent to non-members and links kept to removed members |
| [ecosystem](../tools/mutations/ecosystem.json) | 13 | VFS path/size bypasses, unchecked process paths, HTTP observations from non-owners, missing or unbounded historical snapshots, replenished fork fuel, parent CAS pollution and lost simulate-to-submit identity |

For a focused run, use `pnpm test:mutations --group recovery`. The selected group can pass but its JSON has `complete: false`. Only the `proofs` group needs the pinned native Lean compiler. The `lean` group exercises the host certificate verifier and the bundled WASI checker.

To add a case, write an ordinary deterministic test first. Add an entry in the relevant [manifest directory](../tools/mutations) with a unique group-prefixed ID, source path, exact `find` and `replace` strings, the suite path and one exact test title. Keep each edit small. The [runner](../tools/test-mutations.mjs) applies each TypeScript edit in memory in a fresh Vitest process. Standard program mutations change the generated source string Vite actually loads; `std:check` separately verifies its source correspondence. It requires the same test inventory as the baseline and a failing assertion in the specified test. An unrelated failure, skip, crash or timeout cannot satisfy the check. If a refactor invalidates an edit, move it to the equivalent decision in the new code and confirm the assertion still catches it.

For native Lean, mutate one line in a definition, leave the theorem unchanged and specify its name and expected diagnostic. The runner uses a temporary copy and checks the diagnostic location within that theorem. A broken definition that fails to compile before the proof earns no credit. Raise the [group minimum](../tools/lib/mutations.mjs) when adding cases.

### Review by variant

For each affected row, describe the invariant, an accepting case, a case that must fail, and the observed result. Preserve seeds and minimized failure traces. Include a reason for each excluded variant.

| Change | Variants to compare |
| --- | --- |
| Interpretation, partitions and checkpoints | `order-key`, `append-only` and `derive` where applicable, reordered arrival, incremental work vs cold replay, trusted checkpoint vs trust off, missing resources and recovery |
| Authority, groups and publication | Public and private, member and revoked reader, blind and full replicas, tree and flat grants, distinct epochs, delayed or duplicate delivery |
| Execution, verification and seals | QuickJS and WASM, concrete and salted inputs, dynamic and precompiled kernels, advisory and frozen bindings, successful and refuted verdicts, exhausted budgets |
| Consensus and transport | Raft and BFT, native and WASI, browser and Node, public and partitioned state, crash before and after persistence, stale acknowledgments and cold reopen |

### Guest commands, process snapshots and local branches

- **Authority and claim reuse:** `DerivedCommands.tla` checks the current authority cut, including
  signed-in account listing and ban precedence. The cached result is not a grant. Layer 3 bans
  a claimant before a repeated invocation and compares a warm claims-only reader with a reader
  restored from a trusted checkpoint. Previously settled results stay intact; both readers wait
  for eligible evidence for the next invocation. `log-application-derive.test.ts` counts the real
  WASI descriptor runner across simulate, submit and inline claim preflight, and distinguishes
  changed input from an exact match. Matching uses the existing intent and read validation; it adds
  no settlement transition or exception to independent claim verification.
- **Data commands and ACLs:** `log-guest-writes.test.ts` compares ordinary VFS, SQL and process
  commands with SQL DDL and process gateway commands that remain privileged. The seeded
  `vfs-acl.property.test.ts` oracle distinguishes signed-in guests, anonymous guests and admins on
  a public page. Sandbox tests cover direct and staged ACLs, ancestor deletion/moves, conflict
  targets, UTF-8/padded base64, sparse growth and CAS size. These checks are reducer-local, not new
  roles, replication paths or read grants. The page-log guest feature remains public-only; it does
  not alter private membership, group encryption or blind-host control.
- **Process checkpoints and WASI reads:** `ProcCheckpointHistory.tla` abstracts the bounded
  checkpoint window and verifies that the fork selects a recorded identity, including after the
  parent advances, without replenishing spent fuel. The unit test exhausts the actual 64-entry window and supplies malformed
  derivation outputs under restricted and unrestricted `vfsAllow`. Layer 3 resumes both a retained
  historical fork and a process promoted from the same real Wasm checkpoint.
  `wasi-proc-v3.test.ts` checks selective user reads, changed/missing entries and wildcard
  enumeration, and the declared-write and metering boundaries of `topic_write`. These imports do
  not alter governance; they supply deterministic data to the existing derivation and staging paths.
- **Scratchpad isolation:** `ScratchpadIsolation.tla` abstracts separate stores, interruption,
  fetch/retry and disposal. The end-to-end cold reader test withholds a Wasm node, then runs the
  same reducer and staged VFS command as its parent after recovery, and checks the persistent store
  and parent CAS remain unchanged. Scratchpads do not participate in settlement or publish
  authority. Private scratchpads still require a held group key and inherit the parent's scoped CAS.

### Verifier identity and scope

Host property checks reject nonpositive or fractional budgets. An upgrade check must supply at least one invariant.

The corrected TLA+ and Lean drivers use versions `0.0.10+chronolog.2` and `0.4.33-wasi+chronolog.2`. The upstream engines are unchanged. The property verifier also has a new content address. Existing sealed pins retain their identities and require their original implementations. Follow the governing upgrade rules before issuing evidence with a different engine. A new engine cannot retroactively validate old evidence.

The determinism probe compares property success and refutation, a TLA+ proof, counterexample and exhausted state budget, and Lean acceptance and missing-theorem rejection. It also compares production revision and effect identities under request conflicts and checks continuation state. The optional invocation without `--require-browser` reports a missing browser as a skip. The Lean probe uses a dynamic checker in Node and an independently loaded precompiled module in Chromium.

Shared-store isolation and ownership checks exercise generated private DAGs, independent log grants, interrupted publication, and competing garbage collection. Peer-round verification delays fact export and background materialization to check that completion cannot overtake required processing. Key-publication checks collect during generated rotations, admissions, and removals, including tree and bucketed flat grants. Read-lane checks suspend replay while queries and multi-topic descriptions capture one committed revision, advance the state, and collect old graphs only after every captured reader releases them.

### Provisional presentation boundary

`SpeculativePresentation.tla` checks a bounded saved/received-candidate model with honest and forged
values, edit retention, policy changes, read capture, replay, caching and export. Deliberate mutations
that promote preview into authority or persist speculative values must be refuted. This checks a finite
abstraction, not an unbounded implementation proof.

`speculative-presentation.test.ts` exercises real signed operations over seeded randomized schedules
of candidate reads, edits, backdated operations and duplicate/reordered delivery. The peer-session
suite additionally gates replay during warm open, exercises SQL and browser RPC, and checks forged
code/control isolation, held-view coherence, strict mode and correction without losing signed edits.


### Production consensus cores and Stateright

The Rust protocol crate uses the production raft-rs and Malachite transition engines in both
native hosts and Stateright exploration. Models expose explicit persistence completion,
message scheduling, timers and recovery; they do not replace either consensus algorithm with
a separate TypeScript model. The checked state counts and bounded schedules are listed in
Layer 3 above and in [the protocol README](../protocols/README.md).

The optional session driver supplies ordinary input-settlement evidence to the same admission and
application executor used without consensus. Native and WASI transports wrap one production Rust
`StepMachine`; a yielded persistence effect must be acknowledged after strict journal storage before
any dependent transition can run. `step_stateright.rs` explores that actual machine under bounded
crash, durability and acknowledgment schedules, including an unsafe publication-order mutation.
Runtime integration tests separately exercise signed transport, source authorization, input
availability, epoch changes, fresh quorum read barriers and captured application views. An engine
model alone does not qualify those surrounding interfaces or a deployment's authority configuration.

The retired certificate/adoption facade and its `ProtocolSafetyJournal`/`ProtocolRetirement` models
are no longer part of the assurance inventory. Selected TLA+ and Lean contracts remain explicit
abstractions; passing their checks does not prove refinement of all TypeScript or Rust code.
