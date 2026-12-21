# Porting the ledger refactors (CR-1 to CR-8) onto main

Status: in progress, 2026-12-14. The owner's decisions are recorded below. Source: branch `feat/ledger-cr1-cr8`, six commits on Chronolog `59b7c6a5`
plus an uncommitted CR-1 deletion. Target: `origin/main` `a20f857a`, 85 commits later. The
refactors are defined in `docs/specs/00-CHRONOLOG-REFACTORS.md` of
[chronolog-ledger](https://github.com/werg/chronolog-ledger).

Ported to main on 2026-12-21, from the pre-rebase branch (since deleted): the weighted committee
(40598809 PR-C, CR-7) and the per-domain read evidence (7b8d3711 PR-A2, CR-5 reduced). Both are
marked **done** below.

Main changed the ground under most of this work after the branch point:

- Page logs fold in authored order `(authorTime, factId)` only. `order: 'arrival'` is gone.
- There is no notary. Finality comes from anchor statements by signers the genesis names
  (`log-anchors.ts`, `decideDomain`), with `notaryPolicy`, `committeePolicy`, owners and admins,
  or `'none'`. The final cut never moves back, and late facts are refused as `late`.
- `DomainSettlementTracker` (`kernel/consensus-state.ts`) is no longer used by any runtime path.
  Only kernel tests and `verify/log-chaos.test.ts` import it.
- ApplicationSpace was removed (`9151d96b`).
- Proofs go through one pinned sequence verifier (`03e999cb`).
- The checkpoint is `chronolog-log-checkpoint/v2`: a final fold through `throughMs`, with a header
  encoded as log-wire JSON and hashed. Batch5's guest-quota branch adds `guestQuota` to it.

Each upstream piece is classified as *port* (aligned, maps onto main), *redesign* (the goal is
wanted, the upstream design conflicts with main), *refuse* (conflicts, or has no consumer), or
*already on main*.

## Commit by commit

### 6b9014cb PR-A1: CR-2 and CR-3 core

The kernel and prolly files it touches are unchanged on main, so it applies cleanly.

| Piece | Verdict | Notes |
| :-- | :-- | :-- |
| `HASH_DOMAINS` `domainHeader`, `executionFrontier`, `inputFrontier` | port | Used by the checkpoint commitments below. |
| `HASH_DOMAINS.ledgerTopic` (`chronolog-ledger/topic-state/v1`) | refuse here | A ledger-owned tag has no Chronolog user. Register it when a Chronolog program hashes `LedgerTopicState`. |
| `principalIdSync` / `principalIdHexSync` | port | |
| `ProllyMissingNodeError` (typed, `kind: node \| value`) | port | Replaces string throws. The fold maps it to `FoldInterruptedError` `missing-content`. |
| Typed CBOR `['cas', bstr(32)]` links in `prollyValueLinks` | port | Needs a test that a non-canonical blob keeps its ASCII links and that a typed link reaches GC and export closure. |
| `DomainHeader`, `computeDomainStateRoot` | port | It becomes the checkpoint's state commitment (see PR-A3). |
| Principal-keyed author register | redesign | Upstream keeps two registers for one fact: the raw-key `authorLastOps` and a new principal-keyed map. Main keeps one. The register is keyed by `principalId`, and `ctx.authorLastOpId(key)` and SQL `chronolog_author_last_op(key)` hash the key they are asked about. Checkpoint `state.authorLastOps` rows shrink from 3904 to 64 hex characters. |
| `ProllyHeadHydrator` and the hydrate-and-interrupt retry loop | defer | Nothing on main or on the branch opens a fold with persistent heads. Shipping it would add a second register mode with no caller. It lands with the first session that keeps heads in prolly. |

### 7b8d3711 PR-A2: CR-4 and CR-5

| Piece | Verdict | Notes |
| :-- | :-- | :-- |
| `VerifiedNotaryCut` | refuse | There is no notary. The input a fold receives on main is the final prefix up to an anchor cut. |
| `VerifiedSettlementBatch`, batch-atomic `applyVerifiedInput`, `BatchInterruptionCursor`, `settlementInputCommitment` | refuse for now | No producer exists on main: arrival order is gone and the settlement tracker drives nothing. Needs an owner decision (question 2). |
| `ProvisionalOverlay` | already on main | The live engine is a separate overlay over the final fold. |
| `effectiveTimeMs = fact.authorTime ?? statementTimeMs` | already on main | Every v3 fact carries a signed author time. |
| Retroactive withdrawal (`log-session.ts:1819`) | check on main | Main's checkpoint install refuses a cut older than the latest withdrawal (`CHECKPOINT_WITHDRAWN`), but its export records `latest()` withdrawals, not those at the cut. Port the at-cut count with a regression test. |
| `InputFrontier` / `ExecutionFrontier` hashes | port, inside the checkpoint | Input frontier: `(logId, domain, final throughMs, fact count, rolling commitment over the final prefix's fact ids, authority cut)`. Execution frontier: `(inputFrontierHash, domainStateRoot, fuel)`. |
| `ClaimBundle`, `VerifiedClaim`, `AcceptancePolicy`, preset policies (`evidence.ts`, 1074 lines) | redesign, reduced (**done**, see below) | Most of its variants describe sources main no longer has (notary cuts, tracker contracts, Tendermint QCs). Port the per-domain read evidence with a source on main: ordering (`provisional`, `final` through the anchor cut, `refused`), computation (`local-replay` or `checkpoint-trusted`), and availability (`history-complete` or `checkpoint`). Expose it as `view.evidenceForDomain(domain)`. It must not become a second finality API beside `factStatus`, `whenFinal`, `queryFinal` and `op.finalized()`, so it reports the same decisions. `basis.state` (pending count) goes. Owner decision (question 3). |
| Live view re-renders on evidence change | port (**done**) | |
| `markIrreversibleEffectReleased` removed, `protectCertifiedPrefix` forbids timed takeovers | moot | The tracker goes with CR-1 (question 1). |

Landed on main (2026-12-21) as `LogReadView.evidenceForDomain(domain)` (`DomainReadEvidence`,
[FINALITY.md](FINALITY.md#read-evidence)). It is computed from the sources the brief names, with no
claim handle, bundle digest or policy evaluator: `ordering` from the fold's final prefix and the
domain's decisions (it counts what `factStatus` and `finality` decide), `computation` from the
checkpoint base, and `availability` from the base and `prunedBehind` (`pruned` is new: main has
that source, the old branch did not). `revision.basis` and `LogSessionSnapshot.pendingCount` are
gone; `revision.evidence` is a digest of every domain's evidence, a fold that moves it announces a
change even at an unchanged state, and a live view rerenders on it. A live view now keeps every
snapshot it derived, and the event forwarder forwards reads with provisional facts (each delivery
says whether its write is final) instead of failing with `EVENT_FORWARDER_UNVERIFIED_READ`. It is
a read-only projection of state the models already cover, so no TLA+ or Lean state space changes.
The rest of the evidence framework (owner decision 3) is still to be built on these sources.

### b64a09ce PR-A3: `chronolog-checkpoint/v3`, `HISTORY_UNAVAILABLE`

The upstream v3 header carries notary fields (`notaryClaim`, `authorityThroughMs`, `receiptWatermark`,
`orderingMode`, `lastAuthorKey`). The redesign keeps its sound parts on main's anchor model:

- The header is canonical CBOR, not log-wire JSON. The claim signs `sha256(header bytes)`, and
  decoding checks that re-encoding gives the same bytes.
- `validateCheckpointHeader` runs strictly on decode and on reopen: sorted, duplicate-free
  registers, digest shapes, and no unknown fields.
- The header commits `domainStateRoot` (`DomainHeader`) and both frontier hashes, so a reader with
  an empty tail can still name what it holds.
- A stored base is verified again on reopen (claim, claimer's role at the cut, frontiers). Main
  trusts the device store's copy.
- `withdrawn` is the count at the cut.
- Fail closed: if a domain's history was pruned (`prunedBehind`) and no acceptable checkpoint
  exists, the read throws `HISTORY_UNAVAILABLE:<domain>`. It never silently folds a gap.
- `lastAuthorKey` is dropped. Anchor finality already makes the final prefix immutable, which is
  why main removed it.
- `guestQuota` (batch5) is carried as an optional header field. Whichever branch lands second
  rebases onto the other. The batch5 device fold checkpoint `fs/<domain>` is a separate local
  store record. v3 is the published, signed format, and the two must not share a format string.
- TLA+: `PageLogCheckpoint.tla` gains the fail-closed pruning transition and the
  reverify-on-reopen guard, with named mutations. `tools/mutations` gets a checkpoint group
  (strict decode, at-cut withdrawn, reopen reverify, `HISTORY_UNAVAILABLE`).

### 16cce02a PR-B: CR-6 and CR-8

| Piece | Verdict | Notes |
| :-- | :-- | :-- |
| `forbidFloats` WASM validation and instrumentation profile | port | Matches the Tier 1 WASM rules. It is part of the instrumentation cache key. Mutation: drop the float-opcode check. |
| `InterpreterRegistry` in `DomainFoldEngine` | defer | No interpreter exists and nothing registers one. It lands with `crl-interpreter.wasm`, as a static import (workerd). |
| Extended `nanoda-lean4.wasm` (proposition types, axiom allowlist, env hash, AST quotation) and `chronolog-proof-cert/v2` | port, cut over | The checker today checks only that a theorem name exists. That is a real soundness gap. Upstream keeps a "legacy lines" input next to the JSON policy. Main has one input: v2 replaces v1 entirely. Main has no reproducible build for this wasm, so the port adds `tools/build-lean-checker.mjs` (pinned toolchain, cargo from `~/.cargo/bin`, digest pinned in `verify/src/lean.ts`). CRL-specific AST quotation (`crl.rs`) stays only if question 4 says so. |
| `ProofBackendRegistry`, `ProofBackendDescriptor` | refuse | This is a second, registry-based proof path beside main's one pinned verifier. If the ledger needs a descriptor, it describes main's verifier (`SEQUENCE_VERIFIER_CAS_REF` plus image ids). |

### 40598809 PR-C: CR-7

| Piece | Verdict | Notes |
| :-- | :-- | :-- |
| Weighted u64 committee | redesign as an anchor policy (**done**, see below) | `committeePolicy` takes `{ key, weight }` signers. `decideDomain` accepts a fact once the weight of its accepting signers reaches `q`, and refuses it once the vetoing weight reaches `RefuseAt`, with `q + RefuseAt > W + f` for `f` the equivocating weight tolerated. Refusing at `W - q` alone is unsafe under one equivocating signer (TLC, chronolog-ledger 1f21272). The cut blocks only on unrefused facts not yet held, and ratchets: a refused fact that is listed late and not held never moves it backwards. Validation: positive u64 weights, `W < 2^64`, distinct keys. TLA+ `AnchorFinality` gets weights (the `[4,1,1,1]` case), with mutations for a non-intersecting quorum and for counting vetoes by members instead of weight. Native test: none, because no Rust engine is involved. |
| Binary CBOR `SettlementQC` (bitmap plus signatures over one preimage) | refuse in this form | Committee anchor signers each sign their own hash-chained statement, so there is no single preimage to co-sign. A portable proof that a fact is final is the set of anchor statements that decide it. If wanted, it can be a CBOR "finality certificate" (`chronolog-anchor-cert/v1`: roster hash plus the deciding statements). Owner decision (question 5). |
| `settlement-cbor-rpc.ts`, the `application/cbor` endpoint | refuse | A parallel server RPC. Anchors travel over the existing peer and fact paths. |
| Weighted Malachite in `protocols/` (`bft.rs`, `bft_wire.rs`) and `consensus-driver.ts` | redesign | The Malachite core becomes a settled-sequence driver (owner decision 1). `consensus-driver.ts` is deleted. |
| `DomainSettlementTracker` weights and `applyCertifiedStatement` | refuse | The tracker has no runtime caller. |

Landed on main (2026-12-21): the weights live in the one `anchor-quorum` verifier, not a separate
`weighted-anchors` program. A policy key is a key (weight 1) or `{ key, weight }` (at least 2, so
each policy has one encoding), `quorum` and `equivocators` are weights, and `decideDomain`, its
pinned Rust program and the finality certificate's binding all count weight
([FINALITY.md](FINALITY.md#weighted-signers)). Weights are JSON numbers in the genesis and the
authority registers, so the keys of one policy weigh at most 2^52 together (inside the u64 the
verifier's byte ABI carries). The `[4,1,1,1]` case is checked in its three-signer form: TLA+
`VerifierFinality` runs the anchor-quorum instance with equal weights and with signer 1 weighing 2,
and refutes a refusal quorum without the tolerated equivocators and one counted in members.

### 74b51f4c PR-D1

| Piece | Verdict | Notes |
| :-- | :-- | :-- |
| `records/src/cas-errors.ts` (`CasMissingNodeError`, `hydrateCasRead`) split out of `cas-map.ts` | port | Lands just before the CR-1 deletion. |
| `LogApplicationSpace` | refuse | ApplicationSpace must go. Callers use the log session directly. |

### CR-1 deletion (landed in eb972c8e)

`TopicKernel`, `CasMap`, `SettlementAdmission`, `ApplicationSession` and `consensus-driver.ts` are
gone from main: page logs (`LogSession`, `LogApplicationSession`, `DomainFoldEngine`) are the only
application path, and `protocols/` stays as settled-sequence drivers. The task-859 working tree was a
guide only; its own new modules were reviewed on their merits:

- `domain-settlement.ts` and the `consensus-driver.ts` rewrite port the driver onto a log domain.
  That is a parallel settlement path beside anchors, and it is not ported.
- `log-application-rpc.ts`, `log-service-http.ts`, `log-testing.ts`, `log-effects.ts`,
  `control-cas-refs.ts` and `execution-view.ts` are kept where main still needs what they extract.
- `packages/peer-session/sqlite-cas.wasm` is a build artifact and is not committed.

The capability matrix in spec 00 §3 maps onto main as follows:

- `application-space.ts`: already deleted.
- `consensus-driver.ts`: deleted. `protocols/`: kept as settled-sequence drivers (owner decision 1).
- `browser-consensus` and `native-consensus-chaos`: their qualification moves to anchor finality
  (`log-chaos`, `VerifierFinality`). The engines are qualified as settled-sequence drivers (DST and the Stateright model).
- `dst.ts` (`DstCluster`): ported onto `LogSession`.
- `pack` registry client and scaffold: ported to emit `LogApplicationSession` apps.
- `examples/`: ported onto `LogApplicationSession`.
- `CasMap`: retired after `history.ts` moves off it.

## Order of work on `feat/ledger-cr1-cr8`

1. Commit the task-859 working tree as one reviewed WIP commit (typecheck on the old base).
2. Rebuild the branch on `origin/main`. Commits that do not survive are dropped, and the rest are
   rewritten in this order:
   1. canonical and prolly: hash domains, `principalId`, `ProllyMissingNodeError`, typed CBOR links,
      `DomainHeader`.
   2. kernel: a principal-keyed author register (one register).
   3. records: `cas-errors.ts`.
   4. CR-1: delete `TopicKernel`, `SettlementAdmission`, `ApplicationSession`, `CasMap`, the
      consensus driver, `protocols/` and the tracker, then port `dst`, `pack`, examples and tools.
      This may take several commits, each of which builds.
   5. `chronolog-checkpoint/v3` on anchors, with TLA+ and mutations.
   6. Weighted committee anchor policy, with TLA+ and mutations. **Done.**
   7. Per-domain read evidence (CR-5 reduced). **Done.**
   8. `forbidFloats`.
   9. `chronolog-proof-cert/v2` and the rebuilt nanoda checker with a reproducible build script.
3. Validation: targeted tests per commit, `pnpm typecheck`, `pnpm lint`, the full mutation groups
   touched (Node 24), `pnpm test`, `pnpm docs:check`, and `cargo` tests for the checker.

## Owner decisions (2026-12-14)

1. Delete `DomainSettlementTracker`, `consensus-driver.ts`, `consensus-config.ts`, the v2 consensus
   tests and the native JSONL protocol transport (`native-protocol*.ts`, the `chronolog-raft` and
   `chronolog-bft` bins). Keep both Rust engine cores, Malachite BFT and Raft, as `LogSession`
   drivers of the settled sequence (docs/SOVEREIGN_DOMAINS.md): Malachite commits carry a `bft-qc`
   certificate, Raft commits are node-signed and checked by the standard `crash-quorum` verifier
   (a majority of named nodes; crash faults only, no ReadIndex). Keep the step machine with its
   durable journal (journal before send: a restart never double-signs), its Stateright model, the
   recovery mutations and the WASI reactor transport, all in one engine wasm imported lazily, only
   for a domain whose lane names an engine.
   Keeping a function never keeps its legacy plumbing: `attachConsensusDriver`, the v2 driver and
   settlement plumbing, `consensus-state.ts`, settlement takeover, ReadIndex and fresh-read
   challenges, manifest selection through the on-log contract (replaced by a registry entry), v2-only
   generated artifacts, the checkpoint v2 reader and the proof-cert legacy-lines reader are deleted.
   `decideDomain` survives only as the anchor-quorum jet.
2. `'settled-sequence'` is a per-domain opt-in that folds only the anchor-final prefix.
3. The full evidence framework (`ClaimBundle`, `VerifiedClaim`, `PolicyContext`, `AcceptancePolicy`,
   closed and local evaluation) is rebuilt on main's sources. Those sources are anchor statements
   and the finality certificate, local replay against checkpoint-trusted computation, availability,
   proof-registry verdicts and interpreter-registry results. `AcceptancePolicy` is built on the
   same `decideDomain` as `whenFinal`, `queryFinal` and `factStatus`.
4. CRL AST quotation is ported if the ledger's nanoda checks use it.
5. Keep, in main-native form:
   - one proof-backend registry, in which the pinned sequence verifier is a backend;
   - an interpreter registry that `crates/crl-interpreter` plugs into;
   - a CBOR anchor finality certificate that an offline verifier checks against the genesis policy.

## The v2 zk and observation stack: ported, never dropped

CR-1 removes the producers of v2 `SignedOperation`s. The v2 modules built on them are replaced by
the page-log path that is already on main (`page-observation.ts`, `log-observations.ts`,
`page-sequence-proof.ts`, page-fact guests, the unified sequence verifier; see
[PAGE_OBSERVATIONS.md](PAGE_OBSERVATIONS.md)). Where that path covers a piece, the v2 duplicate is
deleted. Where it does not, the piece is ported onto page-log facts.

| v2 module (main) | Page-log coverage | Disposition |
| --- | --- | --- |
| `observations.ts`, `observation-context.ts`, `observation-verifier.ts` (replay certificates, coverage, knowledge join) | `createPageObservation` / `verifyPageObservation`; exact coverage by fact id; per-source knowledge with `sufficient` / `behind` / `incomparable` / `conflict` (`log-observations.test.ts`, `page-observation-proof.test.ts`, `observation-coverage.test.ts`) | Covered. The pure projection helpers move to `materializer/observation-projection.ts`. |
| `execution-witness.ts` (authenticated input, explicitly not zero knowledge) | `PageReplayCertificate` packets carry the signed facts and content nodes, and receivers replay them | Covered. |
| `observation-proof-verifier.ts`, `observation-sequence-verifier.ts`, `operation-sequence.ts`, `replay-sequence.ts` (zk receipts over v2 operation sequences) | `createPageProofObservation`, `verifyPageSequenceProof` over page-fact guests through the one pinned sequence verifier | Covered. |
| The v2 records-proof stack: `proofs/sequence/{core,guest,host,methods,external}`, its fixtures and `template-genesis.cbor`, `sequence-proof.ts`, `sequence-external-auth.ts`, `sequence-program.ts`, `sequence-proof-cas.ts`, `std/sequence-records.ts` and the `chronolog/sequence-records` program, the verifier's three v2 images, `verify/sequence-records-reference.ts` and the Rust/QuickJS records differential | Page guests (`proofs/sequence/page`): `signed-updates` and `records` profiles with tally, sum, threshold and salted snapshot (`page-sequence-proof.test.ts`); the unresolved receipt and another batch's genuine authentication refused; cold, warm and precompiled metered fuel parity; disclosed signature rows at 20 fuel each (`page-signature-rows.ts`); authority-profile refusal (`proof-authority-qualification.test.ts`); the page differential (`page-sequence-differential.test.ts`); cross-runtime qualification (`tools/test-sequence-proof.mjs`, Node, static module, Chromium, workerd) on page receipts; `Expr`, `hash` and `snapshot_commitment` moved into the page core with their byte vectors | Deleted after the port. `tools/prove-sequence.mjs` keeps `page-authenticate` and `page-project`. |
| `protocol/src/v2.ts` (`chronolog/op/v1` operation and genesis codec, `LogGenesis`, `SignedOperation`, history inclusion, assumptions), `protocol/src/forks.ts` (fork lineages) | Page logs sign `SignedFact`s (`@chronolog/kernel`) and name copies by `ForkOriginMetadata` and `ForkBase` | Deleted. Bounded JSON moves to `protocol/src/json.ts`, the `$reducers` schema, control topics and runtime manifest to `protocol/src/reducers.ts`. `$admission` is no longer a control topic. |
| `specs/tla/BranchingAndInclusion.tla` (`$admission.logTargets`, cherry-pick, atomic `historyInclusion`) | Page-log copies and fork-family imports | Reworked onto page logs: one entry per fact id, a genesis-named base, every fact applied once (from the base or as one entry), only covering targets admitted, every entry folded. A base fact dated at or after the child's creation (the same millisecond, or a parent clock ahead) is modelled: a copy's genesis is dated after its base's newest fact (`createLog`; every replica refuses another genesis with `FORK_BASE_AFTER_GENESIS`), so the fact is refused again as `BEFORE_GENESIS`. A family command of another log enters only as an import folded at the import's place, applied once however many imports carry it, a checkpoint carrying which were taken, and never refused as late. Every copy follows these rules; there is no mode for copies made before imports. |
| `observation-outbox-verifier.ts` | Page outbox program, `follow` and consent (`log-observations.ts`) | Covered. |
| `observation-reconcile.ts` (any holder of the original witnesses builds the union certificate, with no producer online) | `incomparable` only waits for a producer | **Port**: a receiver builds the union certificate from the facts and nodes of the packets it verified. |
| `observation-authority-verifier.ts` (authority projections) | `foldPageDomain` refuses the authority domain, although PAGE_OBSERVATIONS.md recommends exactly this observation | **Port**: replay observations of the authority domain. |
| `replay-steps.ts`, `replay-derivation.ts`, `history.ts`, `witness-cas.ts` (step commitments a challenger checks one chunk at a time; checkpoint-based replay past any fact cap) | Checkpoint claims sign a final fold, with no step commitments; observations stop at `PAGE_OBSERVATION_MAX_FACTS` | **Port** with the evidence framework's checkpoint-trusted computation: step commitments over authored order on `chronolog-checkpoint/v3`, and observations that start from a verified checkpoint. Derivations are already proved by `wasi-proc-v3` process proofs. |
| `observation-disclosure.ts` (a disclosure is a policy and value over the identical replay) | None | **Port** into the evidence framework as a claim over one verified replay. |
| `observation-limits.ts` | `PAGE_OBSERVATION_MAX_FACTS`, `PAGE_PROOF_MAX_FACTS`, packet bytes | Covered. Bounded turns return with the checkpoint port. |
| `interpretation-program.ts`, `interpretation-host.ts` | None reachable from page logs | **Rebuilt** as the interpreter registry (decision 5). |

## Further v2 stacks (cleanup audit CL24)

| Module | Classification |
| --- | --- |
| `authority/src/settlement.ts` (`chronolog-input-settlement/v1`), `protocol/src/partition.ts`, `authority/admission.ts` settlement use | Deleted with `SettlementAdmission` in CR-1. Anchor policies replace it. |
| Kernel settlement-statement codec (`codec.ts`) | Deleted in CR-1. `CrossLogLink.statementHash` stays, because page-log family imports use it. |
| `chronolog-device-checkpoint-v2` (`checkpoint*.ts`) | Kept for now. It is an encrypted backup of any device `BytesStore`, and `device.ts` uses its retirement key. It is not tied to v2 sessions. Renaming the format is left to the cleanup. |
| `http-sync*.ts` | Deleted in CR-1. Page logs sync through the log service and peer facts. |
| `@chronolog/signals` (`SignalChannel`) | Deleted in CR-1 (879019a0). Page logs use `log-signals.ts`. |
| `transport-webrtc/src/http.ts` (second rendezvous path, tests only) | Deleted in CR-1. Page logs relay signal frames through the log service. |

## Questions for the owner

1. Decided (owner decision 1): keep the Malachite and Raft cores as settled-sequence drivers; delete
   the v2 plumbing around them.
2. The ledger specs run the economic core on a `'settled-sequence'` lane. On main the nearest thing
   is a domain that folds only its final (anchor-decided) prefix. Is that the lane, opted into per
   domain, with apps still never waiting on it? Or is a sequencer-ordered lane wanted, and with it
   batch-atomic folding? Recommendation: the final-prefix lane. Defer `VerifiedSettlementBatch`.
3. CR-5: port only the evidence main can source (above), or the full `ClaimBundle` /
   `AcceptancePolicy` framework that spec 01 owns? Recommendation: reduced, and grow it as the
   ledger consumes it.
4. Keep CRL AST quotation (`crl.rs`) in the Lean checker now, or only proposition, axiom and env
   checks until the CRL interpreter exists? Recommendation: the latter.
5. Add a CBOR anchor finality certificate for offline verifiers (Carol)? Recommendation: later,
   when an offline verifier consumes it.
