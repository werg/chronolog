# Chronolog Verification Architecture

Verification in Chronolog uses the same core model as builds, publications, and replay checkpoints ([Derivations](DERIVATIONS.md)): **a verification check is a deterministic `chronolog-drv/v2` derivation** producing a canonical `chronolog-verify-result/v1` CAS node, vouched for by a member's claim, challengeable in `$builders`, and ratchetable through `$seals.specs`.

**Core principle:** everyday applications (such as an agentic shopping list or note app) incur zero workflow ceremony beyond extra compute that holds human and AI-authored reducers to a higher bar, while high-assurance logs can require verifiable builds, re-derive every claim and freeze reviewed programs with `bind` seals.

---

## 1. Ergonomic Progression

| Tier | Default DX | On-Log Gate | On Refuted Claim |
|---|---|---|---|
| **Tier 0: Everyday Default** | `packReducers()` automatically runs deterministic `chronolog-prop-qjs` (`quickjs-inline`) checks on reducer bundles (opt out with `verify: false`) and emits unsigned `verifyDrvRef` + `verifyResultRef` in `chronolog.lock.json`. Devices sign `kind: 'verify'` claims at deploy time. | Advisory (`$builders` records claims; clients independently re-derive off the fast path). | **`advisory`**: admins decide whether to replace or override. |

Page logs have no on-log spec gate. A page log can freeze a topic's program with a `bind` seal, and verification claims stay advisory: clients re-derive them, and `$builders` settles disputes by its verifier quorum.

---

## 2. Canonical CAS Formats & Verdict Semantics

Defined in `@chronolog/records` (`verification-objects.ts`):

- **`chronolog-verify-engine/v1`**: Pinned verifier descriptor (`tool`, `version`, `protocol`, `files` SHA-256 map), mirroring `chronolog-builder/v1`.
- **`chronolog-verify-result/v1`**: Canonical JSON node (zero wall-clock times or host paths) carrying `engineRef`, `kind`, 4-valued `verdict` (`'proved' | 'passed-bounded' | 'refuted' | 'inconclusive'`), `bindingIdentity`, `targetRef`, `specRef`, `scope`, `obligations`, and `counterexampleRef`.
  - **Salted private-input privacy:** When `targetRef` or `specRef` is a `salted:sha256-<hex>` commitment (`chronolog/drv-salt/v1`), `counterexampleRef` is forced to `null` in public CAS so blind hosts never learn private bytes or traces.
  - **Per-evidence acceptance:** `prop-suite` emits `'passed-bounded'`; `tla-check` / `tla-prove` / `lean-cert` emit `'proved'` only on complete exploration/proof (budget exhaustion or unsupported obligations emit `'inconclusive'`); `tla-trace` is strictly diagnostic.
- **`chronolog-trace/v1`**: Canonical action/state trace format emitted by `TraceRecorder` for closed-loop TLA+ trace validation.
- **`chronolog-proof-cert/v1`**: Binds `{ translatorRef, srcRef, exportName, contractHash, bodyLeanRef, leanExportRef, axioms, theorems }`, tying Stage A's body-stripped contract hash AND full body-derived Lean module of `exportName` to Stage B's kernel-checked `lean4export`.

---

## 3. Control-Plane Rules (`$builders`)

- **Pure-state refutation and reopen safety:** refutation status is derived purely from `$builders.challenges` (`claim-refuted`, `both-refuted`, and `open` challenges reopened from a refuted prior round). Every verdict can be reopened by new evidence, and a `fault` declaration lifts the sanctions of verdicts against a buggy function ([derivations](DERIVATIONS.md#reopening-verdicts-and-known-bugs)).
- **Fuel-metered `wasi-cas-v1`:** `createWasiCasRunner()` pipes dynamic WASI binaries through `instrumentWasmModule(..., { allowWasiImports: true })` (deterministic fuel & call-depth traps: `WASI_FUEL_EXHAUSTED`), clamps module memory to `maxMemoryBytes` at instrumentation, implements deterministic `fd_filestat_get`, requires static `precompiledModules` (for Cloudflare Workers `workerd`) to be pre-instrumented via `compileInstrumentedWasiModule(bytes, { maxMemoryBytes })` (`WASI_UNINSTRUMENTED_PRECOMPILED_MODULE`), and skips CAS/fs binary fetches when a static precompiled module is supplied.

---

## 4. Shared Tooling (`@chronolog/verify`) & Chronolog's Internal 4-Layer Suite

`@chronolog/verify` shares the same verification engines between Chronolog's own repository and downstream applications:

1. **Layer 1 — TLA+ Protocol Models (`specs/tla/`, checked via bounded `tla-ts` in `pnpm test`):**
   - [`tla-specs.test.ts`](../packages/verify/src/tla-specs.test.ts) explores every [model](../specs/tla) in full and requires its configured obligations to be proved. Empty state spaces, checks with no active obligations and skipped constant invariants are inconclusive.
   - [PageLogCheckpoint](../specs/tla/PageLogCheckpoint.tla) checks signer eligibility at the linked authority height, the chain and content checks, explicit trust-off replay and tail-only work on boot and reopen: a reopen with a valid kept fold resumes where the device stopped, and one whose kept fold does not match its digest folds again from the base. The authority may start from a checkpoint cut later than a domain's, and the service may give its history whole, in part or not at all: no fact is folded before the authority answers for its time (`JudgedByItsTime`). In Lean, `checkpoint_fold_under_authority` states when a fold from a checkpoint equals a full replay: the reader's authority must answer for every fact after the cut as the whole history does. It assumes that eligible signers honestly computed the checkpoint. [Page-log checkpoint tests](../packages/peer-session/src/log-checkpoint.test.ts) measure actual work.
   - `AskOnlyForNews.tla` models when a device leaves out a domain in a sync ([page peers](PAGE_PEERS.md#the-service-connection)): entries, notices, peers, dropped streams, lost requests and late answers in any order. With an open stream, a device that believes it has everything and has nothing on its way does have everything (`NothingMissed`). `log-chores.test.ts` counts the requests of a real session and brings entries at the same moments.
   - `AuthorityReplyCursor.tla` checks that an authority page returned with a write covers the same storage prefix as a pull, even when another pull advances the cursor before the reply arrives.
   - Trace validation respects strict and stuttering modes. With a salted trace it reads the opened trace privately and includes only the commitment in public evidence, omitting the schema, count and private diagnostic.
   - `createTlaTsDerivationRunner()` parses the checked `.cfg` (`INVARIANT`/`PROPERTY`) so any declared obligation not checked by the `.cfg` (or disabled by `livenessCheck: 'off'`) is reported `'inconclusive'` (never `'proved'`).
   - `OwnershipFences.tla` checks both stale-read rejection through A→B→A changes and non-interference from unrelated cache maintenance. Tendriller checks the corresponding metadata transitions and real admission notifications against DO storage.
   - `ControlMirrorDelivery.tla` checks durable intent, revision-fenced remote writes and revision-bound acknowledgments through arbitrary completion order, duplication, failure and crash (three committed revisions, including an A→B→A value cycle). Tendriller exercises the corresponding SQL and transaction boundaries against real D1/DO storage; the model is a bounded protocol abstraction, not a proof of its adapter implementation.
   - The `Powers*.tla` models are of who may do what in a page log ([powers](POWERS.md) §13.1). Each guard has a configuration without it that has to violate the invariant named beside it in the head of the model.
     - `PowersRules.tla`: rules by agreement at `/` and at a place that governs itself. What is carried out has enough voices of people who still count, each once, at the place that it belongs to (`DecidedWhereItCounts`, `OneBodyOneVoice`), nobody but the voters makes voters (`OnlyVotersMakeVoters`), and `/` always keeps enough people with a key that its rule takes, and can decide (`RootIsNeverHeldUp`, `AUTHORITY_TOO_FEW_DECIDE`).
     - `PowersProposals.tla`: several ballots and proposals, seals, in whose name a proposal is carried out and that none is after it lapsed, and that renewing one's own key gives nothing (`RenewalGainsNothing`. The rest of like for like is the rights module's tests').
     - `PowersModel.tla`: lines of given and lent powers. `PowersLimits.tla`: limits. `PowersFinality.tla`: what a late change can reach.
     - `authority-decides.test.ts` covers votes in a domain of their own and those who stand by.
   - `VerifierFinality.tla` models the finality verifier runtime ([order and finality](FINALITY.md), [sovereign domains](SOVEREIGN_DOMAINS.md) §3):
     - An adversarial verifier per binding segment may propose any cut and decisions. The guard keeps each cut monotone and behind the authority domain's cut. A refused fact stays refused, and only held facts are decided. A rotation applies only once the authority cut reaches it, and every decision stands in the segment whose binding governs its fact's time.
     - The anchor-quorum verifier, the program that decides by votes, is checked as a refinement: three signers each keep a chain of votes, with what each vote lists and through when it closes; one signer lies (tolerated, `E = 1`); the signers weigh 2, 1 and 1, or 2, 2 and 1; facts are delivered in any order, also late. A replica evaluates the verifier on each delivery through the guard. Its decisions agree with what any other replica may decide, a final cut never changes and its accepted facts are held, a fact injected after enough signers closed its date is accepted nowhere, and the cut never moves back (`CutMonotone`). A closing never contradicts what votes decide on any replica (`ClosingTells`). The guard never drops the verifier's proposal and the record is the replica's view (`RecordIsView`).
     - `log-finality.test.ts`, `vote-book.test.ts`, `vote-decision.test.ts`, `finality-runtime.test.ts` and `finality-budget.test.ts` (peer-session) and `finality-differential.test.ts` (verify) run real sessions with no service, with a committee, with a lying relay and with a rotation. They also run the guard against scripted adversarial verifiers and the pinned program against its jet. A replica that starts a domain from a checkpoint ([votes from a checkpoint](FINALITY.md#votes-from-a-checkpoint)) is checked by property tests over random histories in `vote-book.test.ts` (`VoteBook.startAt`).
   - `RelayPath.tla` models a request through corrupt relays ([the relay](../packages/relay/README.md)): the client never takes a shorter path, no relay of a chain sees both who asks and which service, and the service does an ask once at most whatever the relays repeat.
   - `GuestSignals.tla` models who may send signals as a signed-in guest ([page peers](PAGE_PEERS.md)): one guest's facts carry sign-ins (one valid, one used before it was issued), the fold accepts or refuses them, and the relay and a device fold the accepted ones in any order while time passes and a ban may come. Either lets the guest signal only on a sign-in an accepted fact carried, while it holds and unbanned, never past its expiry, and both decide alike. Where anyone may write, an anonymous signer needs no sign-in, but a ban still stops it (`NoBannedSignal`). `log-guest-signals.test.ts` runs the same cases on the relay and real sessions, a banned anonymous key on an anyone-writes page included.
   - `TerminalInput.tla` models typed input to one shared process from two tabs, each authoring on the prefix of the log it has seen: plain keys and interrupt keys append, a line may name the input it follows (proc-tree's `inputAfter`, `lastInput`), and resizes, steps and other processes' writes are not input. An append is never refused for input reasons (`AppendsLand`), a line that names its input runs right after it (`NoMovedPrompt`), and it is refused only for input its author had not seen, or after its author's own refused line (`RefusedOnlyByUnseenInput`). A guarded message names a process version read at a shared prefix. It lands exactly when no successful modeled transition changed that process since the read (`ProcessScoped`). `proc-tree-history.test.ts` exercises both fields of `expectedProcess` and `proc-tree-interrupt.test.ts` compares executing and trusting replicas after a stale interrupt.
   - `ProcessAccounts.tla` models whose writes a step of a job sends ([WASI processes](WASI_PROCESSES.md#whose-writes-a-step-sends)): two processes, two accounts, typed input, a process started in a step, and a step made again without what comes to write for another. A write leaves only under the signature of whoever last typed what its process read, or of the starter (`SentByWhoTyped`; refuted where reading changes nothing), and what a step leaves out is as it was. `proc-tree-accounts.test.ts` compares executing, trusting and reopened replicas. `/proc/self/account` shows the model's `account` of a process and changes nothing, so it adds no state.
   - `PendingFold.tla` models a lazy replica folding a domain whose facts each ask for another device's step ([lazy replicas](WASI_PROCESSES.md#lazy-replicas)): claims arrive in any order or never, and the user may act or the grace pass. The fold holds a prefix whose facts all have answers, folds each fact once (a late claim goes on from the pending fact), runs a step only with no claim for it and only on need, and neither claims a write computed on a fold that still waits nor releases a result that rests on a pending step. `log-lazy-replicas.test.ts` runs the same cases on real sessions.
   - `OwnWriteOutcomes.tla` models one write of this device that assumed a topic, while another device's earlier-authored write may arrive late (and be refused as late after that, or never come) and the page closes and reopens at any time ([refused writes](../packages/peer-session/README.md#refused-writes)). A write the device stops following was accepted or its refusal is listed (`NoSilentLoss`), a rebased write applies once whatever the earlier write's fate (`ExactlyOnce`), a write accepted for good is never listed as refused (`NeverReportAccepted`), and only a write the fold showed accepted is rebased (`RebaseOnlyLate`). `log-late-refusals.test.ts` runs the same cases on real sessions, two tabs of one device included. Which late write a device writes again (`#undoesNewer`) adds no state to this model: the answer is still a rebase or a listed refusal. `lazy-replicas.test.ts` covers it on two devices and a reopened one.
   - `PeerFactDelivery.tla` models page-log facts and votes reaching members over peer links as well as from the service, with no notary: members hold only signed facts and votes (a forgery is refused, `OnlySigned`), a private fact reaches only members of its key group (`PrivateOnlyToReaders`), a peer-delivered item never moves the service pull cursor (`PullComplete`), and a member's final cut comes only from the votes it holds and covers only facts it holds (`FinalFromVotes`, `FinalHeld`), the same on every member (`FinalAgreement`). Layer 3 (`log-peer-mesh-scale.test.ts`) and the peer-session mesh tests run real sessions over an in-memory WebRTC network.
   - `PageLogFold.tla` models a page-log domain fold on a fault-free replica and on one that may lack the content a fact's program reads or suffer a host fault, then fetch and recover: the faulty replica's committed outcomes are always the deterministic ones (`NoFaultDecides`, `ReplicaAgreement`), its fold is a prefix that stops before the fact it waits on (`PrefixFold`, `WaitingIsNextFact`), replicas folded as far hold the same outcomes, and a checkpoint covers only decided facts. Content reads are declared: a fact's program reads only content the fact declares, reaching for other content is its deterministic refusal, and the service settles a fact only holding what it declares, so a settled fact's fold never waits on content the service lacks (`SettledContentHeld`, `NoWaitOnUnpublished`, `FaultFreeNeverBlocks`). Declared content is a tree read whole: an interruption names the missing node's tree (`WaitNamesTree`), the replica fetches one node per restart or the whole tree in one closure answer, and admits an answer only when each node it carries is the requested root or linked by a node before it, so a host cannot make it store content nothing it asked for links (`HeldOnlyLinked`) while the honest answer is admitted (`HonestAnswerAdmitted`). Layer 3 (`page-log-fold-interruption.property.test.ts`) runs real sessions: random writes (reading content nodes or not, some refused), one replica with random unfetchable nodes and sandbox crashes healed in random steps, agreeing with a fault-free replica after every sync and ending at its state root; `page-log-declared-content.property.test.ts` has random writes on a public or a private domain (where references are sealed content declared in clear on the envelope) name published, unpublished, undeclared, privately held and state-held content: the service refuses the unpublished declarations, undeclared reads are `content:undeclared` on the writer and a fresh reader alike, neither waits and both end at one state root, and a replica executing a derivation and one trusting a claim for it never fold differently on a read the run did not declare (the executor waits). `log-private-content.test.ts` (peer-session) runs each private-page flow that names content (a Git push's trees, an attachment a program opens, a release record and its tree node, a `chronolog/vfs` file reference, a `cas:` node a sealed write declares by name) and checks the envelope's clear declarations are signed and bound to the sealed fact; `sandbox-host-faults.test.ts` (peer-session) injects a storage error into every host callback kind and `quickjs-memory-growth.test.ts` (materializer) refuses memory growth below and at the limit.
   - `GuardianRecovery.tla` models page-log guardian recovery (`guardians`, `recovery_request`, `recovery_share`, `cancel_recovery`, `recover`) against an adversary that may sign as any guardian, removed or not, and as every retired recovery keyring: a device is recovered only with shares of at least the threshold of the current guardian set, none given before the delay, never for a cancelled request and never by a retired keyring, a pending request holds only current guardians' shares, a flood of other keys' requests (bounded by the queue cap) never drops an answered request, and guardians of an account take no request from a device not signed in as it. Whether the person a guardian speaks to has that device is not in this model: the number they compare is (`recovery-numbers.test.ts`, with somebody in between who speaks to both). Layer 3 (`authority-recovery.property.test.ts`) checks the authority against a reference model of the same machine, with and without an account on the guardians, under random requests (signed in as the account, another, or none), shares, cancels, replacements, time steps and recover attempts, and that replay reaches the same registers.
   - `LazyReplicas.tla` models one step folded by an eager replica and a lazy one ([lazy replicas](LAZY_REPLICAS.md)): claims that arrive late or never, honest or not, demand that rises (`observe`, `act`) and is released, a grace period, an explicit verify and each verification policy. The lazy replica never executes a step an eligible claim answers except to verify it, verifies only what its policy selects, runs an unclaimed step only for a user acting on it or after the grace, fetches content only for an observer or an execution, never releases a pending step (nor a claimed one under `always`), and what it executes equals the eager result. `DerivedCommands.tla` keeps the claim eligibility rules the two models share.
   - `RunRequests.tla.ts` and `RunRequestsVerdict.tla.ts` model [runs that somebody else makes](DERIVATIONS.md#runs-that-somebody-else-makes), and run the functions of `packages/derivations/src/execution-rules.ts` themselves, which `chronolog/builders` is bundled from: two askers, two executors, entries in any order and dated back, voters who close late. A claim counts only from the named executor, in the request's mode, within its fuel, before its deadline and once; a request ends one way, and late only when no claim can count any more; room is never made by dropping a claim whose time runs or that is disputed; nothing is accepted before everybody had their time, or while a question or a challenge is open; no party and no single key settles a dispute.
   - A `*.tla.ts` in `specs/tla` is a model in TypeScript. `tla-specs.test.ts` compiles it with the code that it names, in a folder of its own, and checks it. Its `*.controls.json` lists for each rule a change of the code that leaves it out, and the invariant that must then be violated.
   - `SequenceProofComposition.tla` requires local qualification of the current program semantics in addition to cryptographic validity and source coverage. A frozen historical receipt does not qualify changed native authorization semantics.
   - Five models describe the coming runner, in which every topic with topics below it is a kernel. They are models of a design, and no code follows them yet:
     - `WritePhases.tla`: one entry goes through `admit` from the root down, `run`, and `settle` up again. What `admit` wrote stays, the rest counts together or not at all, each topic runs at most once in each phase, and a condition from above holds whatever stands below.
     - `SideBySide.tla`: entries run ahead and side by side give what one after the other gives, and those that share nothing written go in either order. A share of a limit follows what was asked for, doesn't swing, and a late entry changes nobody's admission in the next window.
     - `RootStep.tla`: a step of the log's signers replaces a broken root program that can't hinder it. What is final stays, and what `admit` wrote is as final as its entry.
     - `ProgramTable.tla`: a topic's program, state and end are changed only from above. A condition that asks for a vote has no detour, until the members agree to change what asks them or the signers exchange the root's program.
     - `ProgramNotice.tla`: the runner holds the notice of a change, so nothing about a topic changes sooner than announced, whatever the programs above it are and also after a step of the signers.

2. **Layer 2 — Off-Log Cryptographic Protocol Models (`specs/crypto/`, run via `pnpm verify:crypto`):**
   - Tamarin model `group_lockbox.spthy` and ProVerif models (`hidden_authors.pv`, `mlkem_secrecy.pv`, `link_key.pv`, `opaque_partition_settlement.pv`). Native Tamarin 1.12.0/Maude 3.5.1 and ProVerif 2.05 check four lemmas and eight ProVerif obligations across five files, plus controls with an unchecked lockbox suite, a missing digest comparison and an unopened link record, including blind-host opaque group-partition settlement secrecy & binding (`opaque_partition_settlement.pv`). The runner requires tools and successful proof outcomes, not just process exit codes; the dedicated CI job installs pinned, checksum-verified official tools. The models use distinct device roles, require ML-KEM-768 and include reachable decryption lemmas to guard against vacuous secrecy. The pure ML-KEM model states ideal-primitive secrecy without a classical component. These are symbolic abstractions, not proofs of the complete implementation. See [model scope, installation and results](../specs/crypto/README.md).
3. **Layer 3 — Implementation Equivalence, Security Islands & Byzantine DST (`@chronolog/verify/reducer`, `@chronolog/verify/dst`):**
   - `log-rtc-signaling.property.test.ts` runs page-log WebRTC signalling (`logPeerSignaling`, under `connectLogPeer` and `connectWorkerLogPeer`) between two members, each with the real signal engine (`LogSignals`), over a relay that drops, duplicates, delays, rewrites (the same frame signature over another body, sequence or nonce), impersonates (a member's name in a frame another device signed, or a non-member's own frame) and replays every frame it saw, earlier attempts included: what either attempt's signalling yields is an in-order subsequence, without repeats, of what the other member sent in that attempt, and over a relay that only duplicates and delays in order every message arrives.
   - `log-peer-mesh-scale.test.ts` runs the page-log peer mesh with twelve members on an in-memory WebRTC network: the links equal the ring overlay the members compute, each member has at most eight, and a fact crosses the ring in several hops while every other member's service pull is paused.
   - `run-requests.property.test.ts` runs `chronolog/builders` on random requests, claims, questions, challenges and votes with dates in any order, against a second writing of the rules that shares nothing with the program, and compares each answer, state and sanction. On whole logs a claim dated back after the voters closed is refused, and devices that folded along, from a checkpoint and all at once have the same state.
   - `run-axioms.property.test.ts` compares the program that holds hidden runs to axioms with another reading of the same axioms, on random inputs, outputs and axioms.
   - `rust/core/kept-code/tests/linked.rs` holds the linker of hidden proved programs to the one of Chronolog Rattle, byte for byte, on programs of each kind of instruction and refusal (`linked.json`).
   - `private-state.property.test.ts` runs the programs that are proved for private states on random notes and amounts: their commitments, roots and marks equal those of the TypeScript that the owner and the log use, sums are kept, and a run whose secret, key or way to the root has one other bit is refused.
   - `page-log-assumptions.property.test.ts` folds random multi-topic page-log writes with true, stale and `null` expected last writes and refused parts: each write is accepted iff every assumption names the topic's last accepted write in a reference model and its parts succeed, a topic moves only by an accepted write, and a reader resuming from an exported checkpoint decides every later write as the full replay does. `log-history-export.property.test.ts` exports random ranges of a public and a sealed domain (`exportHistory`) and checks them with `verifyLogHistory`: untampered, each verifies as exactly its range (one linked chain with all its entries); after any one change to a statement, an entry, a fact, an envelope, the authority chain, the takeovers or the genesis, it does not. `page-log-sql-branch.property.test.ts` runs random statement sequences (some refused) on SQL branches: a branch never changes the log, a merge while the topic did not move leaves it with the branch's exact database root on every replica, and a merge after the topic moved is refused whole. `authority-display-names.property.test.ts` runs random attested and open joins (with and without wrap keys and carried names), approval toggles, approvals, declines and renames: a join with a carried name is accepted exactly when the same join without it is and leaves the same registers apart from names, an accepted one names only the joining member (or its request while it waits), an approval gives the member its request's name, and replay reproduces every name. A guest fact with a `guest_name` part has exactly the standing of the same fact without it, plus the name only for a signed-in guest (valid credential): anyone's write is never named.
   - Experimental portable Wasm continuations (`wasm-continuation-prototype.test.ts`) compare automatically instrumented fresh-instance quanta with the original metered program, including numeric state bits, indirect calls, varying schedules, lifetime and renewable per-transition fuel, depth, metadata bounds and rejection of unsupported hidden state. These are isolated execution experiments, not accepted derivation profiles or verified ancestry. See [scope, commands and the next kernel gate](WASM_CONTINUATIONS.md).
   - Stateful & differential `fast-check` suites across `json-tree`, `vm-json-bridge` (lazy Proxy views + `Object.getOwnPropertyDescriptor` vs deep-frozen clones), `sqlite-cas` + `chronolog/rls` (`validateExpr` injection fuzzing, user-mode authorizer isolation, Merkle-paged VFS equivalence), and corrupt CAS mirrors.
   - Real Rust Stateright adapters execute the production `RaftHost` (raft-rs) and `BftHost` (Malachite), not independent toy consensus implementations. The bounded Raft run explores 1,241 unique states through depth 7 after an elected-leader/proposal seed, with reordering, loss, duplication and one crash. The BFT run explores 37,460 states through depth 7 with authenticated vote scheduling and crash/recovery; adversarial tests also cover equivocation, withholding, invalid signatures and unavailable candidates. These are bounded safety/reachability checks, not unbounded liveness proofs; see [precise bounds and commands](../protocols/README.md).
   - Reusable discrete-event `DstCluster` (virtual clock skew, partitionable/lossy/reordering network, sudden crash & cold store reopen, blind-host parity, Byzantine removed-admin forged snapshots, mid-replay CAS GC with late backdated ops, offline epoch rotation + reconnect rewrap) with closed-loop TLA+ trace validation.
4. **Layer 4 — Real Dependent-Type Lean 4 WASI Kernel (`@chronolog/verify/lean`, `specs/lean/`):**
   - Unbounded Lean 4 core theorems (`specs/lean/ChronologCore.lean`, Lean 4 v4.36.0) exported to `specs/lean/chronolog-core.export` (Lean export 3.1.0), on the fold order `(authorTime, factId)`, writes of another key group leaving a fold unchanged, the seal ratchet, snapshot trust with replay, checkpoint continuation, request-ledger preservation, authenticated read witnesses, fenced atomic publication, effect-delivery at-most-once safety and the decided prefix, retry and recovery laws for interrupted page folds (also when what an interruption names, such as whole content trees, guides each retry's fetch). These prove the stated abstract contracts, not source-level equivalence of the complete TypeScript/Rust implementation. The generated export is checked byte-for-byte by `pnpm verify:lean-export`, alongside reducer proof fixtures (`specs/lean/LedgerProofV1.lean` / `LedgerProofV2.lean` → `ledger-v1.export` / `ledger-v2.export`).
   - Real upstream Rust `nanoda_lib` v0.4.33 dependent-type Lean 4 kernel compiled to `wasm32-wasip1` (`specs/lean/wasi-checker/` → `packages/verify/wasm/nanoda-lean4.wasm`, SHA-256 pinned in `NANODA_VERIFIER_DESCRIPTOR.files`) and executed by `verifyLeanCertificate()` / `createLeanCertDerivationRunner()` inside fuel-metered `wasi-cas-v1` (both dynamic and zero-`fs` static precompiled `WebAssembly.Module` paths).
   - A program written in Lean comes with a proof that it keeps what somebody else fixed (`specs/lean/program/` → `packages/verify/wasm/lean-program.wasm`, `@chronolog/verify/lean-program`). `lean-program spec` pins the statement and every declaration that it, the kernel or a runtime goes by. A reducer runs `check` through `chronolog:derive`, and gets the program as the kernel read it or the reason for a refusal. `lean-program.test.ts` checks that a release with another proof, another meaning of a pinned name, an axiom or no theorem is refused, and that the program is the same however its export was written.
   - `lean-second` (`specs/lean/second/` → `packages/verify/wasm/lean-second.wasm`) has another kernel, [con-ron](https://github.com/leanprover/con-ron), look at the proofs of the same export. It shares no code with nanoda. It says only that the proofs are proofs, so a log asks it beside `lean-program check`. What it computes by itself, such as `Nat.div`, it takes only with the proofs that it rests on, so an export that leaves out proofs of pinned theorems keeps those.
   - The verifier checks the exact source tree or its authenticated salted commitment, including when two trees have the same entry file. For reducer `lean-cert` proofs, `nanoda-lean4.wasm` checks both theorem namespace (`Chronolog.Verified.<exportName>.*`) and `BIND_CONST` string definitions (`Chronolog.Verified.<exportName>.contractHash` and `bodyHash`) inside the type-checked export. Note on scope: Stage A currently checks `//@` contract + normalized body hash linkage to the Lean export rather than performing a verified TypeScript-to-Lean AST translation; semantic equivalence between JS body and Lean model remains under reviewer/quorum audit unless a future verified translator is pinned as `translatorRef`.

### Verification commands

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
| `pnpm verify:formal --json artifacts/formal-summary.json` | All symbolic proofs, and Lean with all exports |
| `pnpm verify:grants` | The laws of the conditions on which rights rest, proved in Lean over the Rust of `rust/core/grants` that the rights module calls. It needs `AENEAS` (charon and aeneas) and `AENEAS_LEAN` (their built Lean library), so the formal workflow does not run it; `verify:all` does |
| `pnpm verify:crypto` | Every declared lemma and query with matching native results, plus the negative controls |
| `pnpm verify:lean` and `pnpm verify:lean-export` | Core proofs, then warning-checked compilation and exact regeneration of the core, ledger and native-memory exports |
| `pnpm test:fast` | Serial run of every Vitest file |
| `pnpm test:fuzz` | All fuzz and chaos suites, including the peer-session multi-replica scenarios, on new random draws. `pnpm test:fast` includes them |
| `pnpm test:protocols` | Rust tests of both engine cores (step ABI, checkpoints and the Stateright models) and of the WASI proof core (its file namespace) |
| `pnpm test:verify-determinism --require-browser` | Two independent Node processes and real Chromium with identical observations and verification outputs |
| `pnpm test:quickjs-stack --require-all` | Identical stack boundaries on Node, Chromium, Firefox, WebKit and workerd. A missing host fails the check |
| `pnpm test:paused-reads --require-all` | One log on Node and on two devices each in Chromium, Firefox and WebKit, one that pauses a step where it lacks content and one without `WebAssembly.Suspending` that starts it again: same state, fuel, outputs and reads. A browser that is missing or can't pause fails the check |
| `pnpm exec tsx tools/test-worker-webrtc-endpoint.ts` | Chromium: Worker RTC endpoints, and audio and video through the sealing of a link's media (right keys, keys of another link, new keys, end) |
| `pnpm test:session-webrtc` | Real Chromium worker and native peer, reconnect, host shutdown, offline writes, content, signals, local reopen and checkpoint |
| `pnpm verify:all` | Commit checks, all four layers, the full serial suite including fuzz cases, protocol and browser checks and the build |

The [formal workflow](../.github/workflows/crypto-verification.yml) runs the native proofs when they or their tools change, and weekly. The TLA+ models, the certificate checks and the independent WASI checker are ordinary Vitest files. A missing tool, stale export or failed control fails the run. The diagnostic options `verify:formal --skip-crypto --skip-lean` and `verify:crypto --allow-missing-tools` cannot qualify a change.

The [quality workflow](../.github/workflows/ci.yml) separately runs every Vitest file, consensus engine Rust tests, packaging and benchmarks, and on pull requests the portable runtime on macOS; a release runs the tests on Linux, macOS and Windows, and publishes once Linux and Windows pass. The ordinary test run treats all unhandled errors as failures. The [browser workflow](../.github/workflows/webrtc.yml) requires all three browsers and workerd. It retains the four-phase consensus report and the WebRTC session report. CI also exercises WebKit storage, post-quantum interoperability and, on matching paths, reproducible builds of SQLite and of the receipt checker. The local command cannot reproduce all runner operating systems.

### Review by variant

For each affected row, describe the invariant, an accepting case, a case that must fail, and the observed result. A changed rule needs an ordinary test that fails without it, at the assertion that states the rule. Preserve seeds and minimized failure traces. Include a reason for each excluded variant.

| Change | Variants to compare |
| --- | --- |
| Interpretation, partitions and checkpoints | Reordered arrival, incremental work vs cold replay, trusted checkpoint vs trust off, missing resources and recovery |
| Authority, groups and publication | Public and private, member and revoked reader, blind and full replicas, tree and flat powers, distinct epochs, delayed or duplicate delivery |
| Execution, verification and seals | QuickJS and WASM, concrete and salted inputs, dynamic and precompiled kernels, advisory and frozen bindings, successful and refuted verdicts, exhausted budgets |
| Derivations, content reads and checkpoints | Lazy and eager: one log folded by an eager executing replica and by a lazy trusting one with no demand, whose costs (`session.costs()`) stay within the declared budget, then forced (observe, act, verify always) to the eager replica's state roots, outcomes, receipts and outputs, before and after reopening ([lazy replicas](LAZY_REPLICAS.md#verification)) |
| Consensus and transport | Raft and BFT, native and WASI, browser and Node, public and partitioned state, crash before and after persistence, stale acknowledgments and cold reopen |

### Guest commands, process snapshots and local branches

- **Authority and claim reuse:** `DerivedCommands.tla` checks the current authority cut: only a
  holder of `decide` claims, a power that reaches a key only through its sign-in needs a verified
  credential, and a ban wins over every power. The cached result is not a power. Layer 3 bans
  a claimant before a repeated invocation and compares a warm claims-only reader with a reader
  restored from a trusted checkpoint. Previously settled results stay intact; both readers wait
  for eligible evidence for the next invocation. `log-application-derive.test.ts` counts the real
  WASI descriptor runner across simulate, submit and inline claim preflight, and distinguishes
  changed input from an exact match. Matching uses the existing intent and read validation; it adds
  no settlement transition or exception to independent claim verification.
- **Data commands and ACLs:** `log-guest-writes.test.ts` compares ordinary VFS, SQL and process
  commands with SQL DDL and process gateway commands that remain privileged.
  `log-solo-join.test.ts` joins a page with no other device online: on an open page the join
  resolves and the first write is accepted at once. On a private page whose host answers the join
  with the keys it seals the device (Tendriller's central access), the device reads at once and asks
  for no lockbox, even when a sync runs mid-join. On a page with a checkpoint whose bundle read is
  held (the device's content store waits), the join still resolves, the first write is accepted and
  reaches the host while the domain is held, and once the read is released the data comes from the
  checkpoint.
  `log-admitted-input.test.ts` types into a process a guest forked and was admitted during, before
  and after the admission reaches the guest and across a reload before the input reached the host:
  the input is accepted and final, and both tabs, both reopened stores and a cold replica hold it. The seeded
  `vfs-acl.property.test.ts` oracle distinguishes signed-in guests, anonymous guests and admins on
  a public page. Sandbox tests cover direct and staged ACLs, ancestor deletion/moves, conflict
  targets, UTF-8/padded base64, sparse growth and CAS size. These checks are reducer-local, not new
  roles, replication paths or powers to read. The page-log guest feature remains public-only; it does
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

### Production consensus cores and Stateright

The Rust protocol crate uses the production raft-rs and Malachite transition engines in both
the step machine and Stateright exploration. Models expose explicit persistence completion,
message scheduling, timers and recovery; they do not replace either consensus algorithm with
a separate TypeScript model. The checked state counts and bounded schedules are listed in
Layer 3 above and in [the protocol README](../protocols/README.md).

The WASI reactor wraps one production Rust `StepMachine`; a yielded persistence effect must be
acknowledged after strict journal storage before any dependent transition can run.
`step_stateright.rs` explores that actual machine under bounded crash, durability and
acknowledgment schedules, including an unsafe publication-order mutation, and `bft_wire.rs` and
`step_abi.rs` drive it through the step ABI. `protocol-runtime-journal.test.ts` checks
the TypeScript journal. An engine model alone does not qualify what surrounds it. The drivers have
their own tests over a faulty network (`batch-voter.test.ts`, `crash-committee.test.ts`,
`committee-app-state.test.ts`, `committee-time.test.ts`), the lane has `sequence-header.test.ts` (one
header in TypeScript, the pinned verifier and Python vectors, some of them after a step, and attacks on it),
`sequence-runtime.test.ts`, `ordering-key.test.ts`, `settled-sequence-log.test.ts` and
`settled-sequence-committees.test.ts`, `settled-sequence.property.test.ts` compares sessions under
drops, partitions and crashes with an independent oracle, and `SettledSequence.tla` models the lane's
rules over batch times and authority cuts. It models neither a change that holds a batch back nor the application's state.

Selected TLA+ and Lean contracts remain explicit
abstractions; passing their checks does not prove refinement of all TypeScript or Rust code.
