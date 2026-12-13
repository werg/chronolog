# Chronolog architecture

Chronolog is a **local-first, programmable interpretation and deterministic execution runtime** for JavaScript, WebAssembly and edge runtimes. It turns any deterministic state transition function (a relational SQLite database with FTS5 and vector search, a pure WebAssembly kernel, a static web release) into a strongly eventually consistent, end-to-end encrypted, offline-capable replicated system.

- **Freely programmable and self-bootstrapping:** the genesis operation defines the rules by which later operations reduce state, including the rules for changing the rules: `$reducers` (code), `$admission` (membership, authorization and history admission), `$seals` (irreversible immutability), `$keys` (key groups), `$publications` (static releases), `$mounts` (cross-log dependencies) and `$builders` (build trust).
- **One Merkle-DAG content-addressed store (CAS):** code packages, directory trees, public and encrypted blobs, 4 KiB-paged SQLite databases, TreeKEM key trees, build derivations and attestations share one hash space with exact mark-and-sweep GC, one-round-trip subgraph pulls and untrusted HTTP mirrors.
- **Deterministic execution across JS and WebAssembly:** reducers run in QuickJS-NG with scoped package resolution, per-package capability attenuation and one deterministic fuel budget, or as instrumented pure WebAssembly (`chronolog:wasm`, `runtime: 'wasm-pure'`).
- **Challengeable derivations:** builds, page publications, state and control snapshots and notary checkpoints are one model: a pinned `chronolog-drv/v2` function over pinned (private: salted) inputs, vouched for by signed claims. Clients independently verify the computation and use their own output on a mismatch, and a quorum-confirmed `$builders` challenge sanctions the dishonest signer or the false challenger. See [Derivations, claims, challenges and sanctions](DERIVATIONS.md).

---

## Core Architecture

Chronolog structures its runtime around the CALM theorem (Consistency As Logical Monotonicity). A zero-key host holds no decryption keys and executes the exact same public rules as any other participant via the flow rule (a fold in label `L` reads only `public` and `L`).

### Sets, Registers, and Folds

- **Sets** (grants, lockboxes, claims, seals, retention refs) are monotone and need only the fact set.
- **Registers** (revocations, releases, routes, bindings, policy settings) are non-monotone and are stabilized once by an on-log **clock** (a settlement contract), avoiding per-evaluation VM rollbacks.
- **Folds** (`DomainFoldEngine`) retain total temporal ordering per domain for stateful application reducers, SQLite-CAS transactions, and CRDTs, plus a built-in atomic **`upgrade(topic, newProgramHash, migrationInput)`** command so binding activation, schema migration, and `verify(before, after, ctx)` postconditions commit or roll back together without creating a cycle with authority.

### Prolly Trees (`@chronolog/prolly`)

Authenticated sets, authority relation indexes, settlement deltas, and exported lookup views are stored as **prolly trees**: content-defined, history-independent Merkle search trees whose root depends solely on the entry set, enabling direct root comparison across peers/evaluators, O(Δ) diffing, and selective-disclosure inclusion/absence proofs (`verifyProllyProof`). Relations declare either `hash-keyed` proofs (default for revocations and capabilities, bracketing opaque SHA-256 digests with zero plaintext disclosure) or `order-keyed` proofs (for range queries).

### Unified Datalog Authority (`@chronolog/datalog`)

Membership, capabilities, delegation, settlement verification, publishing rules, builder trust, fuel budgets, and trust axes are expressed in one deterministic, stratifiable Biscuit-style Datalog language specified in [Datalog Formal Specification](DATALOG_SPEC.md). Three evaluators obey a strict normative parity law producing bit-identical relation tuples and prolly-tree `authorityRoot`s, and the jet refuses (`DatalogJetUnsupportedError`) what it cannot reproduce. Fuel is normative only for the reference: its from-scratch `UsageVector` defines the `vm:fuel_exhausted` boundary, the incremental evaluator matches it on its first apply, and the WASM jet runs the same semi-naive, hash-indexed algorithm and counts exactly its `sqlSteps` component, not the whole vector ([spec §6.2, §7](DATALOG_SPEC.md)):

1. **Reference Interpreter** (`packages/datalog/src/reference.ts`),
2. **SQL/DBSP + DRed Evaluator** (`packages/datalog/src/sql-dbsp.ts`) for incremental Z-set maintenance and recursive deletion, and
3. **Rust Pure-WASM Authority Jet** (`packages/datalog/wasm/authority-jet.wasm`, `packages/datalog/src/wasm-jet.ts`) for standard presets (`attestedAdmission`, `openAdmission`, `multisigAdmission`, `settlementAndHistory`, `publishingAndBuilders`, `fuelAndNotifications`, `paranoidAxes`). Constrained serverless hosts (`tier: 'worker'`) allow statically bundled jets and fail loudly with `authority:unsupported_ruleset_on_worker` on custom or dynamic WASM predicate rulesets.

### Height-Stratified Clocks & Monotonic Takeover Fences

`DomainSettlementTracker` (`packages/kernel/src/consensus-state.ts`) models sequencer, Raft CFT, Tendermint BFT, external notary, and clockless domains under one settlement contract:

- **Height-stratified verification:** statement `h + 1` is verified strictly against committed state at height `h`, pinning exact dependency links (`maxLinkLagMs`).
- **Monotonic `recoveryFence`:** revoking a standby/recovery principal advances `recoveryFence`, preventing a revoked standby from resurrecting itself by anchoring a timed takeover at an earlier height (`TAKEOVER_BELOW_RECOVERY_FENCE`). Only revocations and governed takeovers move the fence (a sequencer's signed `recoveryFence` is ignored), and the fence never binds a governed takeover.
- **Anchored, clock-checked takeovers:** a takeover's `predecessor` must be the statement held at its anchor (an anchor no longer held fails closed). A timed takeover goes on only from the tip and is measured on the verifier's own clock (`applyStatement(…, { nowMs })`), never on the time the standby signs; without a clock it is refused. Contracts need `1 ≤ threshold ≤ n`, a strict majority for Raft and more than two thirds for Tendermint committees (`settlementContractProblem`).
- **Conflict safety & supersession:** competing valid takeovers at the same `(preTakeoverEpoch, anchorHeight)` halt advancement (`takeover-conflict`); old-epoch statements arriving after a takeover are fenced as `superseded` without falsely slashing an honest partitioned primary, and a deposed epoch's equivocation is kept as evidence (`deposedEquivocations`) but never halts the current epoch; a governed takeover can always move a halted domain on; and `protectCertifiedPrefix` blocks weaker takeovers from rolling back certified committee prefixes that released irreversible effects.

### Sovereign 3-Layer Fuel & Gas

Resource accounting in `@chronolog/kernel` separates measurement from pricing (`packages/kernel/src/fuel.ts`):

1. **Deterministic resource vector (`UsageVector`):** fixed logical counters (`wasmOps`, `jsTicks`, `sqlSteps`, `pageReads`, `pageWrites`, `casBytes`, `bytesHashed`, `sigVerifies`) charged identically by native jets and instrumented WASM.
2. **`CostSchedule` & parameterized `SovereignFuelMeter`:** one schedule, the same on every replica (`DEFAULT_COST_SCHEDULE`), weights each counter and sets `perFactMaxFuel` / `perStatementMaxFuel`, while verifier-local `verificationMaxFuel` ceilings (`VerifierFuelCeilingError`) bound untrusted replay work. A replica-local schedule or fee hook would let differently configured replicas disagree on `vm:fuel_exhausted`, so neither exists.

### Derivations & Clean-Fork Reconstruction (`@chronolog/derivations`)

`@chronolog/derivations` provides ML-DSA-65 signed claims (`signClaimFact`), challenges (`signChallengeFact`), quorum/replay/spot-check evaluation (`evaluateClaimFacts`), and **disclosure-scoped clean-fork reconstruction** (`reconstructCleanForkDb`). Rather than re-encrypting raw SQLite-CAS pages—which can leak deleted rows in freeblocks, unallocated page space, or FTS shadow tables—clean-fork reconstruction copies only permitted live schema, rows, indexes, triggers, and FTS tables into a brand-new empty SQLite-CAS database, guaranteeing zero residual deleted bytes in the child's CAS closure.

### Content-Intrinsic Negentropy

- **Intrinsic-keyed Negentropy (`packages/kernel/src/negentropy.ts`):** `NegentropyReconciler` reconciles fact sets strictly by content-intrinsic `(authorTime, factId)` (or `(0, factId)` under Hardened Metadata)—never by local or sequencer positions—guaranteeing identical range boundaries across offline P2P peers and hosts. Ids are 64 lowercase hex; a range fingerprint is `sha256(Σ ids mod 2^256 ‖ count)[0..16]` (`negentropyFingerprintOfSum`, shared with the persistent `NegentropyIndex`). It is unkeyed, so someone able to mint many accepted facts could grind two equal-sum sets of their own facts that peers then skip; a session-keyed fingerprint needs a nonce field the `v: 1` message lacks.

The unified barrel `@chronolog/peer-session` exports `LogService` and `LogSession` (1-RTT boot, self-admission, prolly-proof verification, offline sync, and encrypted notices) alongside `@chronolog/prolly`, `@chronolog/datalog`, `@chronolog/kernel`, and `@chronolog/derivations`; see `examples/walkthrough.mjs`. `LogService` takes only public data and callers' own signed facts and requests: the creator builds a genesis against the service's sequencer key (`createLog`), and admissions, rotations, pseudonym lists, bad notices and imports are signed authority facts built on the caller's side (`admitPrincipal`, `rotateGroupEpoch`, `removeMemberAndRotateGroup`, `addGroupPseudonyms`, `reportBadNotice`, `confirmBadNotice`, `activateForeignImport`, `publishCheckpointClaim`), each taking any `LogServiceApi`. `LogService` keeps everything in its `BytesStore` and commits each call's writes in one batch, so `@chronolog/peer-session/log-service` hosts it without a journal: `openLogServiceHost` over a store (`createSqlLogStorage` for any SQLite) goes on at once after a restart, loading each log's head records (genesis, authority registers, each domain's tracker snapshot and tip) when the log is first used, never its history; `createLogServiceHandler` serves `LOG_SERVICE_METHODS` over HTTP (`POST <prefix>/<method>`, wire JSON), and `connectLogService` is the matching `LogServiceApi` client for `LogSession`. A genesis may name a takeover clause (`takeover: { governedSigners, governedThreshold, timedStandbys?, timedDelayMs? }`, hashed into the log id): a log of any length moves page by page (`transferLog` drives it): the outgoing service's `exportLog` (requests signed by a governed signer, timed standby or admin) freezes the log at its latest authority statement for `HANDOVER_FREEZE_MS` after each page, so every page reads the log as of that anchor; a takeover statement (`createTakeover`, `signTakeover`) goes on from it; the successor stages the pages (`beginAdoption`, `adoptRecords`, indexing facts as they arrive) and pulls the CAS nodes it lacks by hash (`adoptCasNodes`, `exportCasNodes`), and `completeAdoption` opens the log only once the anchor, the rebuilt authority root and every domain tip check out (`abortAdoption` drops a staged attempt). Each request carries at most `HANDOVER_PAGE_BYTES` (1 MiB) of records or nodes; subscriptions and undelivered notices move with the log. `noteTakeovers` tells any service of the chain, so a superseded sequencer stops sequencing (`LOG_HANDED_OVER`) and serves the chain to its readers. Each domain's facts sit in a persistent Negentropy index (`NegentropyIndex`, a B+tree with per-subtree counts and id sums), so a reconciliation round reads O(height) nodes and answers exactly as the in-memory `NegentropyReconciler`. Boot responses, group-epoch proofs and import facts carry the takeovers, so thin clients and importing logs follow the chain (`sequencerChainOf`, `statementInChain`); statements the superseded sequencer signs past the takeover's anchor are void. A sequencer the log trusts to attest sign-ins (`trustedIssuers`) hands that role to its successor, and `exportCasNodes` reports nodes it never held as `absent`, which the successor stops asking for and does not retain. `submitEntries` sequences up to `SUBMIT_BATCH_ENTRIES` facts of one domain under one statement (one delta tree, one signature); `LogSession` pushes its outbox that way. Reads come in whole statements: `pullAfter` pages of at most `PULL_PAGE_ENTRIES` (`more` says whether to go on) and boot deltas of at most `BOOT_DELTA_ENTRIES` per domain start and end on statement boundaries, carry the takeovers, and the session takes an entry as settled only under a statement signed by its epoch's sequencer whose delta root it recomputes from the entries. `getStatement` reads one statement by height (`publishCheckpointClaim` signs over it). A device whose clock is off takes the service's time from `boot` (`nowMs`), or from `info` after a request refused as stale, and signs in it. The session keeps each domain's settled prefix applied and extends it, so a sync costs the new facts, not the history.

A service that lost a log's store (or deleted the log, `deleteLog`) but kept its sequencer identity gets the log back from a device that holds its whole history. Devices keep every statement and settled entry they verified (`LogSessionStore` under `lsh/<logId>/`: a public fact by reference to the fact they keep, an envelope whole) and link statements that settle no entry (a domain's height 0, exported views, authority link heights; `pullAfter` returns `tipHeight`), so a replica that pulled from position 0 holds each domain's chain from height 0 (`LogSession.canRestoreHost`). When the service answers `LOG_NOT_FOUND` (`LogApplicationStatus.hostMissing`), `LogSession.restoreHost` (or `LogApplicationSession.restoreHost`) drives `restoreLog`: `beginRestore` (the genesis must hash to the log id and its sequencer chain, with any takeovers, must end at this service; refused while the log is open, adopted or holds records), `restoreRecords` pages per domain, the authority's first, and `completeRestore`, all signed `restore_log` requests. Every statement must be the next of its domain, signed in the sequencer chain, naming its predecessor, settling the positions that follow on with its delta root recomputed from the entries, and linking a staged authority statement; the settlement tracker takes it as the service did, the authority facts are replayed at their statements' times, and every committed authority root is rebuilt. Nothing is re-signed. Anyone may stage history (only the log's real history passes); only an admin of the restored authority opens it, and new statements chain onto the restored tips. Lockboxes (each member stores its own again; an admitter seals the rest), subscriptions and queued notices, exported views, checkpoint claims, content and the ingress window are not restored, and statements the service signed after the replica's last sync are lost with it.

The same kept history answers observers. `LogSession.exportHistory` (`LogApplicationSession.exportHistory`, also over the owner port) exports a domain's statements by height, or facts by id with the statement that settles each and that statement's entries, plus the genesis, the takeovers and the authority's chain from height 0 through the height they link (`LogHistoryExport`, `chronolog-log-history/v1`; a sealed fact is disclosed as the exporting device reads it, a write still on its way carries no settlement). `verifyLogHistory(history, { logId })` checks it with no session, service or store, by the statement check restores use (`checkHistoryStatement`): the genesis must hash to the log id the caller pinned, every statement must be signed in the sequencer chain, statements at following heights must link (`chains` reports the linked ranges), entries must rebuild each delta root and carry their authors' signatures; the authority is replayed as a session folds it, so every entry carries its author's capabilities at its statement's authority link, and named facts are bound to their entries (`fact`; `envelope` when the verifier holds no key to open a sealed one: same author, author time, label, epoch and target). An exported range verifies as that range exactly when nothing in it was changed.

### Verified cross-log sharing

[Observations](SHARING.md) connect independently governed logs through exact pinned-program replay or qualified narrow sequence proofs. Every receiver verifies the computation; source disclosure and target permissions remain separate. Evidence joins by exact source coverage and can retract maintained permissions and dependent writes. Verified dependencies form a bounded, anchored DAG. Authority and outboxes use the common replay path; see the guide for disclosure, retention and proof limits.

### Delegated roles from another log

One log (a person's Home) can decide who holds roles on many others (its page logs). The Home publishes a `chronolog-delegation-view/v1` exported view (`LogApplicationSession.publishDelegationView`, `delegationViewEntries`): an `order-keyed` view whose entries are keyed `account:<accountId>` (the usual entry, since a page device keeps a different key on every page origin) or by a device public key (a native app or agent that keeps one key everywhere), each valued `{ role, expiresAtMs? }` in canonical CBOR. A page log imports it (`importView`: an `import` authority fact, declared with `bind` and the Home genesis) and an administrator delegates to it (`setDelegation(alias, maxRole)`, the `delegate` assertion; a proposal under a quorum; never `owner`).

The import fact carries what changed in the view since the cut the import holds (`grants: { set, removed }`, `delegationViewChanges`; the first import carries every entry) next to the Home sequencer's signed statement. The authority keeps the held cut's Prolly tree (`ProllyMemoryTree`), applies the changes to it in O(changed) hashing and refuses them unless the result is the signed view root. A change too large for one fact spans several: all but the last are `partial` and only staged (per author, so one relayer cannot spoil another's import), and nothing holds until the last completes the cut. A view holds at most `MAX_DELEGATION_GRANTS` (100,000) entries; the service serves its cuts in pages and, with `since`, only the entries that changed (`readExportedView`, `readDelegationImport`). So the page's registers hold the verified rows, `effectiveRole` stays synchronous and replay-deterministic, and the Datalog rules see delegated roles as `admitted` tuples computed by the same `delegatedRole` function. A device holds the strongest role the current cut lists for its key or for the account it signed in as (its attested join; under approval mode a listed account skips approval and the device is a `delegatedJoins` member, unless `approval_scope` is `every`), capped at `maxRole`. Any member advances the import to a later cut (`followDelegation`, or push delivery through `subscribeToForeignExport` / `processForeignExportPush`); a delegated import advances only with its grants and cannot be pointed at another source while delegated. A cut that drops a device or account drops the role (key groups it held go stale and rotate), a page's own `revoke_device` always wins, grants past `expiresAtMs` and cuts older than the delegation's `maxStalenessMs` lapse at the next authority fact, and a quorum never refuses a relayed cut as a lockout.

### Guardian recovery (trusted contacts)

A page log can name recovery guardians: people (or keys a downstream derives) who together, and only together, put a device that lost everything back into the log, without seeing application data and without being members. `LogApplicationSession.setGuardians({ guardians: [{ publicKeyHex, wrapPublicKey, label? }], threshold, role?, delayMs? })` (needs `admit`, and `admin` when `role` is admin; a proposal under a quorum; `role` defaults to this device's own, at most `admin`, never `owner`; `delayMs` defaults to `DEFAULT_RECOVERY_DELAY_MS`, a day) makes a fresh 32-byte recovery secret, derives the recovery keyring from it (`deriveRecoveryKeyring`: `deriveLogPrincipal(secret, 'chronolog/recovery-keyring/v1', { salt: logId })`), splits the secret `threshold`-of-N with Shamir's scheme and seals each share to its guardian's ML-KEM-768 wrap key (HPKE bound to the log, the keyring, the share index and the recipient), with an on-log commitment per share. One `guardians` authority fact admits the keyring as a reader member (with its wrap key, so every epoch's keys are sealed to it as to any member, rotations included; it holds every key group the recovery role holds) and sets the `guardians` register (threshold, keyring, role, delay, the setter's account, and each guardian's key, wrap key, share index, commitment and sealed share). Replacing or clearing the guardians removes the old keyring as `revoke_device` would (its key groups rotate) and drops pending requests. The keyring signs nothing but `recover`, and only `guardians` changes it (`AUTHORITY_RECOVERY_KEYRING`).

A new device calls `requestRecovery({ label?, attestation? })` (a `recovery_request` carrying its wrap key; any device the log has not removed) and shows its six-digit match code (`recoveryMatchCode(logId, deviceHex)`, a hash of the log and device key that every guardian computes alone). Each guardian, after comparing the code with the person, calls `approveRecovery(requestDeviceHex, guardianIdentity)` from a session of its own: it opens its share and reseals it to the requesting device (`recovery_share`). The authority accepts a share only from a listed guardian (`AUTHORITY_RECOVERY_NOT_GUARDIAN`; nothing else of a non-member guardian's has any effect), only for a pending request (`AUTHORITY_RECOVERY_REQUEST_UNKNOWN`) and only once `delayMs` of authority time has passed since the request settled (`AUTHORITY_RECOVERY_DELAY`). Until then live devices see the request (`recoveryRequests()`: label, ready time, shares answered, match code) and an admitter, a device of the setter's account or the requester cancels it (`cancelRecovery`, `cancel_recovery`). With at least `threshold` shares the device calls `completeRecovery()`: it opens and checks the shares, combines them, derives the keyring and signs `recover` as it (refused below the threshold, `AUTHORITY_RECOVERY_BELOW_THRESHOLD`, whatever the signer holds), getting the recovery role (an existing stronger role stays), the setter's account and its wrap key; it then adopts every key sealed to the keyring (`adoptGroupKeys`) and returns `{ role, keys }`. No other member needs to be online, and the request is used up. Requests cannot be crowded out: when the guardians name the setter's account, only a device signed in as it asks (one the log knows as that account through an attested join or join request, or one carrying a trusted issuer's fresh sign-in `attestation` of that account for itself; otherwise `AUTHORITY_RECOVERY_ACCOUNT`), so other accounts' devices cannot queue requests at all. Without an account (standalone apps) anyone not removed may ask, one pending request per device and at most `MAX_RECOVERY_REQUESTS` (32) per log; a full queue refuses new requests (`AUTHORITY_RECOVERY_REQUESTS_FULL`) and never evicts one, and only a request no guardian answered lapses, `RECOVERY_REQUEST_TTL_MS` (a week) past its ready time. Residual trust: `threshold` guardians colluding off-log rebuild the secret and read what the keyring reads; taking a role still needs the on-log request and delay the account's devices see.

### Page-log programs: config, effects, live views and direct peers

**Binding config.** A `bind` assertion may carry a `config` (`LogSession.bindTopic({ ..., config })`): plain JSON (`isBindConfig`: no bytes, non-finite or unsafe numbers, at most 32 deep and `MAX_BIND_CONFIG_BYTES`), signed into the binding and part of its program hash (`bindingProgramHash`; key order aside, one hash per value, and a binding without config keeps its hash), so a replica that folds the log runs the same program under the same config. The program sees it deep-frozen as `ctx.config`, in its own calls and when another program queries it. Each part of a multi-part write sees the fact's command parts as `tx.updates` and its own place among them as `tx.updateIndex`. Programs of one domain read and query each other's topics (`ctx.topic`, `ctx.query`, SQL `chronolog_topic`): the fold already hands a program only what its domain may read.

**Effects.** A page log has the same effect model as the v2 session (`createSessionEffects(app)`, also `app.effects()`): a program names an effect by `ctx.effectId(slot, generation)`, which derives from the request identity `(logId, application, scope, author, commandId)`, so a request retried under its operation id names the same effect; it records an intention `{ id, topic, payload }` a query of its topic returns. `bindLogEffects(app, config)` (`@chronolog/peer-session/effects`) binds the closed `chronolog/effects` program (`EFFECTS_PROGRAM_REF`) beside the source topic, in its domain with its import map, with the effect config as its binding config, and seals its `bind`. A member holding the config's capability records a reviewed release (`effects.request({ effectId, payloadDigest, destination })`); the program checks it against the source's intention and keeps the first release of an effect id. `effects.release(effectId)` hands out a `VerifiedEffectRelease` only from the domain's final prefix (`LogSession.queryFinal`: the settled fold when every fact it folded is inside the contiguous prefix this device pulled, so every replica holding it answers alike; its settlement is `{ kind: 'log-final', domain, height, position }`), only on an `arrival`-ordered domain, and only while the topic still runs the sealed effects program that answered. `effects.releases({ after, limit })` pages the final releases in the order the program recorded them (its `releases` query), which needs no history before a checkpoint. `app.deliverEffects({ sink })` is one bounded delivery pass (`deliverLogEffects`): it resumes every unfinished delivery record in the session's store (re-verified against the log), then delivers the releases for the sink's destination after the sink's durable cursor, which moves past a page only once each of its releases has a delivery record. With `createEffectDeliverySupervisor`'s records and a sink's idempotency key (`createTransactionalEffectSink` takes a page-log session too), a lost reply, a crash or a repeated pass never dispatches an effect twice. Residual trust: whoever may bind and seal decides which programs run, as for every page-log topic.

**Live views.** `createLiveView` follows any session with `readView()`, `onChange` and `onStatus`: a v2 session, a `LogApplicationSession` or its port client (`connectLogApplication`). Its snapshots carry the session's own revision type (`LogRevision` on a page log; persisted snapshots skip provisional ones) and its status type. `createViewStore` keeps drafts and retained operations by `(applicationId, author, opId)`, which a page-log operation's `inspect()` gives.

**Direct peers.** `connectLogPeer(app, { peer })` (`@chronolog/peer-session/webrtc`; `connectNativeLogPeer` in `/webrtc-native`) opens a WebRTC connection to another member, both sides calling it with each other's key (the lower key offers). The rendezvous runs over the log's signals (`rtc` topic, sealed under the log key on a private log). Every message travels in a signal frame the sending device signs with ML-DSA-65, bound to the log and the recipient. Inside it a hello exchange fixes both sides' fresh nonces, and every message names both devices, both nonces and its sequence number, and is taken only from a current member. The service only relays: dropping or replaying signals can stop a connection, never splice into one, since the signed SDP carries the DTLS fingerprints. The connection gives `session.streams` (`app:*` data channels), `session.media` (tracks, renegotiated in-band over the connection's reliable lane), `live` (disposable frames) and `facts` (a reliable lane for the fact protocol). A session in a browser Worker, where there is no RTCPeerConnection, calls `connectWorkerLogPeer(app, endpoint, { peer })` instead: it signs and signals in the Worker, and the page that serves `serveWorkerWebRtcConnections` on the endpoint holds the RTCPeerConnection, its tracks and data channels, and lists the connection (`peers()`, `onPeer`); the signing key never leaves the Worker. With the `peers` open option the session runs a mesh itself (`app.peers`): it links online readers found through presence, reconciles and pushes facts over the links, and routes signals over them, with the service as notary and fallback relay. See [Peer-to-peer page logs](PAGE_PEERS.md).

### Page-log revisions, events, SQL branches and late bindings

Every domain fold keeps each topic's last write: the fact id of the last write accepted on it (`DomainFoldEngine.getTopicLastOp`), committed in the domain's state root and carried by checkpoints (`DomainFoldState.lastOps`). A read view gives it (`LogReadView.topicLastOpId(topic)`, `null` while no write changed the topic), and a write may assume it: `LogApplicationSession.submit({ updates, assumes: [{ topic, lastOpId }] })` signs the assumptions into the fact (`UnsignedFact.assumes`, at most `MAX_FACT_ASSUMPTIONS`, topics of the write's own domain, else `ASSUMPTION_CROSS_DOMAIN`). Wherever the fact folds (provisionally, then in settled order on every replica), a topic whose last write is no longer the assumed one refuses the whole write (`ASSUMPTION_FAILED:<topic>`), so it never applies over a change its author did not read. `simulate` takes the same assumptions.

The fold keeps each author's last accepted write in the domain too (fact id and effective time), committed in the state root and carried by checkpoints (`DomainFoldState.authorLastOps`). Programs read both through `DomainFoldContext.foldHeads()` (`ReducerInvocationInput.foldHeads`): `ctx.topicLastOpId` and SQL `chronolog_topic_last_op`, `ctx.authorLastOpId`, `ctx.authorLastOpTime` and SQL `chronolog_author_last_op` answer fact ids, the ids `assumes` and `topicLastOpId` use. A program sees its own write's fact id as `tx.factId` (every part of a multi-part write shares it; `tx.opId` is the intent id), so it can compare the two. Inside a write they give the heads before it, in a read the heads of the read's state. A page log keeps no outcome per fact as state (a checkpoint carries none), so `ctx.opOutcome` and SQL `chronolog_op` fail with `op_outcome:unavailable` there rather than answer. An ephemeral topic keeps no heads, so its programs get `fold_heads:unknown` for every lookup. SQL `chronolog_tx` answers as `tx`: its `op_id` is `tx.opId` and its `fact_id` is `tx.factId`. On `TopicKernel`, which names writes by operation id, `fact_id` is the operation id (`op_id`, `tx.opId`; `tx.factId` is absent), so in both engines `fact_id` is the id `chronolog_topic_last_op` names the write by once it is accepted.

A read view lists the writes its revision folded (`readEvents({ topics?, cursor?, limit? })`): one event per update with the write's fact id (`opId`), request id (`operationId`), author, author time, topic, command, payload, outcome and settlement (`null` while provisional), settled writes in the order the service settled them and provisional ones after; the cursor pages within that view (`LogSession.foldedCommands`). A domain that started from a checkpoint lists the writes after it.

`LogApplicationSession.forkSql(topic)` opens a SQL branch of a `chronolog/sql` topic: an isolated candidate of the topic's domain (`LogSession.openCandidate`, the engine `simulate` uses) at this device's local cut. Its state is always `chronolog/sql` folding the branch's statements as one `exec` write onto that base, so authority, row-level security and constraints apply as on the log and a refused statement leaves the branch as it was (`SQL_BRANCH_REFUSED`). That is the topic's own program when it is bound to `chronolog/sql`; a program composed over it (one that takes no raw `exec`, applying reviewed proposals instead) runs, in the candidate only, as the `chronolog/sql` its binding imports, with the binding's config (a topic whose binding imports none: `SQL_BRANCH_UNSUPPORTED`). Merging is then the topic's own program's call. `diff()` lists rows inserted, updated and deleted per table (keyed by rowid) and the changed pages; `toProposal()` adds the row guards (`based_on_row` by `_last_op_id` stamp, else `row_matches`) a reviewed apply carries. `merge()` submits the same write assuming the topic's last write at the base, so a merge that applies leaves the topic exactly where the branch is (the same database root unless the program writes the transaction's own identity, as row stamps do); `merge({ guard: 'rows' })` applies when the rows it changed are still as they were, after other writes.

Topics are not fixed at genesis: an administrator binds a new one later (`LogApplicationSession.bindTopic({ topic, module, domain?, imports?, initialState?, config? })`, the `bind` assertion; `domain` defaults to the topic's own, else the log's default domain or its only one). Each device folds the binding at the authority height it settled at, and the topic shows in read views (`topics`) and takes writes from then on. A member names itself with `setDisplayName(name | null)` (the `display_name` assertion: any member, only for itself, kept for its account when it signed in with one, else for its key); `members()` returns it as `displayName`. A join may carry it (`join({ ..., displayName })`, the join fact's last part): the joining member's at once, or shown with its join request and the member's once approved; the name never decides admission. A member may always stay anonymous: it joins without a name, or clears it (`setDisplayName(null)`). A signed-in guest may write under a name (`writeAsGuest({ ..., displayName })`, a `guest_name` evidence part beside its credential), which programs see as `tx.guest.displayName`. Programs see the account a write was signed in as as `tx.account`: a member device's account (every device of one person carries the same one), or a signed-in guest's; it is absent for a device that joined without an account and for anyone's write.

---

## 1. Exact Inputs, Pinned Interpretation and Complete Revisions

A log receives an unordered set of standalone ML-DSA-65-signed facts. A root log's identity is its genesis hash; a fork extends that identity with signed fork origins. Every operation signs its target `logId`, and state-defined admission decides whether the destination accepts selected source logs. Ordinary facts carry no causal parent links. Replication reconciles sets and fetches referenced CAS subgraphs; arrival order has no semantic authority.

The runtime gives this fact set an explicit meaning in three steps:

| Object | What it commits | What does not change it |
| --- | --- | --- |
| `InterpretationInput` | Exact canonical fact cut, log/topic, pinned definition, imported evidence/views, baseline and proposal context. | Fact discovery order and duplicate delivery. |
| `ExecutionPlan` | Exact command sequence, execution definition, semantic base, immutable context and limits. | Local cache layout or checkpoint frequency. |
| `TopicRevision` | Input and plan identities, complete state, outcome and effect commitments, and visibility. | Additional equivalent evidence or where that computation is accepted. |

`genesis.interpretation` pins a CAS module and export. The production QuickJS runtime executes its `derive` method with explicit facts, imported views and proposal context. The default `chronological` program orders by `(authorTimestampMs, author, opId)`. `proposalOrder` takes an explicit sequence from proposal context. Custom programs may select and order exact available facts; unknown or duplicate command references are rejected. The chronological native index is an optimization for the pinned standard program, with equivalence coverage against that program.

The current kernel represents one application owner as topic `application`; its named state components retain their existing reducer bindings and privacy partitions. This is not a claim that independently governed topic owners or a validator network are already created automatically by `ApplicationSession`.

`ctx.views` is an immutable part of the execution plan. The same production candidate pipeline serves replay, simulations and conflict alternatives, and copy-on-write storage keeps simulation effects isolated. A complete revision exists only when the exact plan has finished; missing inputs remain resumable dependencies rather than rejected commands. Checkpoints bind the exact plan, so a changed selection or context cannot silently reuse a different computation's prefix.

### Authority and Messaging Are Pinned Programs

The qualified `authorityChronological` interpretation derives one immutable public authority context using the same logical-request classifier as execution. Its canonical command/query component reads that context without maintaining a second authority state. Public ordinary facts remain part of the authority cut because they can consume a later endorsement's request identity. Private facts cannot alter public authority. Missing verified facts leave explicit history requirements; an unavailable interpreter blocks new reads of its stale context.

The sealed outbox sender program uses ordinary admission, request binding, SQL state and named queries. A receiver verifies the source's executed `message` query and a ciphertext inclusion path. Delivery identity is the canonical logical effect ID, so a nonce alias cannot duplicate a message. The source and receiver have no native authority/outbox prepass, alternate retry ledger, contributor eligibility exception or history-filtering bypass. Genesis helpers compose the pinned programs while retaining friendly session APIs. See [verified sharing](VERIFIED_SHARING.md).

### Evidence, Authority and Protocol Safety

Verification produces an immutable capability; installation changes a separately fenced accepted frontier. `RevisionFrontierStore` requires explicit interpretation and execution claims, a complete continuation, and a matching predecessor/acceptance fence. Its atomic transaction installs the accepted relation and optional physical continuation pointer. Physical layout is excluded from semantic identity. Equivalent evidence and inherited assumptions join without changing the revision or accepted-relation identity. Conflicting execution roots for one plan, or different decisions for one protocol slot, are retained as conflict evidence and stop normal advancement.

Portable ML-DSA-65 evidence distinguishes replay, certified closure, Raft crash-tolerant decisions and Tendermint Byzantine-tolerant decisions. The verifier checks the reader's authenticated configuration, exact claims, phase, definition, input/output bindings and distinct signers. A signature over ordering never silently becomes a signature over execution. Raft uses a strict majority and explicit crash assumptions; Tendermint uses any equal-weight committee of `n` members, tolerating `f = ⌊(n−1)/3⌋` Byzantine members with a threshold of more than two thirds (`⌊2n/3⌋ + 1`). Certified closure does not claim unique agreement.

`ProtocolSafetyJournal` atomically persists protocol state and exact unsigned intents before signing. It persists each completed signature before exposing it, and records publication attempts before delivery. Identity fences and generations reject stale transitions. A verified accepted agreement can advance a monotonic `closedThrough` fence and archive finalized signing intents. New signatures at or below that fence are forbidden; exact old signatures and pending delivery obligations remain recoverable. Publication acknowledgments use fenced delivery metadata, so retirement during an in-flight delivery neither loses the retry nor recreates a malformed active intent. Active signing and transport limits bound unfinished work, rather than successful lifetime traffic.

Protocol safety state is separate from application continuation state. Restoring a continuation never restores votes, locks or a signing identity. Governance handoff verifies an outgoing proposal, successor readiness and outgoing terminal activation against one predeclared target anchor, avoiding a certificate-hash cycle. The native engines currently have fixed membership and epoch; live membership replacement uses a separately verified handoff rather than editing their configuration in place.

### Native Agreement Uses the Same Interpreter

The [`protocols` crate](../protocols/README.md) adapts actual TiKV `raft-rs` and Informal Systems Malachite engines. Both have bounded native JSONL bridges, with parent callbacks for strict persistence, original-message authentication, application validation and checkpoint acceptance. The binary hash and pinned engine version are part of the authenticated protocol configuration. The native child has no signing keys or implicit network/storage authority.

`NativeRaftReplica` and `NativeBftReplica`, available from `@chronolog/peer-session/native`, share `ProtocolRuntimeJournal` and `ProtocolInterpretationHost`. The common preparation service authenticates original operations, re-verifies observation evidence, evaluates the pinned interpreter and application through the production `TopicKernel`, and publishes a complete private CAS closure. Protocol values bind that proposal root, the resulting revision and its predecessor. Neither engine implements another application executor.

| Profile | Native agreement and application validation | Safe retirement and catch-up |
| --- | --- | --- |
| Raft CFT | Actual elections, append/match/commit and recovery run in `raft-rs`. Committed capsule pointers are independently replayed before execution attestations or the local executed watermark advance. | `checkpoint()` creates a real Raft snapshot only at an executed, certified application position. Lagging replicas receive it through Raft's `MsgSnapshot`; an arbitrary committed index cannot synthesize an application snapshot. |
| Tendermint BFT | Actual rounds, lock/valid-value rules and decisions run in Malachite. Each replica retrieves and executes a proposal before voting; original signed envelopes are authenticated again during recovery. | `advance()` compacts a completed height only after the application has accepted its certificate. The anchor retains the original proposal and distinct quorum precommits. `checkpoint()` and `installCheckpoint()` transfer that proof together with the portable application certificate. |

A native process cannot release dependent effects until the parent acknowledges the exact strict journal commit. The parent then signs retained outbound intents and exposes stable retry bytes. BFT ingress coalesces identical semantic slots, rejects equivocation and bounds future-round admission. A `deferred` result leaves retransmission with the sender; it must not be acknowledged as accepted delivery. Unconsumed transport hints outside the documented round window can be discarded without discarding native locks or already signed obligations.

Ordinary native `acceptCertificate()` corresponds to a locally executed committed or decided position. A replica that must jump protocol positions installs a qualified checkpoint instead. The common checkpoint verifier checks the same fixed configuration and epoch, distinct signer thresholds, full interpretation and execution claims, and containment of the locally accepted fact cut. Ordinary successor adoption still requires the direct predecessor. Checkpoint adoption may skip intermediate positions, but must be strictly newer and cannot erase known conflicts. The store retains each exact acceptance identity and position separately, including when several positions select the same computation.

Checkpoint protocol state and application authority have separate durability steps. An incoming snapshot can be durably present while its application data is missing. In that state, native mutations and dependent output remain suspended; the accepted frontier and executed watermark do not advance. Once private dependencies become available, the host replays the full cut, publishes the complete continuation, atomically adopts its authority, and acknowledges execution to the native engine. Recovery repeats original evidence verification and resumes an interrupted acceptance. Revalidating an older retained snapshot never rewinds newer accepted state.

Public native replicas expose a frozen reader for their frontier. `PreparedInterpretation`, the common host, proposal/restore helpers, and their matching verification functions are exported from the same native package owner for applications that need controlled lower-level composition. Verification receipts are process-local capabilities protected by an owner-local brand. Across independently bundled packages or processes, transfer original `DecisionCertificate`, `ProtocolCheckpoint` and proposal bytes, then call the receiving host's verifier or acceptance method. A serialized receipt or a receipt minted by another bundle is not an authority shortcut.

The caller drives timers, delivers authenticated protocol messages, acknowledges accepted transport delivery, distributes certificates and replicates the authorized private CAS closure. Raft applications periodically call `checkpoint()` as accepted positions advance; BFT applications call `advance()` after accepted decisions. Active transcript, message and checkpoint byte limits are explicit backpressure/capacity boundaries. They do not silently truncate unfinished safety state. This native integration does not automatically create a validator network from `ApplicationSession`, and browser/WASI engine deployment remains a separate qualification target.

The end-to-end gate starts real child-process engines with real ML-DSA signatures and SQLite journals, checks missing-data suspension and checkpoint catch-up, and reopens physical state. Stateright checks use the same production engine adapters with bounded schedules and separately documented assumptions; they are not an unbounded proof of either consensus algorithm. See [verification scope and bounds](VERIFICATION.md#production-consensus-cores-and-stateright).

### 2. Shared Rollback and Replay over One CAS

Convergence is a property of deterministic reduction, not of bespoke merge algorithms:

```text
State  = Map<TopicName, StateValue>
Kernel : (State, Operation) -> State
```

- **Offline authoring:** devices sign and persist operations before any network I/O and materialize them locally at once.
- **Partitioned state roots:** each topic hash is recomputed only when the topic changes. Topic hashes combine into one root per partition (the `public` partition plus one per key group), and partition roots combine into the log's `stateRoot` (`chronolog/state/v4`); history digests work the same way. A blind host and every full replica agree on the `public` partition, whatever groups they can decrypt (`session.partitionRoots()`).
- **Changed plans:** the kernel compares exact command sequences and reuses only a valid common prefix. For the chronological program, a late earlier-timestamped operation rewinds and replays the affected suffix. A local open-profile success is provisional until the selected authority policy establishes acceptance ([measured chronological replay costs](PERFORMANCE.md#ordered-sqlite-insertion)).
- **One CAS object model:** every artifact is a canonical explicit-link `CasNode`, `hash = hashDomain('cas', cbor([bytes, sortedUniqueLinks]))`:

| Format | Purpose | Key Properties |
| --- | --- | --- |
| `chronolog-pkg/v1` | Scoped JS/WASM package | Multi-file POSIX tree, subpath `exports`, scoped `dependencies`, per-package `builtins` allowlist, optional `wasm` entry. |
| `chronolog-tree/v1` | Canonical directory tree | Sorted POSIX path to `cas:sha256-...` map for build inputs, `$publications` releases (`treeRoot`) and HTTP tree serving. |
| `chronolog-blob/v1` | Public chunked blob | 64 KiB leaves, 64-way fanout; the same hash for single-chunk files and streamed assets. |
| `chronolog-enc-blob/v1` | Encrypted chunked blob | Chunks encrypted under a key-group epoch key in `private` CAS, pulled lazily over P2P. |
| `chronolog-keytree-dag/v1` | TreeKEM key tree | Structural-sharing ratchet tree for O(log N) group rotation, with subtree and leaf-directory nodes. |
| `chronolog-drv/v2` | Derivation | Pure `CAS -> CAS` spec: pinned `fn`, `inputs[]` (private ones salted per key-group epoch), canonical `params`, memory and fuel `limits`, `verifiable`; `quickjs-inline`, `wasi-cas-v1`, `chronolog-replay-v1` or `external` profile. |
| `chronolog-attestation/v1` | Signed claim | ML-DSA-65 claim binding `drvRef -> outputRef` (`kind`: `build`, `publication`, `state`, `control`, `checkpoint`) or an `audit` verdict on an output. |

### 3. Self-Describing Kernel, Scoped Packages & Pure WASM

State is a map of named **topics**. The control topic `$reducers` maps specifiers to hash-pinned ES modules or `chronolog-pkg/v1` packages and binds each topic to its reducer and, on private logs, to its key group.

- **Scoped resolution and attenuation:** QuickJS-NG resolves `pkg:<pkgHash>/<path>`, relative imports and per-package `dependencies` (two packages can depend on incompatible versions of a library). Each package receives only the builtins in its `builtins` allowlist (`chronolog:crypto`, `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`).
- **Reducer context:** reducers see deep-frozen inputs and a `ctx` with immutable plan `ctx.views`, `ctx.logId`, `ctx.topic()`, `ctx.query()`, `ctx.can(capability[, actor])` (on a log with Datalog authority, the grammar's words as `LOG_PROGRAM_CAPABILITIES` defines them: `reader` and `member` hold `read`, `writer` holds `write`, `publisher` holds `bind` (binds programs, publishes releases), `administrator` holds `bind` or `admin`, and `agent` is an agent account's device; `guardian`, `scope:<name>`, authority action names and any other name throw `capability:unknown`), `ctx.reject()`, `ctx.effectId(slot, generation = 0)`, `ctx.mount()` and `ctx.mountQuery()`. `Date`, `Math.random` and `Intl` are removed. `chronolog:crypto` is `crypto@5`: SHA-256, HMAC-SHA256, canonical application-effect identity, ML-DSA-65 and P-256 (`verifyP256(pub, msg, sig, 'der' | 'compact')`; the format is required).
- **One deterministic fuel budget:** `GenesisLimits.maxFuel` is required and part of the signed genesis (genesis builders fill in a default). One `FuelMeter` per call covers QuickJS, nested `ctx.query()` calls, host bridges (charged per byte), metered WASM and SQLite (VDBE steps and page reads). QuickJS also has a deterministic stack limit. The outcome is `vm:fuel_exhausted` or `vm:stack_exhausted` at the same point on every replica. A local wall-clock watchdog bounds explicitly unmetered calls; a timeout suspends progress and never becomes a deterministic command rejection. Unmetered execution requires the module hash in the signed `$reducers.unmetered` allowlist. A missing CAS node raises an uncatchable `MissingDependencyError` until it is fetched.
- **Instrumented pure WASM:** every module is rewritten once per hash with injected fuel metering, a call-depth cap of 1024, NaN canonicalization and a required memory maximum. SIMD, threads and other non-deterministic features are rejected (`vm:module_rejected`). Modules run from JS through `chronolog:wasm` (`invoke`, `invokeJson`) or as standalone `chronolog-wasm/v1` topic reducers without entering QuickJS.
- **Evolving or frozen rules:** binding `$reducers` to `adminOnlyReducers` or `attestedReducers` lets schemas and logic change at exact points in history, and unwinds cleanly on suffix replay. Leaving `$reducers` unbound (`frozenReducers: true`) freezes the rules permanently. Sealing any reducer in `$seals` freezes the whole import map; unsealed topics are then upgraded with direct `cas:` references in `$reducers.topics`.

### 4. Derivations, `$builders` & Trusted Mirror Caching

- **Permissionless evaluation:** `session.evaluateDerivation(drvRef)` runs a `chronolog-drv/v2` derivation deterministically against CAS and memoizes `drvHash -> outputHash`.
- **Trust for speed:** a log declares builders, auditors, verifiers, an M-of-N threshold, a challenge quorum and sanctions in `$builders` (`chronolog/builders`). Replicas fetch claims from untrusted HTTP mirrors, verify them against that policy (ignoring sanctioned signers), and pull the output subgraph in one request (`GET /cas/sha256-<hash>?subgraph=1`).
- **WinterCG CAS mirror (`@chronolog/peer-session/mirror`):** `createCasMirrorHandler()` and `createCasMirrorClient()` for Cloudflare Workers, Deno, Bun and Node serve `/cas/:hash` (`ETag`/`304`, `Range`/`206`, `?subgraph=1`), `/derivations/:drvHash`, `/audits/:outputHash` and `/trees/:treeHash/*path`. A mirror exposes only the public partition. Tree files render as web content only for trees allowed by `isServableTree(hash, request)`; everything else is served as an inert sandboxed attachment. Attestations per subject are bounded.

Publication paths must be relative and have valid components. A host can reserve top-level URL segments through the signed `$publications` topic binding’s `config.reservedPathRoots`. Entries are exact first components or prefixes ending in `*`. For example, `['_api', '~*']` reserves the `_api` directory and first components beginning with a tilde. The default list is empty. Group-private releases use the public binding’s routing policy as well.

### 5. Cross-Log Mounts, Registry & `@chronolog/pack`

- **Mounts (`$mounts`):** `session.mountLog(name, externalSession)` pins a signed snapshot of another log (a package registry, a reference catalog, a team directory). Reducers read it with `ctx.mount(name)` and `ctx.mountQuery(name, topic, input)`.
- **Registry (`chronolog/registry`):** package registries are ordinary logs (`createRegistryGenesis()`) on `chronolog:sqlite` + FTS5, holding `chronolog-pkg/v1` releases, `chronolog-drv/v2` provenance and signed claims.
- **`@chronolog/pack`:** bundles TypeScript/JavaScript and npm/JSR dependencies deterministically with esbuild, lints for non-determinism, ingests tarballs into `chronolog-tree/v1`, writes `chronolog.lock.json`, and emits ready-to-install `chronolog-pkg/v1` DAGs.

### 6. Forks and Reviewed Imports

- **Fork origin:** a signed origin commits the child's effective genesis and links it to its parent's identity. The fork author may replace application state, reducers, admission, keys and seals for the child.
- **Fixed origin, configurable following:** every fork pins an exact parent history and its replay-derived state, then applies an unrestricted genesis rewrite. The closed/open presets choose initial source-admission rules. Subsequent parent operations always run under the child's roles and reducers; they cannot reconstruct its origin or reapply copied history.
- **Cooperative forks:** `$forks` records member notices, administrator-selected operation hashes, whole-fork inclusion and closure. Notifications alone grant no import permission. `includeHistory` and `mergeFork` import a selected history atomically under the destination's pre-inclusion permissions.
- **Cherry-pick and merge:** destination-signed operations can carry an original signed operation as verified `importedFrom` provenance. They run at the destination author's timestamp under the destination's admission and reducers; importing never impersonates the original author. The source signature proves authorship, not acceptance or semantic compatibility.

See [Forking and merging](FORKS.md) for the session API, replay semantics, private-state bootstrap and policy recipes.

---

## SQLite as a Replicated Topic (`chronolog-db` and `chronolog/sql`)

Rollback-and-replay works for any deterministic reducer over CAS, so a relational database is an ordinary topic reducer (`chronolog/sql`):

- **Merkle-paged SQLite + FTS5 + `sqlite-vec` in WebAssembly:** stock SQLite compiled to `sqlite-cas.wasm` over a 4 KiB Merkle-paged VFS. A commit flushes only dirty pages and returns an explicit `cas:sha256-<hash>` `dbRoot`; rewinding across `CREATE TABLE`, `ALTER TABLE`, indexes and triggers is a pointer swap.
- **Deterministic profile and read-only introspection:** `random()` and `randomblob()` are disabled; `datetime('now')` and `localtime` resolve to the operation's UTC `op_time()`. The module imports no clock, randomness, environment, file system or syscall: only the Chronolog host functions it declares and Emscripten's heap growth, a list the build checks (`ALLOWED_IMPORTS`, packages/sqlite-cas/README.md). The kernel binds `actor()`, `op_id()`, `operation_id()`, `op_time()`, `tx_visibility()`, `chronolog_can(capability[, actor])`, `chronolog_topic(name)`, `chronolog_topic_last_op(name)`, `chronolog_op(op_id)`, `chronolog_author_last_op([author])` and `chronolog_topic_query(topic, input_json)`, plus three eponymous read-only virtual tables: `chronolog_tx`, `chronolog_topics` and query-only `chronolog_history`. SQLite work is charged to the reducer's fuel budget.
- **Guarded optimistic concurrency:** every `chronolog/sql` transaction accepts read-only `preconditions` (`based_on_row`, `row_matches`, arbitrary SQL) and `postconditions`, and every operation accepts kernel-level assumptions (`op_accepted`, `op_rejected`, `op_present`, `author_last_op`, `topic_revision`, `query_match`). `session.simulate(submission)` dry-runs with zero side effects. `createGuardedTx(session)` (`readRow`, `readSql`, `readQuery`, `requireOp`, `requireOwnHistory`, `requireTopicUnchanged`, `addSqlPrecondition`, `addSqlPostcondition`) compiles exactly the reads a write performed into signed preconditions, without phantom conflicts from UI views:

```json
{
  "preconditions": [
    {
      "sql": "SELECT units >= ? AND units = ? FROM bins WHERE id = ?",
      "params": [2, 10, "source"],
      "code": "balance_changed"
    }
  ],
  "statements": [
    { "sql": "UPDATE bins SET units = units - ? WHERE id = ?", "params": [2, "source"] },
    { "sql": "UPDATE bins SET units = units + ? WHERE id = ?", "params": [2, "destination"] },
    { "sql": "INSERT INTO transfers (id, from_bin, to_bin, units, by_actor) VALUES (?, ?, ?, ?, actor())", "params": ["tx-42", "source", "destination", 2] }
  ],
  "postconditions": [
    { "sql": "SELECT NOT EXISTS (SELECT 1 FROM bins WHERE units < 0)", "code": "negative_balance" }
  ]
}
```

- **Row-level write policies (`chronolog/rls`) and user-owned DDL:** SQLite's authorizer (`admin`, `user`, `readonly`) plus statically validated `BEFORE INSERT/UPDATE/DELETE` triggers over `NEW.*`, `OLD.*`, `actor()`, `op_id()`, `op_time()`, `chronolog_can()`, `chronolog_topic_query()`, read-only subqueries, and crypto policies: `sealRecipientsPolicy` (selective-recipient boxes) and `groupBoxPolicy(column, groupIdColumn, groupsTopic?)` (rows sealed to a private key group).

---

## Admission, Seals, Encryption & Blind Hosting

### Unified `$admission`

One state-defined topic (`chronolog/admission`) holds membership, roles, scopes, invites, guardians, signal rules, per-topic access and the history schedule. Its module provides:

- `authorizeLogTarget(state, tx, ctx)`: a target precondition on every operation, including admission-only operations; `tx.logId` is the signed target and `ctx.logId` is this destination;
- `authorize(state, tx, ctx)`: a fail-closed role gate before operations that update non-admission topics (topic reducers can only tighten it);
- `verify(before, after, tx, ctx)`: optional cross-topic post-conditions;
- `admit(state, { logId, ops, evidence, pinnedFrontier }, ctx)`: history admission over candidate operations and external evidence;
- signal rules for the live lane, and `query` with `{ kind: 'can' | 'roster' | 'signals' | 'schedule' | 'guardians' }`.

Presets, all from `chronolog/admission`, are built by `defineAdmission(model)` from one shared core: `attestedAdmission` (the default: host-attested membership plus guardian M-of-N recovery), `openAdmission` (public logs with blocking and vouching), and `multisigAdmission` (M-of-N governance without a host). `createAdmission({ base, reduce?, authorizeLogTarget?, authorize?, verify?, admit?, query? })` overlays custom hooks on any preset. The target hook is replaceable; the role overlay only tightens the base decision. Standard `$admission.logTargets` rules configure allowed sources, topics, timestamps and exact operation hashes, with optional `$forks` registry grants. Every member record carries `admittedBy`. Host attestations use `chronolog/host-attestation/v2`: the payload names the `logId` and an `expiresAtMs`, and attested wrap keys must match the member record.

The **history schedule** (`$admission.schedule`) is a list of time-scoped policies. `open` is the default; the other kinds are `signed-frontier`, `threshold-quorum`, `member-quorum` (`{ threshold, scope? }`; by convention the scope is `admission:attest`, and without one administrators sign), `optimistic-challenge`, `merkle-anchor` and `pinned-checkpoint`. History admission never assigns order, and missing checkpoints never block local authoring. `session.admission` exposes `status`, `opStatus`, `equivocations`, `schedulePolicy`, `pinCheckpoint`, `pinFrontier`, `createCheckpoint`, `bootstrapFromCheckpoint` and `submitEvidence`.

### `$seals`

A plain-data ratchet (`chronolog/seals`) that the kernel checks before every commit. `reducers[topic]: true` pins a topic's reducer binding forever, and `paths[topic][path]: 'frozen' | 'append-only'` locks JSON subtrees (for example `$admission.schedule` frozen while `$admission.members` stays mutable). Seals can never be removed or weakened, and a path seal also pins its topic's reducer unless `allowMutableReducer: true`. Because a reducer pin covers the full import map, sealing any reducer freezes the import map. On private logs, public `$seals.paths` may name only `$*` topics; application paths are sealed in the encrypted `chronolog.seals.<group>` topic of their key group and enforced inside that partition, so the blind host never sees private paths (`session.privateSeals(group)`).

### Key groups (`$keys`, `chronolog/groups`)

Every symmetric key a log distributes belongs to a **key group**: `$keys.groups[groupId] = { distribution: 'flat' | 'tree', policy, currentEpoch, epochs, admins?, members? }`.

- `default` is the log key. Every other envelope group id is an opaque 64-hex id, so the host learns neither labels nor which topics a group protects. Topics bind to groups with `$reducers.topics[t].group`, which cannot change on private logs. `session.groups.create({ topics })` binds them privately instead: as `g.<id>.<name>` inside the group's own encrypted `chronolog.reducers.<id>`, and a replica holding the group resolves the plain name (`session.resolveTopic('journal')`; two held groups defining one name is `TOPIC_AMBIGUOUS`).
- **Member policies** (`chronolog/groups:memberPolicy`, `group-policy.ts`): a group's intended readers by person and role (`owner`, `account:<id>`, `role:admin|writer|reader`, `agents`, `pk:<hex>`; `agents: false` leaves agents out except by `pk:`), stored encrypted in `g.<id>.chronolog.members`. `admitMember` grants every held group whose policy selects the newcomer in the same op; `session.groups.reconcile()` grants missing members (any holder may grant a non-default group) and rotates out holders the policy dropped (an administrator the policy selects; a replica never rotates a group it does not hold, so `removeMember` fails `KEY_ROTATION_REQUIRED` until the holders rotate). `session.groups.visibility(topic | { group })` answers who reads, to holders only. A holder can always pass the key on, so a policy states intent, not a limit beyond the holders.
- An administrator removing a reader rotates every held group in the removal operation. When the administrator lacks a subset key, the same operation suspends that epoch in public `$keys`. New writes, grants and group sealing wait for a current holder to rotate. That holder can still read existing data. The blind host can immediately enforce the membership change.
- Private genesis binds `$retention`. Each writer can sign an opaque attachment ID and ciphertext root, and release that reference later. Hosts retain the union of live references and publication roots. The session content API accepts `durability: 'peer-only' | 'mirrored'` and an optional `attachmentId`. A platform installs its durable upload service through `session.content.attachRetention`.

- **Flat** groups publish one write-once HPKE lockbox per reader; **tree** groups reference a Key-Tagged TreeKEM DAG for O(log N) rotation ([sub-linear group rotation](SUBLINEAR_GROUP_ROTATION.md)).
- **Per-group policy:** `minSuite`, `paddingBucketBytes`, `hideEnvelopeAuthor`, `rotateOnRemove` and `maxOpsPerEpoch` (kernel-enforced per group and epoch).
- **Private groups** (`chronolog/groups:privateGroups`) live in an encrypted application topic: their existence, membership and rotations stay sealed inside the encrypted partition. They key row-level `chronolog-group-box/v1` payloads with O(1) adds and forward-secret removals, and are flat only.
- The kernel enforces per-group writes (`group:mismatch`), and an encrypted operation can read only `$*` topics plus its own group (`group:foreign_assumption`).
- `session.groups.{create, rotate, addMember, removeMember, seal, unseal, unsealRows, hasKey, currentEpoch, list, get, groupOf, key, installKey}`. `removeMember` rotates every group (with `rotateOnRemove`, the default) whose latest epoch the member holds; `keysNeedsRotation()` reports `staleGroups`; `wipeSecrets()` zeroes every held key.

### Cryptography

See [Post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md) for the threat assessment, fixed schemes, verification, and deployment work.

- **Lockboxes:** RFC 9180 HPKE with mandatory ML-KEM-768 (`hpke-mlkem768-aes256gcm`). Devices hold one ML-DSA-65 signing identity and one ML-KEM-768 `wrapKey`; every flat/tree lockbox and live secure channel uses that post-quantum construction.
- **Envelopes:** one AEAD suite, `hkdf-aes-256-gcm`: a per-operation AES-256-GCM key derived with HKDF-SHA256 from the epoch key and a 192-bit salt (the 24-byte nonce). The envelope's `group` is bound into the AAD (`chronolog/envelope-aad/v2`).
- **Padded anonymous envelopes:** `paddingBucketBytes` pads payloads to power-of-two buckets; `hideEnvelopeAuthor` replaces the author with `ANONYMOUS_AUTHOR` and adds a `mailboxTag` that a blind host verifies against the epoch's published `mailboxVerifyKey`.
- **Signatures:** one strict ML-DSA-65 verifier (`verifyMLDSA65Sync`) everywhere, including signals and reducers.
- **Reconnect rewrapping:** an offline peer re-encrypts its original signed bytes under the newest epoch, keeping `opId`, `authorTimestampMs` and the signature.

### Blind hosting

On `privateLog: true`, the control topics (`$reducers`, `$admission`, `$seals`, `$keys`, `$publications`, `$mounts`, `$builders`) change only through `public` operations, which read only `$*` topics and public CAS; application topics change only through encrypted operations. An untrusted edge server calls `replayBlindHostControl()` from `@chronolog/peer-session/kernel` with zero decryption keys and derives the same control state, `publicPartition` roots, per-group `mailboxVerifyKeys`, `executionState`, `admissionSchedule` and reachable public CAS set as every full replica, using the same control-plane derivation.

### Snapshots, views and signals

- **Page-log checkpoints:** a page-log reader starts each domain from the newest checkpoint an owner or admin claimed. It verifies the checkpoint against the sequencer's statement and the signed authority root, and folds only the facts after it. Replay from the genesis is opt-in (CRDT contract §4, "Page-log checkpoints").
- **Kernel snapshots (`TopicKernel`):** a replica can stage a materialized snapshot while independently replaying its original facts. The candidate must match that replay before supplying verified reads or permissions. Explicit provisional UI views may present application data using verified code and controls. See the [CRDT contract](CRDT_CONTRACT.md).
- **Reactive views:** `createLiveView` (coherent snapshots with topic and SQL-table invalidation, over a v2 session or a page log's `LogApplicationSession`), `forwardSessionEvents` (explicit retractions on suffix rewind) and `createViewStore` (local drafts).
- **Signals:** `@chronolog/signals` is a signed, bounded, ephemeral live lane governed by the `$admission` signal rules.

---

## Standard Modules

Chronolog pins 24 ES modules into public CAS at genesis. They are defaults, not built-ins: once pinned, each is ordinary on-log code that a log may configure, replace or upgrade under its own `$reducers` governance and `$seals`.

| Category | Module | Purpose |
| --- | --- | --- |
| **Control plane** | `chronolog/admission` | `$admission`: `defineAdmission`, `attestedAdmission`, `openAdmission`, `multisigAdmission`, `createAdmission`, and `adminOnlyReducers`. |
| | `chronolog/forks` | `registeredForks` (`$forks`): cooperative notices, selective operation grants, inclusion and closure. |
| | `chronolog/seals` | `monotonicSeals` (`$seals`) and `privateSeals` (encrypted `chronolog.seals.<group>`): reducer pins and `frozen` / `append-only` paths. |
| | `chronolog/groups` | `keyGroups` (`$keys`: flat or TreeKEM envelope groups, per-group policy, recovery vault, `needsRotation`) and `privateGroups` (sealed private groups). |
| | `chronolog/keybox` | Shared lockbox rules: suites, suite ranking, `minSuite` checks and box validation. |
| | `chronolog/reducer` | `defineReducer`: declarative reducers with schema validation, capability and scope checks, hooks and `describe()`. |
| | `chronolog/publications` | `signedReleases`: static releases referencing public CAS and a `chronolog-tree/v1` `treeRoot`. |
| | `chronolog/mounts` | `verifiedMounts`: signed snapshots of other logs, queried with `ctx.mountQuery()`. |
| | `chronolog/builders` | `attestedBuilders` and `attestedReducers`: M-of-N builder and auditor governance. |
| **Relational SQL** | `chronolog/sql` | SQLite-CAS topic reducer with migrations, pre/postconditions, write RLS and user-owned DDL. |
| | `chronolog/rls` | `applyRls`, `stampRowOp`, `enableAuditLog`, `getOwnedTables`, `recordTableOwners`, `sealRecipientsPolicy`, `groupBoxPolicy`. |
| | `chronolog/sqlite-helpers` | `defineSqlReducer`, `withDb`, `rowsToObjects` for custom SQLite reducers. |
| **Guards & patterns** | `chronolog/guards` | `guardReducer`, `requireAuthorChain`, `requireOpsAccepted`, `requireTopicVersion`, `sqlBasedOnRow`, `sqlRowMatches`, `sqlRequireAuthorLastOp`. |
| | `chronolog/quotas` | Deterministic per-author token buckets driven by `tx.authorTimestampMs`. |
| | `chronolog/queue` | Job queue with time-based leases, retries and dead letters. |
| | `chronolog/votes` | Weighted voting, quorum polls and timelocked tallies. |
| | `chronolog/schema` | JSON schema validation (`validate`) and versioned `migrateState`. |
| | `chronolog/audit` | Hash-chained tamper-evident audit log. |
| **Data structures** | `chronolog/crdt` | Out-of-order-safe LWW maps, OR-sets, PN-counters and ordered lists. |
| | `chronolog/text` | RGA collaborative text with stable character ids. |
| | `chronolog/ledger` | Double-entry accounts, holds and allowances. |
| | `chronolog/workflow` | Role-gated state machines with multi-approval transitions. |
| | `chronolog/fs` | Hierarchical path tree with deterministic conflict naming. |
| **Registry** | `chronolog/registry` | SQLite + FTS5 package registry with releases and signed attestations. |

---

## Usage

### 1. Creating and Querying a Replicated SQL Log

```ts
import { createLogGenesis, createApplicationSession } from '@chronolog/peer-session'
import { openNativeDevice } from '@chronolog/peer-session/native'

const device = await openNativeDevice({ path: './app.sqlite', create: true })

const created = await createLogGenesis({
  privateLog: true,
  creator: {
    publicKey: device.identity.publicKey,
    wrapKey: device.wrapKey.publicKey,
    reader: true,
    writer: true,
    administrator: true,
  },
  topics: { tasks: { module: 'chronolog/sql' } },
})

const session = await createApplicationSession({
  device,
  genesis: created.genesisBytes,
  casNodes: created.casNodes,
  epochKeys: new Map([[0, created.epoch0Key!]]),
})

const migration = {
  updates: [{
    topic: 'tasks',
    input: {
      command: 'migrate',
      arguments: {
        statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL)'],
        policies: {
          tasks: { insert: 'NEW.owner = actor()', update: 'OLD.owner = actor()', delete: 'OLD.owner = actor()' },
        },
      },
    },
  }],
}
const dryRun = await session.simulate(migration)   // { ok, outcome, rejectionCode, changedTopics, ... }
if (dryRun.ok) await (await session.submit(migration)).materialized()

const rows = await session.query('tasks.sql', { sql: 'SELECT id, owner, title FROM tasks ORDER BY id', format: 'objects' })
console.log(rows.value)
await session.close()
```

### 2. Packages, Mounts and a CAS Mirror

```ts
import { createCasMirrorHandler, createBytesStoreCasMirrorStore } from '@chronolog/peer-session/mirror'

// Install a scoped, capability-attenuated multi-file package into $reducers
await session.installPackage({
  name: 'app/inventory',
  version: '1.0.0',
  files: {
    'index.js': 'import { clamp } from "./math.js"; export default { reduce(s, tx) { return { ok: true, state: clamp((s || 0) + tx.payload.delta) }; } };',
    'math.js': 'export const clamp = n => Math.max(0, n);',
  },
  exports: { '.': 'index.js' },
  builtins: [], // no host capabilities for this package
}, {
  alias: 'app/inventory',
  topics: { stock: {} },
})

// Mount a verified snapshot of a registry log into $mounts
await session.mountLog('registry', registrySession)

// Serve public CAS subgraphs, attestations and allowlisted release trees from an edge worker
const mirrorFetch = createCasMirrorHandler({
  store: createBytesStoreCasMirrorStore(bytesStore),
  basePath: '/_cas',
  isServableTree: hash => servedReleaseTrees.has(hash),
})
```

### 3. HTTP Sync Fallback

```ts
import { connectHttpSync } from '@chronolog/peer-session'

// Reconciles over POST <baseUrl>/sync/control and /sync/mailbox while no peer link is up
const link = connectHttpSync(session, { baseUrl: 'https://host.example/_sync', mode: 'fallback' })
const { control } = await link.synchronize()   // { converged, pushed, pulled, rejected?, casRejected? }
```

Requests page complete CBOR messages to 8 MiB by default, including facts, CAS nodes, ids and
ranges. The handler pages replies to the existing 16 MiB decoder limit and explicitly continues
unanswered CAS requests. Set the client's `maxRequestBytes` to a host's lower request limit when
needed; the handler's `maxResponseBytes` can lower its reply budget. An individual item that cannot
fit fails explicitly. Facts left by `maxRounds` remain pending for a subsequent synchronization.

### 4. Packing TypeScript/npm Reducers with `@chronolog/pack`

```ts
import { packReducers } from '@chronolog/pack'

const bundle = await packReducers({
  entries: { 'app/planner': { path: './src/reducers/planner.ts', builtins: ['chronolog:sqlite'] } },
})
// Deterministic CAS DAG for createLogGenesis({ bundle }) or session.installPackage(...)
```

---

## Runtime Architecture and Portability

```mermaid
flowchart TD
  F["Exact signed fact cut and imports"] --> I["Pinned interpretation program"]
  I --> P["Execution plan and immutable context"]
  P --> K["TopicKernel candidate executor"]
  K --> Q["QuickJS, pure WASM and SQLite"]
  Q --> C["Complete revision and continuation"]
  C --> V["Replay or claim-specific verification"]
  V --> A["Atomic accepted frontier"]
  J["Separate durable protocol journal"] --> V
```

Code, data pages, packages, trees, encrypted blobs, derivations and continuations share the explicit-link CAS. `BytesStore` supplies memory, IndexedDB and built-in Node SQLite storage. Peer/HTTP synchronization and mirrors move facts and CAS nodes without assigning them authority.

Chronolog requires **Node.js >= 22.15** and has **no native C/C++ build dependencies**:

- **Node.js:** durable storage on the built-in `node:sqlite`. One process owns a device directory: `openExclusiveSqliteFence()` holds an OS-level exclusive SQLite lock, and `startNativeIpcServer({ fence })` serves other local processes only while that fence is held.
- **Browsers:** each tab's dedicated Worker owns keys, storage and reducer execution over shared multi-tab IndexedDB; the page imports a passive RPC facade (`@chronolog/peer-session/browser`) that never loads storage, QuickJS or SQLite. `connectTabWorkerOwner` / `serveTabWorkerOwner` wire up the Worker, its services and network leader election ([browser storage](browser-storage.md)).
- **Edge runtimes (Cloudflare Workers):** QuickJS-NG and `sqlite-cas.wasm` accept pre-compiled `WebAssembly.Module`s, and `createWorkerdWasmPlugin` bundles them with content-hashed names. `@chronolog/peer-session/kernel` and `/mirror` have no `node:*` imports. `runEphemeralHostedSession()` runs RAM-only sessions for hosted gateways and zeroes every key when done.

### Repository Packages

| Package | Responsibility |
| --- | --- |
| [`@chronolog/canonical`](../packages/canonical/README.md) | Canonical CBOR, domain-separated hashing, bytes and schema helpers. |
| [`@chronolog/crypto`](../packages/crypto/README.md) | ML-DSA-65 and P-256 verification, HMAC, RFC 9180 HPKE with mandatory ML-KEM-768, Key-Tagged TreeKEM, the epoch AEAD suite, mailbox keys, Shamir sharing. |
| [`@chronolog/protocol`](../packages/protocol/README.md) | Genesis and signed facts, canonical input/plan/revision formats, decision evidence and epoch handoffs. |
| [`@chronolog/records`](../packages/records/README.md) | `BytesStore` implementations, the Merkle-DAG `ContentAddressedStore` and its codecs, framed peer channels. |
| [`@chronolog/authority`](../packages/authority/README.md) | Signed records, application input schemas, admission evidence, host attestations, and portable `/interpretation` contracts. |
| [`@chronolog/materializer`](../packages/materializer/README.md) | `TopicKernel`, pinned interpretation, isolated candidate execution, `QuickJsSandbox`, `WasmSandbox`, durable protocol journals, revision adoption and standard modules. |
| [`chronolog-db`](../packages/sqlite-cas/README.md) | Deterministic SQLite + FTS5 + `sqlite-vec` WASM over a 4 KiB Merkle-paged CAS VFS. |
| [`@chronolog/signals`](../packages/signals/README.md) | Signed, bounded, ephemeral live messages. |
| [`@chronolog/transport-webrtc`](../packages/transport-webrtc/README.md) | WebRTC data-channel and media transport with in-band negotiation. |
| [`@chronolog/transport-websocket`](../packages/transport-websocket/README.md) | Two-lane WebSocket peer transport. |
| [`@chronolog/prolly`](../packages/prolly/src/index.ts) | History-independent prolly trees, O(Δ) diffs, and `hash-keyed` / `order-keyed` inclusion and absence proofs. |
| [`@chronolog/datalog`](../packages/datalog/src/index.ts) | Biscuit-style stratifiable Datalog authority, Reference Interpreter, SQL/DBSP + DRed evaluator, prolly commitments and `authority-jet.wasm`. |
| [`@chronolog/kernel`](../packages/kernel/src/index.ts) | ML-DSA-65 signed facts, height-stratified settlement clocks and takeover fences, atomic `upgrade` folds, sovereign fuel/gas and intrinsic Negentropy. |
| [`@chronolog/derivations`](../packages/derivations/src/index.ts) | ML-DSA-65 signed claims, challenges, sanctions and disclosure-scoped clean-fork SQLite-CAS reconstruction. |
| [`@chronolog/peer-session`](../packages/peer-session/README.md) | `ApplicationSession`, `LogSession`, `LogService`, genesis builders, HTTP sync, tab owners, the kernel entrypoint (`/kernel`), the CAS mirror (`/mirror`), native ownership, views and tools. |
| [`chronolog-consensus-cores`](../protocols/README.md) | Pinned Raft/Malachite adapters, both native bridges, certified checkpoint compaction/catch-up, and actual Stateright model checking. |
| [`@chronolog/pack`](../packages/pack/README.md) | Deterministic esbuild packer, determinism linter, tarball ingester, lockfile, registry client. |

---

## Development

```sh
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm docs:check
pnpm test:protocols   # pinned Rust cores, Stateright/native boundary tests, real host integration
```

Standalone tarballs:

```sh
pnpm package:authority   # @chronolog/authority
pnpm package:session     # @chronolog/peer-session (zero native builds)
pnpm package:signals     # @chronolog/signals
pnpm package:pack        # @chronolog/pack
```

## Documentation

- [Chronolog CRDT Contract](CRDT_CONTRACT.md): formal invariants for ordering, partitioned state roots, the public/encrypted partition, reducers, SQLite-CAS, key groups, admission, seals, mounts, builders, signals and snapshot verification.
- [Chronolog Datalog Formal Specification](DATALOG_SPEC.md): normative semantics, canonical encoding, prolly-tree proof keys and multi-evaluator parity law for `@chronolog/datalog`.
- [Sub-Linear Group Key Rotation](SUBLINEAR_GROUP_ROTATION.md): Key-Tagged TreeKEM over structural-sharing CAS DAGs.
- [Unified CAS, Packages, Derivations & Registry](PACKAGES_AND_DERIVATIONS.md): CAS formats, fuel and WASM instrumentation, mirrors, `$mounts`, `$builders`, `@chronolog/pack` and the registry log.
- [Derivations, claims, challenges and sanctions](DERIVATIONS.md): one derivation model, salted private inputs, independent computation verification, quorum-resolved challenges and sanctions.
- [Authored Operation-Set Guide](authored-operation-set.md): operation lifecycle, offline authoring, rewrapping, retention, views and checkpoints.
- [Browser Storage Architecture](browser-storage.md): multi-tab IndexedDB, tab owners and capability probing.
- [Log templates](TEMPLATES.md): many logs from one pinned reducer set and `planReducerSync` upgrades.
- [Forking and merging](FORKS.md): Merkle fork identities, closed/open forks, registration, reviewed cherry-picks and selective merges.
- [Performance](PERFORMANCE.md): the sync-v3 protocol, kernel cost model and the `pnpm bench` harness.
- [Reducer worker](KERNEL_WORKER.md): reducer calls off the session thread (`reducerHost`), so a long call never stalls sync, storage, queries or signing.
- [Documentation Index](README.md).
