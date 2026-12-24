# Chronolog architecture

Chronolog is a **local-first, programmable interpretation and deterministic execution runtime** for JavaScript, WebAssembly and edge runtimes. It turns any deterministic state transition function (a relational SQLite database with FTS5 and vector search, a pure WebAssembly kernel, a static web release) into a strongly eventually consistent, end-to-end encrypted, offline-capable replicated system.

- **Freely programmable and self-bootstrapping:** the genesis operation defines the rules by which later operations reduce state, including the rules for changing the rules: `$reducers` (code), the authority domain (membership and authorization, including `seal` facts that freeze rules for good), `$keys` (key groups), `$publications` (static releases) and `$builders` (build trust).
- **One Merkle-DAG content-addressed store (CAS):** code packages, directory trees, public and encrypted blobs, 4 KiB-paged SQLite databases, build derivations and attestations share one hash space with exact mark-and-sweep GC, one-round-trip subgraph pulls and untrusted HTTP mirrors.
- **Deterministic execution across JS and WebAssembly:** reducers run in QuickJS-NG with scoped package resolution, per-package capability attenuation and one deterministic fuel budget, or as instrumented pure WebAssembly (`chronolog:wasm`, `runtime: 'wasm-pure'`).
- **Challengeable derivations:** builds, page publications and what a program's `derive` answers are one model: a pinned `chronolog-drv/v2` function over pinned (private: salted) inputs, vouched for by signed claims. Clients independently verify the computation and use their own output on a mismatch, and a quorum-confirmed `$builders` challenge sanctions the dishonest signer or the false challenger. See [Derivations, claims, challenges and sanctions](DERIVATIONS.md).

---

## Core Architecture

Chronolog structures its runtime around the CALM theorem (Consistency As Logical Monotonicity). A zero-key host holds no decryption keys and executes the exact same public rules as any other participant via the flow rule (a fold in label `L` reads only `public` and `L`).

### Sets, Registers, and Folds

- **Sets** (grants, lockboxes, claims, seals, retention refs) are monotone and need only the fact set.
- **Registers** (revocations, releases, routes, bindings, policy settings) are non-monotone and are stabilized once by an on-log **clock** (a settlement contract), avoiding per-evaluation VM rollbacks.
- **Folds** (`DomainFoldEngine`) retain total temporal ordering per domain for stateful application reducers, SQLite-CAS transactions, and CRDTs, plus a built-in atomic **`upgrade(topic, newProgramHash, migrationInput)`** command so binding activation, schema migration, and `verify(before, after, ctx)` postconditions commit or roll back together without creating a cycle with authority. Within a domain, `DomainFoldEngine` folds independent facts at once (and evaluates derivations concurrently with per-fact abort isolation in `DerivationTable`). A conflicting fact waits for its turn while later ones run. A trial whose reads or writes an earlier commit changed, or whose gas checks would not pass on the statement fuel at its turn, folds again at its turn. Order, state and fuel stay bit-identical to serial folding ([Parallel folds](PARALLEL_FOLDS.md)).

### Prolly Trees (`@chronolog/prolly`)

Authenticated sets, authority relation indexes, settlement deltas, and exported lookup views are stored as **prolly trees**: content-defined, history-independent Merkle search trees whose root depends solely on the entry set, enabling direct root comparison across peers/evaluators, O(Δ) diffing, and selective-disclosure inclusion/absence proofs (`verifyProllyProof`). Relations declare either `hash-keyed` proofs (default for revocations and capabilities, bracketing opaque SHA-256 digests with zero plaintext disclosure) or `order-keyed` proofs (for range queries).

### Unified Datalog Authority (`@chronolog/datalog`)

Membership, capabilities, delegation, publishing rules, builder trust and fuel budgets are expressed in one deterministic, stratifiable Biscuit-style Datalog language specified in [Datalog Formal Specification](DATALOG_SPEC.md). Two evaluators obey a strict normative parity law producing bit-identical relation tuples and prolly-tree `authorityRoot`s. Fuel is normative only for the reference: its from-scratch `UsageVector` defines the `vm:fuel_exhausted` boundary, and the incremental evaluator matches it on its first apply ([spec §6.2, §7](DATALOG_SPEC.md)). The two evaluators are:

1. **Reference Interpreter** (`packages/datalog/src/reference.ts`), and
2. **SQL/DBSP + DRed Evaluator** (`packages/datalog/src/sql-dbsp.ts`) for incremental Z-set maintenance and recursive deletion.


### Finality

A domain's verifier decides what is final: signers' chained votes in authored order (`packages/peer-session/src/vote-decision.ts`, [finality](FINALITY.md)), or certified batches on a [settled sequence](SOVEREIGN_DOMAINS.md#2-ordering-lanes).

### Domain records

A page log's genesis states each domain's initial record (`DomainRecord`: topics, `finality` verifier binding, which also says how the domain is ordered, `privacy`, `factFuel`), the authority domain's finality (`authorityFinality`) and the authority rule set it starts under (`authorityRules`, a `STANDARD_RULES` CAS ref). The authority domain keeps them as registers of segments `{ from, value }` seeded at `GENESIS_POSITION`, and an admin rotates them with `domain_finality`, `domain_privacy`, `registry_entry` and `authority_rules` facts; a fact at author time `r` takes effect from `r + 1`, and `seal` (`finality`, `privacy`, `registry:<name>`, `authority_rules`) freezes a choice for good. Who orders a domain changes only by a step of the log's signers. `LogAuthorityView.privacyAt`, `finalityAt` and `laneAt` read them ([sovereign domains](SOVEREIGN_DOMAINS.md)).

### Sovereign 3-Layer Fuel & Gas

Resource accounting in `@chronolog/kernel` separates measurement from pricing (`packages/kernel/src/fuel.ts`):

1. **Deterministic resource vector (`UsageVector`):** fixed logical counters (`wasmOps`, `jsTicks`, `sqlSteps`, `pageReads`, `pageWrites`, `casBytes`, `bytesHashed`, `sigVerifies`) charged identically by native jets and instrumented WASM.
2. **`CostSchedule` & parameterized `SovereignFuelMeter`:** one schedule, the same on every replica (`DEFAULT_COST_SCHEDULE`), weights each counter and sets `perPartMaxFuel` / `perFactMaxFuel`. A replica-local schedule or fee hook would let differently configured replicas disagree on `vm:fuel_exhausted`, so there is none.

### Derivations & Clean-Fork Reconstruction (`@chronolog/derivations`)

`@chronolog/derivations` provides claims and challenges, each a note in a signed entry (`claimNote`, `challengeNote`), quorum/replay/spot-check evaluation (`evaluateClaims`), and **disclosure-scoped clean-fork reconstruction** (`reconstructCleanForkDb`). Rather than re-encrypting raw SQLite-CAS pages—which can leak deleted rows in freeblocks, unallocated page space, or FTS shadow tables—clean-fork reconstruction copies only permitted live schema, rows, indexes, triggers, and FTS tables into a brand-new empty SQLite-CAS database, guaranteeing zero residual deleted bytes in the child's CAS closure.

### Content-Intrinsic Negentropy

- **Intrinsic-keyed Negentropy (`packages/kernel/src/negentropy.ts`):** `NegentropyReconciler` reconciles fact sets strictly by content-intrinsic `(authorTime, factId)` (or `(0, factId)` under Hardened Metadata)—never by local or sequencer positions—guaranteeing identical range boundaries across offline P2P peers and hosts. Ids are 64 lowercase hex; a range fingerprint is `sha256(Σ ids mod 2^256 ‖ count)[0..16]` (`negentropyFingerprintOfSum`, shared with the persistent `NegentropyIndex`). It is unkeyed, so someone able to mint many accepted facts could grind two equal-sum sets of their own facts that peers then skip; a session-keyed fingerprint would need a nonce in the message.

The unified barrel `@chronolog/peer-session` exports `LogService` and `LogSession` (1-RTT boot, self-admission, prolly-proof verification, and offline sync) alongside `@chronolog/prolly`, `@chronolog/datalog`, `@chronolog/kernel`, and `@chronolog/derivations`; see `examples/walkthrough.mjs`. `LogService` takes only public data and callers' own signed entries and requests: the creator builds the genesis (`createLog`), and admissions, rotations, pseudonym lists and imports are signed authority entries built on the caller's side (`admitPrincipal`, `rotateGroupEpoch`, `addGroupPseudonyms`, `activateForeignImport`), each taking any `LogServiceApi`. `LogService` keeps everything in its `BytesStore` and commits each call's writes in one batch, so `@chronolog/peer-session/log-service` hosts it without a journal: `openLogServiceHost` over a store (`createSqlLogStorage` for any SQLite) goes on at once after a restart, loading each log's head records (genesis, authority registers, each domain's tip) when the log is first used, never its history; `createLogServiceHandler` serves `LOG_SERVICE_METHODS` over HTTP (`POST <prefix>/<method>`, wire JSON), and `connectLogService` is the matching `LogServiceApi` client for `LogSession`. Each domain's facts sit in a persistent Negentropy index (`NegentropyIndex`, a B+tree with per-subtree counts and id sums), so a reconciliation round reads O(height) nodes and answers exactly as the in-memory `NegentropyReconciler`. `submitEntries` stores up to `SUBMIT_BATCH_ENTRIES` facts of one domain in one batch; `LogSession` pushes its outbox that way. `submitTogether` stores entries of several domains, and the content they name, or none of them. Reads come in pages: `pullAfter` carries at most `PULL_PAGE_ENTRIES` entries (`more` says whether to go on), a boot at most `BOOT_DELTA_ENTRIES` per domain. The position an entry has in the store is a paging cursor nobody signs: a session checks each entry's signature, and what is final comes from the domain's verifier. A device whose clock is off takes the service's time from `boot` (`nowMs`), or from `info` after a request refused as stale, and signs in it. The session keeps each domain's settled prefix applied and extends it, so a sync costs the new facts, not the history.

A service that lost a log's store (or deleted the log, `deleteLog`) gets the log back from a device that holds its history. Devices keep the entries and votes they verified (`LogSessionStore`), and `LogSession.canRestoreHost` says whether this device holds the history from the genesis and may give it back (docs/AUTHORITY_MODEL.md §2.8: a device that governs, or the one that made the log while no other that governs was let in). Nothing proves that its copy is the newest. When the service answers `LOG_NOT_FOUND` (`LogApplicationStatus.hostMissing`), `LogApplicationSession.restoreHost` gives it what is held here. Nothing is signed again. Checkpoints, other recipients' lockboxes, subscriptions, exported views and the ingress window are not restored.

**One way for one copy to give another what it lacks.** `giveCopy` takes pages of entries and votes, each with a signed `give_copy` request, from a device that governs the log or from another host that its authority lists (`hosts`). They are in the log already, so nothing is decided on their arrival as it is for a new write: each is verified and stored, and a page given twice changes nothing. The entries of the authority wait at the service, seen by nobody, until the giver says that these were its last. Together with those that are there they say whether it may give at all. Where the log isn't there, they begin it (the genesis must hash to the log id), and it answers `LOG_NOT_FOUND` to everybody until the giver says that it has given all of it (`end: 'log'`): nobody reads half a log, and the service votes on nothing before it can tell whether its own votes are all back. What a giver broke off goes after a day (`sweepContent`). Where the log was deleted (`deleteLog`), only a device brings it back, never another host.

**A device goes to another host where the one in use fails it.** `HostChoice` (`log-host-choice.ts`) decides, and is loaded as soon as the log lists a second host, never only when the first is gone. A call that waits longer than `HOST_PATIENCE_MS` makes it ask the host in use and all others for `info`; if only another answers, whatever waits ends with `HOST_LEFT` and the session goes there (`LogSession.useHost`). It also goes where a host answers `LOG_NOT_FOUND` or `LOG_GONE`, or fails three times in a row, but never because it is asked to slow down (429). Cursors, content held and request times are one host's own, so they lie in one object (`AtHost`) that is made anew. With its next boot the device then compares all its domains and votes with that host in one request (`compareCopies`), leaving out what lies before a checkpoint that it started from. It takes what it lacks, and owes the host the rest: a device that governs gives it with `giveCopy`, any other hands in its own entries again. Every `HOST_BACK_MS` it looks for the host that the log was opened at, and goes back in the same way.

**The hosts of a log keep their copies equal by themselves.** A service opened with `copies` (`openLogServiceHost`) goes to the other hosts that a log lists, as a client of both sides (`HostCopies`, `log-host-copies.ts`), and signs with its own key, which the list names. It compares the two copies in one request at the start and at each look round, gives each side what it lacks with `giveCopy`, and then waits for news from both. Entries, votes, whole keys, everybody's lockboxes, content, certificates, checkpoints and signals go over. Of two hosts that both go to each other, the later one in the list carries, and the earlier one leaves it to it as long as it hears from it. Nothing is trusted on the way: a host checks what another gives like what a device gives. A host added to the list fetches the log by itself, and answers `LOG_NOT_FOUND` until it has all of it. One that lost its store is filled again. Where a device deleted the log, another host doesn't bring it back (`LOG_DELETED`).

**Whether a copy is whole is asked, not assumed.** `LogApplicationSession.hostStates()` compares the hosts with each other and says of each whether it has every entry, vote and all content, or what it lacks. Content that a program only names counts too: a descriptor links its program and names its image (`contentNamedIn`), so a host notes each image that entries name and it doesn't have, and fetches it from the others.

**A log that another copy gave says so and takes more.** `StoredLogMeta.restored` marks it. The answers of `boot`, `pullAfter` and `standing` name the store it is in (`restored`), so each device compares what it holds with it once (`LogSession.addToRestored`, which `sync` calls by itself). A device that governs gives all entries and votes the service lacks, whoever wrote them, also where it governs only by entries that the older copy doesn't have. Any other member hands in its own entries again, as writes made offline. Entries are never chosen between: both sides are in the log, in the order of their times. `LogApplicationStatus.onlyHere` counts the entries on this device that the service isn't known to have, and is kept on the device until it is 0.

**A service that can't know what it signed there gets another key** ([finality](FINALITY.md#a-voter-that-lost-its-votes)). It goes on under the old one only if its notes show that all its votes are back (`LogServiceOptions.voteStore`). It is in the same place when a vote of its own key arrives that it doesn't have.

A service that will never have the log again (the page it belonged to was deleted) answers `LOG_GONE` instead, to any request or on the signal stream. The session then shows `LogApplicationStatus.hostGone` and asks no more, on no timer and with no stream, until someone asks it to: `sync()`, a write, `operations.retry`, `setOnline(true)` or `network.resume()`. What waits for finality (`finalized()`, `whenFinal()`) rejects with the same error; `materialized()` needs no service and goes on. Any other refusal or failure is tried again: five times an interval apart (`syncIntervalMs`), then each time after twice as long, up to a minute, or five minutes in a hidden tab with nothing to send. A hidden tab whose signal stream does not open tries one every five minutes too, after its first two minutes. A notice, a write, a key, new facts, the network or the tab coming back start that over. A checkpoint that waits for the device's own writes ([FINALITY.md](FINALITY.md)) is taken when that wait ends, whatever the next one is; one the service no longer offers is not waited for.

The same kept history answers observers. `LogSession.exportHistory` (`LogApplicationSession.exportHistory`, also over the owner port) exports the locally held entries and votes, by author-time range or fact id (`LogHistoryExport`, `chronolog-log-history/v3`; a sealed fact named by id is disclosed as the exporting device reads it). `verifyLogHistory(history, { logId })` authenticates the presented entries and named facts with no session, service or store: the genesis must hash to the log id the caller pinned, entries must carry their authors' signatures and the authority is replayed as a session folds it, so every entry carries its author's capabilities, and each named fact comes with the exported entry that is it (`settlement`). It does not claim the history is complete.

### Verified cross-log sharing

[Observations](PAGE_OBSERVATIONS.md) connect independently governed page logs through exact replay of the signed facts or a page-fact proof. Every receiver verifies the computation; the source's on-log consent and the target's permissions remain separate. Evidence joins by exact source coverage. See the guide for exports, consent, the outbox, following and proof limits.

### Delegated roles from another log

One log (a person's Home) can decide who holds roles on many others (its page logs). The Home publishes a `chronolog-delegation-view/v1` exported view (`LogApplicationSession.publishDelegationView`, `delegationViewEntries`): an `order-keyed` view whose entries are keyed `account:<accountId>` (the usual entry, since a page device keeps a different key on every page origin) or by a device public key (a native app or agent that keeps one key everywhere), each valued `{ role, expiresAtMs? }` in canonical CBOR. A page log imports it (`importView`: an `import` authority fact, declared with `bind` and the Home genesis) and an administrator delegates to it (`setDelegation(alias, max, { map })`, the `delegate` assertion; a proposal under a quorum; never `owner`).

**Who signs the list.** The log's creator signs the first cut. After that the signers are the owners' devices and recovery codes that hold `bind` (`viewSigners`), not a service's keyring, and one signature is enough. Every publication by a signer hands the signing on when that set changed, and `updateViewSigners(viewName, { without?, signer? })` does it by itself: after an owner's device joined, and before one is removed, naming it as `without`. `removeMember(principalHex, { views })` does the latter, the removal, and one more update in case another device published in between. It does nothing where the set is right, and may be called at any time, by several devices at once. A device no signer took in yet gets `VIEW_SIGNER_REQUIRED`. Where no signing device is left, the recovery code a person came back with signs (`signer`); that holds for a code its person left with a service that can open it too, since otherwise a Home whose devices are all lost could never publish again. The service works the set out from the log too and refuses any other (`EXPORT_SIGNERS_INVALID`), except that whoever may remove a device leaves it out. A following log knows its signers, so an import names each of them by its number in the set before (`briefCut`): with five signers a step is an entry of 22 to 30 KB, an ordinary change one of 15 KB. A log far behind takes the steps in entries of at most eight. Only a step that a signer carries straight to a following log, past the Home's service, can name other signers, until that log holds the true one. A Home whose creator is gone before anybody else was taken in has to be made anew.

The import fact carries what changed in the view since the cut the import holds (`grants: { set, removed }`, `delegationViewChanges`; the first import carries every entry) next to the Home sequencer's signed statement. The authority keeps the held cut's Prolly tree (`ProllyMemoryTree`), applies the changes to it in O(changed) hashing and refuses them unless the result is the signed view root. A change too large for one fact spans several: all but the last are `partial` and only staged (per author, so one relayer cannot spoil another's import), and nothing holds until the last completes the cut. A view holds at most `MAX_DELEGATION_GRANTS` (100,000) entries; the service serves its cuts in pages and, with `since`, only the entries that changed (`readExportedView`, `readDelegationImport`). So the page's registers hold the verified rows, role evaluation stays synchronous and replay-deterministic, and the grants a delegation gives are computed by one function (`delegatedGrants`, with `delegatedDevices` for the device keys it lists, which count as joined members). A device holds the role the current cut lists for its key or for the account it signed in as (its attested join; under approval mode a listed account skips approval, unless `approval_scope` is `every`), each entry's source role mapped by the `delegate` rule's `map` and capped at its `max`. Any member advances the import to a later cut (`followDelegation`, or push delivery through `subscribeToForeignExport` / `processForeignExportPush`); a delegated import advances only with its grants and cannot be pointed at another source while delegated. A cut that drops a device or account drops the role (key groups it held go stale and rotate), a page's own `revoke_device` always wins, grants past `expiresAtMs` and cuts older than the delegation's `maxStalenessMs` lapse at the next authority fact, and a quorum never refuses a relayed cut as a lockout.

### Guardian recovery (trusted contacts)

A page log can name recovery guardians: people (or keys a downstream derives) who together, and only together, put a device that lost everything back into the log, without seeing application data and without being members. `LogApplicationSession.setGuardians({ guardians: [{ publicKeyHex, wrapPublicKey, label? }], threshold, role?, delayMs? })` (needs `admit`, and `admin` when `role` is admin; a proposal under a quorum; `role` defaults to this device's own, at most `admin`, never `owner`; `delayMs` defaults to `DEFAULT_RECOVERY_DELAY_MS`, a day) makes a fresh 32-byte recovery secret, derives the recovery keyring from it (`deriveRecoveryKeyring`: `deriveLogPrincipal(secret, 'chronolog/recovery-keyring/v1', { salt: logId })`), splits the secret `threshold`-of-N with Shamir's scheme and seals each share to its guardian's ML-KEM-768 wrap key (HPKE bound to the log, the keyring, the share index and the recipient), with an on-log commitment per share. One `guardians` authority fact admits the keyring as a reader member (with its wrap key, so every epoch's keys are sealed to it as to any member, rotations included; it holds every key group the recovery role holds) and sets the `guardians` register (threshold, keyring, role, delay, the setter's account, and each guardian's key, wrap key, share index, commitment and sealed share). Replacing or clearing the guardians removes the old keyring as `revoke_device` would (its key groups rotate) and drops pending requests. The keyring signs nothing but `recover`, and only `guardians` changes it (`AUTHORITY_RECOVERY_KEYRING`).

A new device calls `LogEntrance.requestRecovery({ label?, attestation? })` (a `recovery_request` carrying its wrap key; any device the log has not removed) and shows four digits for each guardian that has begun to answer (`recoveryNumbers()`). A guardian needs no session, since it need not be on the log: `new LogEntrance({ host, logId, identity })` lists the requests (`standing`), and for the one its person chose, `recoveryNumber(requestDeviceHex, attempts)` shows the same four digits once the device has heard of the answer. The person compares them over a call and says whether they are the same (`compared`). The digits come from ["A number to compare"](AUTHORITY_MODEL.md): the request carries a commitment for each guardian, the guardian answers with a value of its own, and only then the device opens (`recovery_number`, twice). They stand for both keys of the device, the one that signs and the one the share is sealed to, so somebody in between, the log's service included, has one guess in 10,000. After two different numbers, or two exchanges in a row that broke off, only the `code` from `requestRecovery` goes, as a picture or a link taken from the device itself. A request is answered one at a time, so that nobody gets more guesses by asking often. Then the guardian calls `approveRecovery(requestDeviceHex, { attempts })`, or with `{ code }`: it opens its share and reseals it to the requesting device (`recovery_share`). The authority accepts a share only from a listed guardian (`AUTHORITY_RECOVERY_NOT_GUARDIAN`; nothing else of a non-member guardian's has any effect), only for a pending request (`AUTHORITY_RECOVERY_REQUEST_UNKNOWN`) and only once `delayMs` of authority time has passed since the request settled (`AUTHORITY_RECOVERY_DELAY`). Until then live devices see the request (`recoveryRequests()`: label, ready time, shares answered) and an admitter, a device of the setter's account or the requester cancels it (`cancelRecovery`, `cancel_recovery`). With at least `threshold` shares the device calls `completeRecovery()`: it opens and checks the shares, combines them, derives the keyring and signs `recover` as it (refused below the threshold, `AUTHORITY_RECOVERY_BELOW_THRESHOLD`, whatever the signer holds), getting the recovery role (an existing stronger role stays), the setter's account and its wrap key; it then adopts every key sealed to the keyring (`adoptGroupKeys`) and returns `{ role, keys }`. No other member needs to be online, and the request is used up. Requests cannot be crowded out: when the guardians name the setter's account, only a device signed in as it asks (one the log knows as that account through an attested join or join request, or one carrying a trusted issuer's fresh sign-in `attestation` of that account for itself; otherwise `AUTHORITY_RECOVERY_ACCOUNT`), so other accounts' devices cannot queue requests at all. Without an account (standalone apps) anyone not removed may ask, one pending request per device and at most `MAX_RECOVERY_REQUESTS` (32) per log; a full queue refuses new requests (`AUTHORITY_RECOVERY_REQUESTS_FULL`) and never evicts one, and only a request no guardian answered lapses, `RECOVERY_REQUEST_TTL_MS` (a week) past its ready time. Residual trust: `threshold` guardians colluding off-log rebuild the secret and read what the keyring reads; taking a role still needs the on-log request and delay the account's devices see.

### Page-log programs: config, effects, live views and direct peers

**Binding config.** A `bind` assertion may carry a `config` (`LogSession.bindTopic({ ..., config })`): plain JSON (`isBindConfig`: no bytes, non-finite or unsafe numbers, at most 32 deep and `MAX_BIND_CONFIG_BYTES`), signed into the binding and part of its program hash (`bindingProgramHash`; key order aside, one hash per value, and a binding without config keeps its hash), so a replica that folds the log runs the same program under the same config. The program sees it deep-frozen as `ctx.config`, in its own calls and when another program queries it. Each part of a multi-part write sees the fact's command parts as `tx.updates` and its own place among them as `tx.updateIndex`. Programs of one domain read and query each other's topics (`ctx.topic`, `ctx.query`, SQL `chronolog_topic`): the fold already hands a program only what its domain may read.

**Effects.** Use the page log effect API (`createSessionEffects(app)`, also `app.effects()`): a program names an effect by `ctx.effectId(slot, generation)`, which derives from the request identity `(logId, application, scope, author, commandId)`, so a request retried under its operation id names the same effect; it records an intention `{ id, topic, payload }` a query of its topic returns. `bindLogEffects(app, config)` (`@chronolog/peer-session/effects`) binds the closed `chronolog/effects` program (`EFFECTS_PROGRAM_REF`) beside the source topic, in its domain with its import map, with the effect config as its binding config, and seals its `bind`. A member holding the config's capability records a reviewed release (`effects.request({ effectId, payloadDigest, destination })`); the program checks it against the source's intention and keeps the first release of an effect id. `effects.release(effectId)` (also `readSessionEffects(session)`, for a `LogSession` with no service) hands out a `VerifiedEffectRelease` only from the domain's final prefix (`LogSession.queryFinal`: the settled fold when every fact it folded is inside the contiguous prefix this device pulled, so every replica holding it answers alike; its settlement is `{ kind: 'log-final', domain, height, position }`), only on an `arrival`-ordered domain, and only while the topic still runs the sealed effects program that answered. `effects.releases({ after, limit })` pages the final releases in the order the program recorded them (its `releases` query), which needs no history before a checkpoint. `app.deliverEffects({ sink })` is one bounded delivery pass (`deliverLogEffects`): it resumes every unfinished delivery record in the session's store (re-verified against the log), then delivers the releases for the sink's destination after the sink's durable cursor, which moves past a page only once each of its releases has a delivery record. With `createEffectDeliverySupervisor`'s records and a sink's idempotency key (`createTransactionalEffectSink` takes a page-log session too), a lost reply, a crash or a repeated pass never dispatches an effect twice. Residual trust: whoever may bind and seal decides which programs run, as for every page-log topic.

**Live views.** `createLiveView` follows any session with `readView()`, `onChange` and `onStatus`: a `LogApplicationSession` or its port client (`connectLogApplication`). Its snapshots carry the session's own revision type (`LogRevision` on a page log) and its status type. `createViewStore` keeps drafts and retained operations by `(applicationId, author, opId)`, which a page-log operation's `inspect()` gives.

**Direct peers.** `connectLogPeer(app, { peer })` (`@chronolog/peer-session/webrtc`; `connectNativeLogPeer` in `/webrtc-native`) opens a WebRTC connection to another member, both sides calling it with each other's key (the lower key offers). The rendezvous runs over the log's signals (`rtc` topic, sealed under the log key on a private log). Every message travels in a signal frame the sending device signs with ML-DSA-65, bound to the log and the recipient. Inside it a hello exchange fixes both sides' fresh nonces, and every message names both devices, both nonces and its sequence number, and is taken only from a current member. The service only relays: dropping or replaying signals can stop a connection, never splice into one, since the signed SDP carries the DTLS fingerprints. The signed offer and answer also carry an ML-KEM-768 exchange whose link key seals every data-channel frame (`log-link.ts`): link traffic is post-quantum authenticated and confidential whatever DTLS and a TURN server do, and signals a device sends straight to a linked member carry no signature. The connection gives `session.streams` (`app:*` data channels), `session.media` (tracks, renegotiated in-band over the connection's reliable lane), `live` (disposable frames) and `facts` (a reliable lane for the fact protocol). A session in a browser Worker, where there is no RTCPeerConnection, calls `connectWorkerLogPeer(app, endpoint, { peer })` instead: it signs and signals in the Worker, and the page that serves `serveWorkerWebRtcConnections` on the endpoint holds the RTCPeerConnection, its tracks and data channels, and lists the connection (`peers()`, `onPeer`); the signing key never leaves the Worker. With the `peers` open option the session runs a mesh itself (`app.peers`): it links online readers found through presence, reconciles and pushes facts over the links, and routes signals over them, with the service as notary and fallback relay. See [Peer-to-peer page logs](PAGE_PEERS.md).

### Pictures

Before its log is open a page can draw from a picture: answers to some queries, all from one state of one domain, with that state's root, the programs that answered and how far it is final (`packages/peer-session/src/picture.ts`). `createLiveView({ pictures })` runs the page's own `derive` on it and delivers the result with `stale: true` and `picture`: whose it is and what a write from it expects. The live state follows.

- *Not in the picture is never empty.* What a picture does not answer throws `PICTURE_ANSWER_MISSING`, and then nothing is drawn early, also when the page caught the error. So `derive` asks queries and topic states only; rights, events and the list of topics (`view.can`, `readEvents`, `topics`) come from the live view.
- *Whose.* A device keeps its own, per log and account, by asking the queries of the page's first drawing again once the state rests. What somebody typed is not among them. `wipeBrowserProfile` deletes them.
- *Which.* The device's own while it had writes the log did not have; otherwise the one that is final further, by the log's times and no clock. All answers come from one set. An answer by another program than the page names is not used.
- *Where they come from.* The device keeps its own. For a device that has nothing yet, whoever publishes a checkpoint puts a picture beside it: `LogApplicationSession.open({ firstQueries })` names the questions, and they are asked of the checkpoint's own state, so every publisher makes the same bytes.
  - The vote that signs the root names the picture's hash too. The picture itself is content of the log and sealed like its domain.
  - `open({ onPictures })` asks for it along with the log's first answer and hands it over once it is checked: enough of those who sign the log's roots named it in the same votes, by the log's steps from its genesis, and it names that log, domain and root. Whoever runs the service can't make one up, and one of an older root shows with its age (`picture.throughMs`). Nothing waits for it, and it takes no request of its own.
  - A host can put the pictures of public domains into the page itself: `LogService.publishedPictures(logId)` gives them, and the tab passes them on as `openPictures({ published })`. They are then the word of whoever served the page, as its code is.
  - When an entry of the domain is withdrawn or hidden, the service drops the picture at once, and the next checkpoint has a new one.
  - `app.pictureGaps` says why a published checkpoint went without.
- *Size.* At most 32 KB each. A larger one is left out whole, and `takePictures` says which topic was too large.
- *Writes.* A write made from a picture takes `snapshot.picture.expects` along in `submit`: it is refused with `ASSUMPTION_FAILED:<topic>` if somebody has written there since. Without it the write counts whatever happened meanwhile.
- *For drawing only.* `queryFinal`, exports and signatures never read a picture.

### Page-log revisions, events, SQL branches and late bindings

Every domain fold keeps each topic's last write: the fact id of the last write accepted on it (`DomainFoldEngine.getTopicLastOp`), committed in the domain's state root and carried by checkpoints (`DomainFoldState.lastOps`). A read view gives it (`LogReadView.topicLastOpId(topic)`, `null` while no write changed the topic), and a write may expect it: `LogApplicationSession.submit({ updates, expects: [{ topic, entry }] })` signs the expectations into the entry (part `expects`, at most `MAX_ENTRY_EXPECTATIONS`, topics of the write's own domain, else `ASSUMPTION_CROSS_DOMAIN`). Wherever the entry folds (provisionally, then in settled order on every replica), a topic whose last write is no longer the expected one refuses the whole write (`ASSUMPTION_FAILED:<topic>`), so it never applies over a change its author did not read. `simulate` takes the same expectations.

The fold keeps each author's last accepted write in the domain too (fact id and effective time), keyed by the author's 32-byte principal id (`principalIdSync`, ENTRY_FORMAT.md §4), committed in the state root and carried by checkpoints (`DomainFoldState.authorLastOps`). A program asks by that id, which is also what `tx.author` is. Programs read both through `DomainFoldContext.foldHeads()` (`ReducerInvocationInput.foldHeads`): `ctx.topicLastOpId` and SQL `chronolog_topic_last_op`, `ctx.authorLastOpId`, `ctx.authorLastOpTime` and SQL `chronolog_author_last_op` answer fact ids, the ids `expects` and `topicLastOpId` use. A program sees its own write's fact id as `tx.factId` (every part of a multi-part write shares it; `tx.opId` is the id of one command), so it can compare the two. Inside a write they give the heads before it, in a read the heads of the read's state. A page log keeps no outcome per fact as state, so no program can ask for one. An ephemeral topic keeps no heads, so its programs get `fold_heads:unknown` for every lookup. SQL `chronolog_tx` answers as `tx`: its `op_id` is `tx.opId` and its `fact_id` is `tx.factId`. So `fact_id` is the id `chronolog_topic_last_op` names the write by once it is accepted.

A read view lists the writes its revision folded (`readEvents({ topics?, cursor?, limit? })`): one event per update with the write's fact id (`opId`), request id (`operationId`, as programs see it), author, author time, topic, command, payload, outcome and settlement (`null` while provisional), settled writes in the order the service settled them and provisional ones after; the cursor pages within that view (`LogSession.foldedCommands`). A domain that started from a checkpoint lists the writes after it.

`LogApplicationSession.forkSql(topic)` opens a SQL branch of a `chronolog/sql` topic: an isolated candidate of the topic's domain (`LogSession.openCandidate`, the engine `simulate` uses) at this device's local cut. Its state is always `chronolog/sql` folding the branch's statements as one `exec` write onto that base, so authority, row-level security and constraints apply as on the log and a refused statement leaves the branch as it was (`SQL_BRANCH_REFUSED`). That is the topic's own program when it is bound to `chronolog/sql`; a program composed over it (one that takes no raw `exec`, applying reviewed proposals instead) runs, in the candidate only, as the `chronolog/sql` its binding imports, with the binding's config (a topic whose binding imports none: `SQL_BRANCH_UNSUPPORTED`). Merging is then the topic's own program's call. `diff()` lists rows inserted, updated and deleted per table (keyed by rowid) and the changed pages; `toProposal()` adds the row guards (`based_on_row` by `_last_op_id` stamp, else `row_matches`) a reviewed apply carries. `merge()` submits the same write assuming the topic's last write at the base, so a merge that applies leaves the topic exactly where the branch is (the same database root unless the program writes the transaction's own identity, as row stamps do); `merge({ guard: 'rows' })` applies when the rows it changed are still as they were, after other writes.

Topics are not fixed at genesis: an administrator binds a new one later (`LogApplicationSession.bindTopic({ topic, module, domain?, imports?, initialState?, config? })`, the `bind` assertion; `domain` defaults to the topic's own, else the log's default domain or its only one). Each device folds the binding at the authority height it settled at, and the topic shows in read views (`topics`) and takes writes from then on. A member names itself with `setDisplayName(name | null)` (the `display_name` assertion: any member, only for itself, kept for its account when it signed in with one, else for its key); `members()` returns it as `displayName`. A join may carry it (`join({ ..., displayName })`, the join fact's last part): the joining member's at once, or shown with its join request and the member's once approved; the name never decides admission. A member may always stay anonymous: it joins without a name, or clears it (`setDisplayName(null)`). A signed-in guest may write under a name (`writeAsGuest({ ..., displayName })`, a `guest_name` evidence part beside its credential), which programs see as `tx.guest.displayName`. Programs see the account a write was signed in as as `tx.account`: a member device's account (every device of one person carries the same one), or a signed-in guest's; it is absent for a device that joined without an account and for anyone's write.

---

## 1. Exact Inputs, Pinned Interpretation and Complete Revisions

A log receives an unordered set of standalone ML-DSA-65-signed entries. A root log's identity is its genesis hash; a fork extends that identity with signed fork origins. Every entry signs the log it belongs to, and state-defined admission decides whether the destination accepts selected source logs. Ordinary entries carry no causal parent links. Replication reconciles sets and fetches referenced CAS subgraphs; arrival order has no semantic authority.

The runtime gives this fact set an explicit meaning per domain: the domain's lane orders its facts (by author time, or in the batches its verifier accepts), and the domain fold (`DomainFoldEngine`) runs each bound topic's pinned program over them. The same facts and bindings give the same state, outcomes and effects whatever order they were discovered in or how often they were delivered.

The current kernel represents one application owner as topic `application`; its named state components retain their existing reducer bindings and privacy partitions.

The same pipeline serves replay and simulations, and copy-on-write storage keeps simulation effects isolated. A complete revision exists only when the exact plan has finished; missing inputs remain resumable dependencies rather than rejected commands.

### Consensus Engines

The [`protocols` crate](../protocols/README.md) keeps the actual TiKV `raft-rs` and Malachite cores behind one synchronous step machine with explicit effects for strict persistence, original-message authentication, validation and checkpoint acceptance. Its durable journal is written before anything is sent, so a restart never signs twice, and it is separate from rewindable application state. The only transport is one WASI reactor (`engine.wasm`, shipped in `@chronolog/materializer` and loaded only on request). The cores produce batches for `settled-sequence` domains (`joinCommittee`): Malachite batches carry a `bft-qc` certificate and Raft commits are node-signed for the `crash-quorum` verifier. They order batches and never execute the application, and reads come from the log. See [consensus engines](CONSENSUS_ENGINES.md) and [verification scope and bounds](VERIFICATION.md#production-consensus-cores-and-stateright).

### 2. Shared Rollback and Replay over One CAS

Convergence is a property of deterministic reduction, not of bespoke merge algorithms:

```text
State  = Map<TopicName, StateValue>
Kernel : (State, Operation) -> State
```

- **Offline authoring:** devices sign and persist operations before any network I/O and materialize them locally at once.
- **State roots:** each domain's state is one tree with one root (docs/STATE_TREE.md): its topics, programs and last writes, each author's last write and the imported facts. A new root costs what changed. A device without a private domain's key computes no root for it and folds the others the same.
- **Late facts:** a fact that arrives with an earlier author time rewinds and replays the affected suffix. A local success is provisional until the domain's verifier makes it final ([measured replay costs](PERFORMANCE.md#ordered-sqlite-insertion)).
- **One CAS object model:** every artifact is a canonical explicit-link `CasNode`, `hash = hashDomain('cas', cbor([bytes, sortedUniqueLinks]))`:

| Format | Purpose | Key Properties |
| --- | --- | --- |
| `chronolog-pkg/v1` | Scoped JS/WASM package | Multi-file POSIX tree, subpath `exports`, scoped `dependencies`, per-package `builtins` allowlist, optional `wasm` entry. |
| `chronolog-tree/v1` | Canonical directory tree | Sorted POSIX path to `cas:sha256-...` map for build inputs, `$publications` releases (`treeRoot`) and HTTP tree serving. |
| `chronolog-blob/v1` | Public chunked blob | 64 KiB leaves, 64-way fanout; the same hash for single-chunk files and streamed assets. |
| `chronolog-enc-blob/v1` | Encrypted chunked blob | Chunks encrypted under a key-group epoch key in `private` CAS, pulled lazily over P2P. |
| `chronolog-drv/v2` | Derivation | Pure `CAS -> CAS` spec: pinned `fn`, `inputs[]` (private ones salted per key-group epoch), canonical `params`, memory and fuel `limits`, `verifiable`; `quickjs-inline`, `wasi-cas-v1`, `wasi-proc-v3` or `external` profile. |
| `chronolog-attestation/v1` | Signed claim | ML-DSA-65 claim binding `drvRef -> outputRef` (`kind`: `build`, `publication`) or an `audit` verdict on an output. |

### 3. Self-Describing Kernel, Scoped Packages & Pure WASM

State is a map of named **topics**. A `bind` fact names the hash-pinned ES module or `chronolog-pkg/v1` package that runs a topic, with its imports; what of a domain is private follows from the domain.

- **Scoped resolution and attenuation:** QuickJS-NG resolves `pkg:<pkgHash>/<path>`, relative imports and per-package `dependencies` (two packages can depend on incompatible versions of a library). Each package receives only the builtins in its `builtins` allowlist (`chronolog:crypto`, `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`).
- **Reducer context:** reducers see deep-frozen inputs and a `ctx` with `ctx.logId`, `ctx.topic()`, `ctx.query()`, `ctx.can(capability[, actor])` (on a log with Datalog authority, the grammar's words as `LOG_PROGRAM_CAPABILITIES` defines them: `reader` and `member` hold `read`, `writer` holds `write`, `publisher` holds `bind` (binds programs, publishes releases), `administrator` holds `bind` or `admin`, and `agent` is an agent account's device; a capability the log declares (`capability`), such as `escrow.arbiter`, is asked by its own name and answered on the page; a circle by its id, `circle:…`, whether the actor is in it ([AUTHORITY_MODEL.md §2.12](AUTHORITY_MODEL.md#212-circles)); `guardian`, `scope:<name>`, authority action names and any other name throw `capability:unknown`), `ctx.reject()` and `ctx.effectId(slot, generation = 0)`. `Date`, `Math.random` and `Intl` are removed. `chronolog:crypto` is `crypto@5`: SHA-256, HMAC-SHA256, canonical application-effect identity, ML-DSA-65 and P-256 (`verifyP256(pub, msg, sig, 'der' | 'compact')`; the format is required).
- **One deterministic fuel budget:** each fact part runs under its domain's `factFuel` ([CRDT contract](CRDT_CONTRACT.md)). One `FuelMeter` per call covers QuickJS, nested `ctx.query()` calls, host bridges (charged per byte), metered WASM and SQLite (VDBE steps and page reads). QuickJS also has a deterministic stack limit. The outcome is `vm:fuel_exhausted` or `vm:stack_exhausted` at the same point on every replica. A local wall-clock watchdog bounds explicitly unmetered calls; a timeout suspends progress and never becomes a deterministic command rejection. A missing CAS node raises an uncatchable `MissingDependencyError` until it is fetched.
- **Instrumented pure WASM & Unified Chronolog WASI FS:** every module is rewritten once per hash with injected fuel metering, a call-depth cap of 1024, NaN canonicalization and a required memory maximum. SIMD, threads and other non-deterministic features are rejected (`vm:module_rejected`). Modules run from JS through `chronolog:wasm` (`invoke`, `invokeJson`), as standalone `chronolog-wasm/v1` topic reducers without entering QuickJS, or inside `wasi-proc-v3` (ephemeral and resumable Asyncify quanta) with `wasi-chronolog-fs` projecting `/src` (`chronolog/source`), `/db` (`chronolog/sql`), `/www` (`$publications`), `/proc` (`chronolog/proc-tree`), and `/sys/topics/*` directly into the guest POSIX filesystem alongside `/mnt`.
- **Evolving or frozen rules:** a new `bind` fact changes a topic's program at an exact point in its domain's order ([templates](TEMPLATES.md#upgrade-logs-when-the-template-changes)). A `bind` seal on the topic freezes its program for good ([CRDT contract §7](CRDT_CONTRACT.md#7-authority-domains-registries-and-seals)).

### 4. Derivations, `$builders` & Trusted Mirror Caching

- **Permissionless evaluation:** `session.evaluateDerivation(drvRef)` runs a `chronolog-drv/v2` derivation deterministically against CAS and memoizes `drvHash -> outputHash`.
- **Trust for speed:** a log declares builders, auditors, verifiers, an M-of-N threshold, a challenge quorum and sanctions in `$builders` (`chronolog/builders`). Replicas fetch claims from untrusted HTTP mirrors, verify them against that policy (ignoring sanctioned signers), and pull the output subgraph in one request (`GET /cas/sha256-<hash>?subgraph=1`).
- **WinterCG CAS mirror (`@chronolog/peer-session/mirror`):** `createCasMirrorHandler()` and `createCasMirrorClient()` for Cloudflare Workers, Deno, Bun and Node serve `/cas/:hash` (`ETag`/`304`, `Range`/`206`, `?subgraph=1`), `/derivations/:drvHash`, `/audits/:outputHash` and `/trees/:treeHash/*path`. A mirror exposes only the public partition. Tree files render as web content only for trees allowed by `isServableTree(hash, request)`; everything else is served as an inert sandboxed attachment. Attestations per subject are bounded.

Publication paths must be relative and have valid components. A host can reserve top-level URL segments through the signed `$publications` topic binding’s `config.reservedPathRoots`. Entries are exact first components or prefixes ending in `*`. For example, `['_api', '~*']` reserves the `_api` directory and first components beginning with a tilde. The default list is empty. Group-private releases use the public binding’s routing policy as well.

### 5. Cross-Log Mounts, Registry & `@chronolog/pack`

- **Registry (`chronolog/registry`):** package registries are ordinary logs on `chronolog:sqlite` + FTS5, holding `chronolog-pkg/v1` releases, `chronolog-drv/v2` provenance and signed claims.
- **`@chronolog/pack`:** bundles TypeScript/JavaScript and npm/JSR dependencies deterministically with esbuild, lints for non-determinism, ingests tarballs into `chronolog-tree/v1`, writes `chronolog.lock.json`, and emits ready-to-install `chronolog-pkg/v1` DAGs.

### 6. Forks and Reviewed Imports

- **Fork origin:** a signed origin commits the child's effective genesis and links it to its parent's identity. The fork author may replace application state, reducers, admission, keys and seals for the child.
- **Fixed origin, configurable following:** every fork pins an exact parent history and its replay-derived state, then applies an unrestricted genesis rewrite. The closed/open presets choose initial source-admission rules. Subsequent parent operations always run under the child's roles and reducers; they cannot reconstruct its origin or reapply copied history.
- **Forks:** `LogSession.fork` branches one domain from a local or settled cut, and a fork that becomes a new log carries its own genesis. See [Forking a page log](FORKS.md).
- **Cherry-pick and merge:** a destination's signed entry can carry another log's signed entry (part `entry`) as an import. It runs at the destination author's timestamp under the destination's admission and reducers; importing never impersonates the original author. The source signature proves authorship, not acceptance or semantic compatibility.

See [Forking and merging](FORKS.md) for the session API, replay semantics, private-state bootstrap and policy recipes.

---

## SQLite as a Replicated Topic (`chronolog-db` and `chronolog/sql`)

Rollback-and-replay works for any deterministic reducer over CAS, so a relational database is an ordinary topic reducer (`chronolog/sql`):

- **Merkle-paged SQLite + FTS5 + `sqlite-vec` in WebAssembly:** stock SQLite compiled to `sqlite-cas.wasm` over a 4 KiB Merkle-paged VFS. A commit flushes only dirty pages and returns an explicit `cas:sha256-<hash>` `dbRoot`; rewinding across `CREATE TABLE`, `ALTER TABLE`, indexes and triggers is a pointer swap.
- **Deterministic profile and read-only introspection:** `random()` and `randomblob()` are disabled; `datetime('now')` and `localtime` resolve to the operation's UTC `op_time()`. The module imports no clock, randomness, environment, file system or syscall: only the Chronolog host functions it declares and Emscripten's heap growth, a list the build checks (`ALLOWED_IMPORTS`, packages/sqlite-cas/README.md). The kernel binds `actor()`, `op_id()`, `operation_id()`, `op_time()`, `tx_visibility()`, `chronolog_can(capability[, actor])`, `chronolog_topic(name)`, `chronolog_topic_last_op(name)`, `chronolog_author_last_op([author])` and `chronolog_topic_query(topic, input_json)`, plus two eponymous read-only virtual tables, `chronolog_tx` and `chronolog_topics`. SQLite work is charged to the reducer's fuel budget.
- **Guarded optimistic concurrency:** every `chronolog/sql` transaction accepts read-only `preconditions` (`based_on_row`, `row_matches`, arbitrary SQL) and `postconditions`. `session.simulate(submission)` dry-runs with zero side effects:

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

### Authority

A page log's permissions live in its `authority` domain: one rule set (`authority_rules`) derives each principal's capabilities, and one evaluator answers the fold, `ctx.can`, SQL `chronolog_can()` and the hosting service. Domains, registries and seals are authority facts as well. See [the interpretation and state contract](CRDT_CONTRACT.md#7-authority-domains-registries-and-seals) and [the authority model](AUTHORITY_MODEL.md).

### Seals

A page log's `seal` authority fact freezes one action on one resource for good, for example `bind` on a topic or `release` on a branch. Seals can never be removed or weakened. See [CRDT contract §7](CRDT_CONTRACT.md#7-authority-domains-registries-and-seals).

### Key groups

Every symmetric key a page log distributes belongs to a **key group**. Its public face is the authority register `groups` (`currentEpoch`, and per epoch its number and pseudonym hashes; `datalog-authority.ts`). An epoch is named by its key (`epochKeyCommitment`), and the order of the log says which is the newest. A `group_epoch` authority fact starts an epoch: its signer needs `courier` on `keys:<group>` (or `write` to heal a stale group), and the key reaches members as HPKE lockboxes (`storeLockboxes`, `fetchLockbox`). The service refuses a write under an epoch older than the newest (`EPOCH_ROTATION_REQUIRED`) and, once the epoch's readers have expired, `EPOCH_EXPIRED`; the writer rewraps it.

- Each epoch's key goes to each reader in a lockbox of its own, written once.
- Revoking a reader marks every group it held stale (`staleGroups`). A writer's next `group_epoch` heals the group, and the new key reaches only the remaining members. It says which departures its author knew (`left`): if there are others in the log before it, the group stays stale, and the next one starts a further epoch.
- **Who is admitted reads the whole history.** Whoever admits somebody seals them the keys of every epoch, so a new member of a private domain can open everything written there since the log began, also what was written long before it was asked in. Nothing withholds part of it. If a newcomer must not read the past, start a new log for what comes and admit them there.
- **A removal does not work backwards, and not at once.** Who is removed keeps what it has read, and can read what others write until one of them starts the new key. Any writer's open device does that by itself. A device that was offline then can't write in the domain until it has fetched the new key.
- Content has two durability modes, `durability: 'peer-only' | 'mirrored'`, with an optional `attachmentId`. A platform installs its durable upload service through `content.store.attachRetention`; `mirrored` without one fails `CONTENT_MIRROR_UNAVAILABLE`.

### Cryptography

See [Post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md) for the threat assessment, fixed schemes, verification, and deployment work.

- **Lockboxes:** RFC 9180 HPKE with mandatory ML-KEM-768 (`hpke-mlkem768-aes256gcm`). Devices hold one ML-DSA-65 signing identity and one ML-KEM-768 `wrapKey`; every flat/tree lockbox and live secure channel uses that post-quantum construction.
- **Sealing:** one AEAD suite, `hkdf-aes-256-gcm`: a per-operation AES-256-GCM key derived with HKDF-SHA256 from the epoch key and a 192-bit salt (the 24-byte nonce). The caller's associated data is bound into the AAD.
- **Hidden authors:** the entry everybody sees is signed by one of the epoch's pseudonyms and has no date; its sealed part `entry` is the real one ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §5). The service accepts it only under a pseudonym the epoch lists (`ENTRY_PSEUDONYM`).
- **Signatures:** one strict ML-DSA-65 verifier (`verifyMLDSA65Sync`) everywhere, including signals and reducers.
- **Reconnect rewrapping:** an offline peer seals its entry again under the newest epoch. The entry keeps its id and date and gets a new signature.

### Blind hosting

A page log's service is an ordinary participant that holds only the `public` label (`LogService.heldLabels`). It folds public domains exactly as every replica does and stores, sequences and serves a private domain's entries sealed, holding no key for them. The flow rule (`flowRulePermitsRead` in `@chronolog/kernel`) lets a fold in label `L` read only `public` and `L`, so the service's public folds match every member's. There is no separate blind-host mode or control replay.

### Snapshots, views and signals

- **Page-log checkpoints:** a page-log reader starts each domain from the newest checkpoint an owner or admin claimed. It checks the claim's signature, that its cut is inside the authority domain's final prefix, the claimer's role in the authority registers at that cut and the bundle's state root, and folds only the facts after it. Replay from the genesis is opt-in (CRDT contract §4, "Page-log checkpoints").
- **Reactive views:** `createLiveView` (coherent snapshots with topic and SQL-table invalidation, over a page log's `LogApplicationSession`), `forwardSessionEvents` (explicit retractions on suffix rewind) and `createViewStore` (local drafts).
- **Signals:** a page log's signed, bounded, ephemeral live lane (`log-signals.ts`), carried by the peer mesh and governed by the log's signal rules.

---

## Standard Modules

Chronolog pins 20 ES modules into public CAS at genesis. They are defaults, not built-ins: once pinned, each is ordinary on-log code that a log may configure, replace or upgrade by binding a new program, unless a `bind` seal freezes the topic.

| Category | Module | Purpose |
| --- | --- | --- |
| **Control plane** | `chronolog/reducer` | `defineReducer`: declarative reducers with schema validation, capability and scope checks, hooks and `describe()`. |
| | `chronolog/publications` | `signedReleases`: static releases referencing public CAS and a `chronolog-tree/v1` `treeRoot`. |
| | `chronolog/builders` | `attestedBuilders`: builder, auditor and verifier keys, challenges resolved by a verifier quorum, sanctions and faults. |
| **Relational SQL** | `chronolog/sql` | SQLite-CAS topic reducer with migrations, pre/postconditions, write RLS and user-owned DDL. |
| | `chronolog/rls` | `applyRls`, `stampRowOp`, `enableAuditLog`, `getOwnedTables`, `recordTableOwners`. |
| | `chronolog/sqlite-helpers` | `defineSqlReducer`, `withDb`, `rowsToObjects` for custom SQLite reducers. |
| **Patterns** | `chronolog/quotas` | Deterministic per-author token buckets driven by `tx.authorTimestampMs`. |
| | `chronolog/schema` | JSON schema validation (`validate`) and versioned `migrateState`. |
| **Data structures** | `chronolog/crdt` | Out-of-order-safe LWW maps, OR-sets, PN-counters and ordered lists. |
| | `chronolog/text` | RGA collaborative text with stable character ids. |
| | `chronolog/accounts` | Balances inside one app: double-entry accounts, holds and allowances. Contracts between parties are `chronolog-ledger`'s. |
| | `chronolog/workflow` | Role-gated state machines with multi-approval transitions. |
| **Registry** | `chronolog/registry` | SQLite + FTS5 package registry with releases and signed attestations. |

---

## Usage

### Open, read and update a log

Use the [external developer guide](EXTERNAL_DX.md) for a runnable counter
and a two-peer test. For a SQL application select `--template sql` at
scaffold time. The generated app declares commands and queries over the
SQL reducer. Inspect the migration and row policies before applying them
to an existing log.

1. For a new log, call `createLog` with the creator, domains and topics.
   For an existing log, recover its identity, genesis and local store.
2. Open `LogApplicationSession` with the service or its remote client.
   Use `caughtUp()` before a first decision that needs remote state.
   See the [session guide](../packages/peer-session/README.md) for local reads.
3. Put verified bundle nodes in CAS before binding. Follow [log templates](TEMPLATES.md)
   for updates to existing topics. Rebinding preserves state.
4. Submit through the bound application with a stable operation ID.
   Inspect the materialized outcome before reading back the change.
   Wait for finality separately when an external action depends on it.
5. Close the owner when done. Reopen with the same store and check the result.

For HTTP transport, pair `createLogServiceHandler` with `connectLogService`
from `@chronolog/peer-session/mirror`. A public CAS mirror has a separate
job. Limit its served trees to the releases you intend to publish.

---

## Runtime Architecture and Portability

```mermaid
flowchart TD
  F["Exact signed entry cut and imports"] --> I["Pinned interpretation program"]
  I --> P["Execution plan and immutable context"]
  P --> K["DomainFoldEngine (one fold per domain)"]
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
- **Edge runtimes (Cloudflare Workers):** QuickJS-NG and `sqlite-cas.wasm` accept pre-compiled `WebAssembly.Module`s, and `createWorkerdWasmPlugin` bundles them with content-hashed names. `@chronolog/peer-session/kernel` and `/mirror` have no `node:*` imports.

### Repository Packages

| Package | Responsibility |
| --- | --- |
| [`@chronolog/canonical`](../packages/canonical/README.md) | Canonical CBOR, domain-separated hashing, bytes and schema helpers. |
| [`@chronolog/crypto`](../packages/crypto/README.md) | ML-DSA-65 and P-256 verification, HMAC, RFC 9180 HPKE with mandatory ML-KEM-768, the epoch AEAD suite, Shamir sharing. |
| [`@chronolog/protocol`](../packages/protocol/README.md) | ML-DSA-65 signing, canonical JSON, claims, interpretation and effect identities. |
| [`@chronolog/records`](../packages/records/README.md) | `BytesStore` implementations, the Merkle-DAG `ContentAddressedStore` and its codecs, framed peer channels. |
| [`@chronolog/authority`](../packages/authority/README.md) | Signed records, application input schemas, admission evidence, host attestations, and portable `/interpretation` contracts. |
| [`@chronolog/materializer`](../packages/materializer/README.md) | Reducer hosts (in process or a worker pool), pinned interpretation, `DerivationTable` (WASI process runs and claims), `QuickJsSandbox`, `WasmSandbox`, durable protocol journals, revision adoption and standard modules. |
| [`chronolog-db`](../packages/sqlite-cas/README.md) | Deterministic SQLite + FTS5 + `sqlite-vec` WASM over a 4 KiB Merkle-paged CAS VFS. |
| [`@chronolog/transport-webrtc`](../packages/transport-webrtc/README.md) | WebRTC data-channel and media transport with in-band negotiation. |
| [`@chronolog/prolly`](../packages/prolly/src/index.ts) | History-independent prolly trees, O(Δ) diffs, and `hash-keyed` / `order-keyed` inclusion and absence proofs. |
| [`@chronolog/state-tree`](../packages/state-tree/src/index.ts) | [One state tree for every domain](STATE_TREE.md): the crate `rust/core/tree` as WebAssembly, proofs of single places, permissions as paths. Nothing uses it yet. |
| [`@chronolog/datalog`](../packages/datalog/src/index.ts) | Biscuit-style stratifiable Datalog authority, Reference Interpreter, SQL/DBSP + DRed evaluator, and prolly commitments. |
| [`@chronolog/kernel`](../packages/kernel/src/index.ts) | ML-DSA-65 signed entries, domain folds with atomic `upgrade`, sovereign fuel/gas and intrinsic Negentropy. |
| [`@chronolog/derivations`](../packages/derivations/src/index.ts) | ML-DSA-65 signed claims, challenges, sanctions and disclosure-scoped clean-fork SQLite-CAS reconstruction. |
| [`@chronolog/peer-session`](../packages/peer-session/README.md) | `LogApplicationSession`, `LogSession`, `LogService`, genesis builders, HTTP sync, tab owners, the kernel entrypoint (`/kernel`), the CAS mirror (`/mirror`), native ownership, views and tools. |
| [`chronolog-consensus-cores`](../protocols/README.md) | Pinned Raft/Malachite cores behind one step machine and WASI reactor, certified checkpoint compaction/catch-up, and actual Stateright model checking. |
| [`@chronolog/pack`](../packages/pack/README.md) | Deterministic esbuild packer, determinism linter, tarball ingester, lockfile, registry client. |

---

## Development

```sh
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test && pnpm build
pnpm test:protocols   # pinned Rust cores, Stateright/native boundary tests, real host integration
```

Standalone tarballs:

```sh
pnpm package:session     # @chronolog/peer-session (zero native builds)
pnpm package:pack        # @chronolog/pack
```

## Documentation

- [Chronolog CRDT Contract](CRDT_CONTRACT.md): formal invariants for ordering, state roots, the public/encrypted partition, reducers, SQLite-CAS, key groups, admission, seals, builders, signals and snapshot verification.
- [Chronolog Datalog Formal Specification](DATALOG_SPEC.md): normative semantics, canonical encoding, prolly-tree proof keys and multi-evaluator parity law for `@chronolog/datalog`.
- [Unified CAS, Packages, Derivations & Registry](PACKAGES_AND_DERIVATIONS.md): CAS formats, fuel and WASM instrumentation, mirrors, `$builders`, `@chronolog/pack` and the registry log.
- [Derivations, claims, challenges and sanctions](DERIVATIONS.md): one derivation model, salted private inputs, independent computation verification, quorum-resolved challenges and sanctions.
- [Lifecycle of a write](authored-operation-set.md): authoring, the returned operation, ordering, reactive views and checkpoints on a page log.
- [Browser Storage Architecture](browser-storage.md): multi-tab IndexedDB, tab owners and capability probing.
- [Log templates](TEMPLATES.md): many logs from one pinned reducer set and `rebindTopic` upgrades.
- [Forking and merging](FORKS.md): Merkle fork identities, closed/open forks, registration, reviewed cherry-picks and selective merges.
- [Performance](PERFORMANCE.md): the sync-v3 protocol, kernel cost model and the `pnpm bench` harness.
- [Reducer worker](KERNEL_WORKER.md): reducer calls off the session thread (`reducerHost`), so a long call never stalls sync, storage, queries or signing.
- [Documentation Index](README.md).
