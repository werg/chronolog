# Chronolog CRDT Contract

## 1. Core Model: Flat Timestamp-Ordered Operation Set

A Chronolog chain is identified by `logId = hashDomain('genesis', encodeLogGenesis(genesis))`.

All state is deterministically derived by folding a **flat set** of signed operations (no `parents` hash-links) sorted strictly by the canonical comparator:

```text
(authorTimestampMs ASC, authorPublicKeyBytes ASC, opIdBytes ASC)
```

No peer, host, relay, finalizer, transport receipt, or selected branch may assign operation order. Late arrival of an earlier operation triggers a deterministic suffix replay from the nearest cached snapshot.

### Signatures

Every Ed25519 signature in the protocol (operations, records, attestations, checkpoints, reducer
`chronolog:crypto` checks, blind hosts) is accepted by one rule, `verifyEd25519Sync` /
`verifyEd25519` in `@chronolog/protocol`:

1. byte-level prechecks: a 32-byte key and 64-byte signature; `S < L`; `A` and `R` canonically
   encoded (`y < p`, and no sign bit on the two `x = 0` points); neither `A` nor `R` one of the
   eight small-order points (a byte compare against their canonical encodings);
2. the cofactorless RFC 8032 equation `[S]B = R + [k]A`, `k = SHA-512(R || A || M) mod L`.

On prechecked inputs every correct cofactorless verifier gives the same answer (what remains is
exact group arithmetic), so a replica may use its platform's verifier (WebCrypto in browsers and
workerd, OpenSSL in Node) or the pure-JS one: `tools/test-ed25519-differential.mjs` checks this
on the Wycheproof and "Taming the many EdDSAs" vectors plus generated mixed-order cases.
Results are a pure function of the bytes and are remembered per (key, signature, message hash).
This replaces the earlier cofactored rule (noble `zip215: false`, which also accepted some
mixed- or small-order `R`): it is a tightening that every honestly produced signature passes,
and existing logs replay identically (`old-format.test.ts`).

## 2. Two-Way Public/Encrypted Control Partition

On chains with `privateLog: true`:
- Control topics (`$reducers`, `$admission`, `$seals`, `$keys`, `$publications`, `$mounts`, `$builders`) may ONLY be mutated by `visibility: 'public'` operations.
- Public operations can ONLY read `$*` topics and `public` CAS nodes.
- Application (non-`$`) topics may ONLY be mutated by `visibility: 'encrypted'` operations (wrapped in `EncryptedOperationEnvelope` under an epoch key).
- Each application topic belongs to exactly one key group: `$reducers.topics[t].group` (an opaque 64-hex id), or `default` when unset. An encrypted op of group `g` (the envelope's group, bound in the AEAD AAD) may only write topics of `g` (`group:mismatch`) and observes only `$*` plus the topics, outcomes and last-op ids of `g`. On private logs a topic's group binding is immutable: a bound topic is never unbound or moved (`reducers:group_binding_immutable`).
- Idempotency deduplication is scoped by `(visibility, author, operationId)`. The consumed-key set is a deterministic function of the ordered history (committed by `historyDigest`) and is committed as a `seenOpsRoot` CAS node whenever state is exported (materialized cache, snapshot bundle, checkpoint bootstrap).

**Guarantee:** A blind host (`blindHostMode: true`) with the same public facts and history policy inputs as a full replica derives identical control topics and an identical `public` partition root (§4). Idempotency is partition-scoped, and history policy receives only the public operation references on private logs. The resulting time closure applies to decrypted operations on the replicas that hold them.

## 3. Hash-Pinned Packages, Scoped Import Maps & Pure WASM (`$reducers`)

`$reducers` defines:
- `runtime`: pinned JS engine (`quickjs-ng@0.32.0`) and builtins (`chronolog:crypto`, `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`).
- `imports`: map of bare module specifiers to `cas:sha256-<64-hex>` hashes in CAS (either single-file leaf modules or `chronolog-pkg/v1` Merkle-DAG packages).
- `topics`: map of topic names to `{ module, export?, config? }` (accepting either an import alias or a direct `cas:sha256-<64-hex>` reference).

Execution invariants:
- Fresh `QuickJSContext` per `reduce()`, `query()`, `describe()`, `authorize()`, `verify()`, `admit()`, `onConflict()`, and `derive()` invocation with deep-frozen inputs (`state`, `tx`, `ctx.config`, `ctx.topic()`, `ctx.query()` and `ctx.mountQuery()` results, verify's `before`/`after`). `ctx.logId` is the log ID for log-bound calls and `null` for standalone derivations. Nested topic queries run against the invocation's visible working state, including earlier updates of the same transaction.
- JSON crosses the VM boundary as *views* (`packages/materializer/src/vm-json-bridge.ts`): a large container is a frozen Proxy filled by one host call on first touch, and an object view answers single-key reads (`get`, `in`, `hasOwnProperty`) one key at a time, so an invocation pays for what it reads. A view behaves as deep-frozen plain data (keys, order, values, `Array.isArray`, `Object.isFrozen`), with one difference: a key read on an object view before any whole-object operation reports `configurable: true`. Results leave through the same bridge: a view the reducer returns (or embeds) crosses as a reference and the host reuses its own object, so a new state shares every untouched subtree and only new containers cross, are validated, and are hashed. Outputs are validated as before (plain data, finite numbers, no `undefined` array elements, `normalizeJsonValue` depth 32 and 16,384 values, counting referenced subtrees). View ids are per occurrence, so whether host state shares subtrees or holds equal copies never changes what a reducer sees or is charged.
- Fuel counts QuickJS interrupt ticks, host bridge calls and bytes, metered WASM instructions, SQLite steps and page reads, and the JSON transfer meter: every byte of a view fill or result export plus 64 bytes per container crossing the boundary, at 32 KiB per fuel unit. Parsing, freezing and stringifying whole states inside the VM (formerly ticks proportional to state size) no longer happens.
- Non-deterministic globals (`Date`, `performance`, `Math.random`, `Intl`, `WeakRef`, `FinalizationRegistry`) are stripped in the determinism prelude (while preserving `BigInt`), and deterministic fuel metering (`limits.maxFuel`) rejects runaway loops uniformly as `vm:fuel_exhausted`.
- **Fuel policy (`$reducers` fuel-policy schema v1, `packages/materializer/src/fuel-policy.ts`).** Each binding may carry `fuel: 'inherit' | { mode: 'metered', max } | { mode: 'unmetered' }` (omitted = `inherit` = metered at genesis `limits.maxFuel`). There is ONE budget per top-level invocation (`reduce`, `query`, `authorize`, `verify`, `admit`, `onConflict`, `describe`), set by the invoked binding and shared by its nested `ctx.query()` calls, host bridges, SQLite and WASM; there are no per-call or per-query caps. `unmetered` takes effect only when the binding's resolved module hash is a standard module (implicitly allowed; every shipped standard hash is kept in the append-only `std/hash-history.ts`) or is listed in `$reducers.unmetered` (strictly ascending `cas:sha256-<hex>` refs); otherwise the binding runs metered at the inherited budget. `$reducers.fuelPolicy` is the schema version (omitted = 1). Administrators edit the allowlist with `{ unmetered: { add, remove } }` and the binding policies with ordinary `topics` updates on `$reducers` (under `attestedReducers` non-administrators can change neither); `$seals` can freeze the allowlist (`paths: { $reducers: { unmetered: 'frozen' } }`). Policy changes take effect at their canonical log position, like reducer upgrades. Logs without these fields replay exactly as before. `createLogGenesis({ fuel: 'trusted' })` makes the standard control bindings unmetered and puts every module the genesis pins on the allowlist, binding its application topics unmetered.
- **Unmetered invocations, the watchdog and quarantine.** An unmetered invocation keeps the deterministic memory limit and stack budget and has no fuel limit; a LOCAL wall-clock watchdog (`unmeteredWatchdogMs`, default 30 s, consensus calls only) stops one that hangs (`ReducerStuckError`). That is never an outcome: the kernel halts before the op (later ops wait), reports it as `stuck` (`KernelMaterializeResult.stuck`, a `stuck/op:<opId>` pending dependency, `session.status.stuck`) and does not re-run it against the same prefix (`kernel.retryStuck()` forces a retry). An administrator's `$reducers` update `{ quarantine: opId }` (`session.quarantine(opId)`, authored 1 ms before the op so it sorts first) adds the id to `$reducers.quarantined`; on reaching a quarantined op the kernel records `rejected` / `quarantined` without evaluating it, so every replica assigns the same outcome. `perfCounters()` reports `reducer.<metered|unmetered>.<module8>:<export>.{calls,fuel,ms}`.
- **Native jets (`packages/materializer/src/native-jets.ts`).** The standard control modules (`chronolog/admission`, `groups`, `keybox`, `seals`, `publications`, `mounts`, `builders`) are also compiled to host JavaScript (`tools/build-std-jets.ts` → `std/jets.generated.ts`, checked by `native-jets.test.ts`). A jet is selected only when the invoked module resolves to the exact source hash it was compiled from, every standard module it imports resolves to its jet's hash through the same import map, its builtins are enabled with the expected ids and its module nodes are readable in the call's partition. It reproduces the QuickJS call: deep-frozen arguments, the same `ctx` members and coercions, `chronolog:crypto` / `chronolog:cas` with the same results and fuel charges, a fresh module instance per call, and the VM's result normalization. Anything it cannot reproduce exactly (an error other than `ctx.reject`, a result the export would refuse, recursion deeper than a fixed bound inside the QuickJS stack budget, an unemulated builtin, `ctx.mountQuery`) is run in the VM instead, so moving code between the native and trusted tiers never changes an outcome. Under metering a jet call reports sound fuel bounds `[L, U]`; the sandbox charges `L`, accepts when the upper sum fits the budget, reports `vm:fuel_exhausted` when the lower sum does not, and otherwise re-runs the whole invocation in the VM (docs/PERFORMANCE.md, "Optimistic native under metering"), so the outcome is always the VM's. `CHRONOLOG_NATIVE_JETS=shadow` runs every jet call in the VM too and throws on any difference; `CHRONOLOG_GENESIS_FUEL=trusted` makes `'trusted'` the genesis default, so a whole suite can run as that differential.
- Recursion depth is limited deterministically: QuickJS checks a fixed stack budget against its own WASM shadow stack (identical on every engine; a host-native overflow is latched and ends the call uncatchably), and the WASM instrumenter injects a call-depth counter that traps at a fixed `maxCallDepth`. Both surface as `vm:stack_exhausted`.
- `chronolog-pkg/v1` packages enforce scoped dependency resolution (eliminating diamond conflicts), package-local `./`/`../` relative imports, and per-package `builtins` capability attenuation.
- Pure WASM reducers (`runtime: 'wasm-pure'`, `chronolog-wasm/v1` ABI) and `chronolog:wasm` libraries reject non-`chronolog` host imports and cache compiled `WebAssembly.Module` instances per `cas:sha256-...` hash.
- Missing CAS chunks, modules, packages, or SQLite pages trigger an **uncatchable host-level `MissingDependencyError`** that user JS `try/catch` cannot swallow; replay halts cleanly before that operation until the missing dependency arrives (via `cas-want` subgraph pull or `casMirrors`).
- Historical `$reducers` package hashes remain pinned in `TopicKernel.gcRoots()` across the active replay window so late-arriving ops and `materializeAt()` time-travel survive GC.
- If `$reducers` has no topic binding for `"$reducers"`, rules are permanently frozen.
- External Chronolog logs are never live-queried; cross-log state is composed deterministically via pinned signed snapshots in `$mounts` (`ctx.mount()` / `ctx.mountQuery()`).

## 4. Partitioned State Roots, History Digests & Revision Identity

State is partitioned: `public` holds the `$*` topics and is advanced by public ops; every key group `g` (`default` or an opaque group id) holds the application topics bound to it and is advanced by encrypted ops of `g`. On logs without `privateLog`, everything is in `public`. After each operation:
- `topicHash(t) = H(topics[t])` (domain `chronolog/topic/v2`), a Merkle hash recomputed only for the containers the operation created: `H(v) = hashDomain('topic', canonicalCbor(v))` for a primitive, and for a container `H(c) = hashDomain('topic', canonicalCbor(shallow(c)))`, where `shallow(c)` is `c`'s canonical JSON-CBOR (sorted keys, integers as integers, other numbers as `{ $f }`) with every container child replaced by the 32-byte byte string of its own hash. JSON has no byte strings, so the encoding is injective; a container of primitives hashes as its canonical CBOR. `maxTopicStateBytes` is checked against the exact canonical CBOR size, computed the same way (`packages/materializer/src/json-tree.ts`).
- `partitionRoot(p) = hashDomain('partitionState', cbor([p, { [topic in p]: topicHash }]))`
- `stateRoot = hashDomain('state', cbor({ [p]: partitionRoot(p) }))` (state domain `chronolog/state/v4`) over the partitions the replica holds
- `historyDigest(p) = hashDomain('partitionHistory', cbor([p, prevHistoryDigest(p), opId, outcome, rejectionCode, canonicalEvents]))` for the op's partition only
- `historyDigest = hashDomain('history', cbor({ [p]: historyDigest(p) }))` (domain `chronolog/history/v2`)
- `revision.digest = hashDomain('revision', cbor([historyDigest, stateRoot, view, policyContextDigest]))`

**Invariant:** two replicas that hold the same public operations and the same operations of partition `p` compute identical `partitionRoots()[p]` (state root and history digest), whichever other key groups either can decrypt. This holds because (a) a partition's topics are written only by its own ops, (b) an op's evaluation observes only `$*` and its own partition (and `$*` at time `t` is a function of public ops alone), and (c) topic-to-partition assignment is a function of public `$reducers` bindings that never move a bound topic. A blind host holds `public` only and matches every full replica there. The combined `stateRoot`/`historyDigest` compare replicas that hold the same set of partitions. Encrypted envelopes carry no `authorTimestampMs`: ordering within a group needs its key, and leaving the timestamp out keeps `hideEnvelopeAuthor` envelopes free of a per-author timing side channel.

Checkpoints and snapshots carry `topics`, `seenOpsRoot`, `historyDigest` and the per-partition `historyDigests` (which must combine to `historyDigest`); restoring them and replaying the suffix produces the exact same `stateRoot` AND `revision.digest` as a cold replay from genesis. Per-operation cost is O(changed state), not O(history): no per-op seen-set node, no whole-state clone.

### Snapshot trust

A snapshot is a v4 bundle (`packages/peer-session/src/snapshot-codec.ts`) whose plaintext header states what it covers: `stateRoot`, `historyDigest`, `seenOpsRoot`, the per-partition `[stateRoot, historyDigest]` pairs (which must combine to the top-level roots exactly as above), the covered op ids and (private logs) covered envelope digests, each as `[count, computeIncludedSetDigest(ids), ids]`, and the admission evidence that attests it. A replica adopting a bundle decides trust from the bundle alone, with two outcomes only:

- **Verified:** the last embedded evidence record is an admission checkpoint that the log's `$admission` policy (evaluated over the replica's control state, or genesis when it holds none) verifies, and its `stateRoot`, `historyDigest`, `seenOpsRoot`, partition roots and inclusion set equal the header's. The state is adopted as an attested frontier.
- **Provisional:** anything else (no evidence, evidence for another frontier, a policy the replica cannot evaluate yet). The state serves reads at once but is not re-exported, persisted or used for control decisions (roles come from the replica's own control replay). Once every covered op is held, a background replay of exactly those ops settles it without blocking reads: matching roots promote it, a mismatch drops it and the replica re-derives from its ops; either way the verified kernel replaces the adopted one and live views re-derive when the state changed. Read views pin the kernel they were taken on, so a swap never breaks a read in flight.

The seal (Ed25519 over the header and the body hash) binds the sealer and rejects tampering; it confers no trust by itself. A replica's local materialized cache is the same bundle sealed by its own device; it is trusted as the replica's own store (sealer must equal the device key). Blind hosts read the header (`readSnapshotBundleHeader`) without keys and can check the evidence against their public control replay, so mailbox compaction can be keyed to the covered envelope set.

## 5. Key Groups, Hybrid Post-Quantum HPKE, Key-Tagged TreeKEM & Anonymous Envelopes (`chronolog/groups`)

- Each device holds a persistent Ed25519 signing identity, a persistent X25519 `wrapKey`, and a persistent hybrid post-quantum X-Wing (`ML-KEM-768 + X25519`) `pqWrapKey`.
- Every distributed key is a **key group** `{ distribution: 'flat' | 'tree', policy, currentEpoch, epochs: { [n]: { epoch, suite?, keyCommitment, mailboxVerifyKey?, boxes | treeRef } }, admins?, members? }`, maintained by one standard module, `chronolog/groups`, whose rotation, write-once grant and lockbox validation core (`chronolog/keybox`) serves two registries:
  - **Envelope groups** in public `$keys.groups` (`chronolog/groups:keyGroups`). `default` is the log key; every other group id is an opaque 64-hex id (labels are rejected), so public state never names a group's label or its topics. Recipients must be `$admission` readers; grants come from an administrator, the member itself, or its `admittedBy` admitter; administrators create (`createGroup`) and rotate (`rotateGroupEpoch`); `grantGroupBoxes` backfills.
  - **Private groups** in an encrypted application topic (`chronolog/groups:privateGroups`): existence, `admins`, `members` and rotations stay inside the encrypted partition (invisible to blind hosts), with $O(1)$ member adds and forward-secret removals (new-epoch boxes only to remaining members). They key row-level `chronolog-group-box/v1` payloads (`session.groups.seal/unseal/unsealRows`, `chronolog/rls:groupBoxPolicy`). Private groups are flat.
- Every lockbox names its suite (`hpke-x25519-aes256gcm` or `hpke-xwing-aes256gcm`) explicitly; a box never inherits an epoch's suite, its encapsulated-key length must match its suite, and a box below the group's `minSuite` is rejected rather than relabeled.
- Per-group `policy`: `rotateOnRemove`, `maxOpsPerEpoch` (kernel-enforced per `(group, envelope epoch)` in canonical order), `minSuite`, `paddingBucketBytes`, `hideEnvelopeAuthor`. `distribution` is the epoch kind members author by default; both kinds are accepted so a rotation authored concurrently with a distribution change is not lost.
- Encrypted envelopes carry the group id (omitted for `default`, else 32 bytes) bound into the AEAD AAD, and use 192-bit HKDF-SHA256 per-operation AES-256-GCM subkeys (`hkdf-aes-256-gcm`) with optional power-of-2 bucket padding. When the group's `hideEnvelopeAuthor` is set, outer `envelope.author` is zeroed (`ANONYMOUS_AUTHOR`) and authenticated via `mailboxTag` signed by the epoch's derived Ed25519 mailbox key, so blind hosts (which receive `mailboxVerifyKeys` per group) reject unauthorized uploads without learning writer identity or payload length.
- Sub-linear $O(\log N)$ **Key-Tagged TreeKEM** works for any envelope group (`chronolog-keytree-dag/v1` + `chronolog-keytree-subtree/v1`, scoped per group) with decoupled per-epoch roots, `targetPubKeyHash`-tagged copath boxes, an updater self-box, and deterministic `needsRotation` healing (`staleMembers`, `staleGroups`). See [Sub-Linear Group Key Rotation](SUBLINEAR_GROUP_ROTATION.md).
- A reader may lose read access only in an operation whose earlier updates rotated every key group (with `rotateOnRemove`) whose latest epoch it holds (`rotation_required`).
- Admitting a fresh device atomically updates `$admission` and grants lockboxes for retained historical epochs of the default group (`grantGroupBoxes`) so the device can decrypt and replay history. Any online key-holding reader may auto-admit a host-attested device with exactly the role the on-log policy pre-authorizes for it (§7). Members can self-rotate wrap keys via `$admission.rotateWrapKey`.
- One session `KeyStore` holds every key by `(group slot, epoch, commitment)`; a key is used only when its commitment matches the on-log `keyCommitment`.
- Encrypted envelopes are reconciled by `encryptedEnvelopeDigest` (not `opId` alone). When an offline device reconnects after its group rotated, it re-encrypts its exact original signed operation bytes under the group's newest epoch while preserving `opId`, `authorTimestampMs`, and signature.
- Under `open` history admission, membership and key grants are provisional until all earlier operations are known; post-revocation confidentiality applies to epochs rotated after revocation whose ciphertext is not distributed to revoked peers.

## 6. Deterministic SQLite-CAS Profile & Write RLS (`chronolog:sqlite`, `chronolog/rls`)

`chronolog:sqlite` runs stock SQLite + FTS5 + `sqlite-vec` on a 4 KiB Merkle-paged `CAS` VFS (64-way fanout):
- `actor()`, `op_id()`, `operation_id()`, `op_time()`, `tx_visibility()`, `chronolog_can()`, `chronolog_topic()`, `chronolog_topic_last_op()`, `chronolog_op()`, `chronolog_author_last_op()`, and `chronolog_topic_query()` plus read-only eponymous virtual tables `chronolog_tx`, `chronolog_topics`, and query-only `chronolog_history` are bound directly by the host kernel per operation.
- `random()` and `randomblob()` are disabled; `datetime('now')` and `localtime` modifiers resolve deterministically to UTC `op_time()`; `changes()` and `last_insert_rowid()` reset at every `openDb()` boundary.
- `PRAGMA recursive_triggers = ON` is always active.
- Three execution modes enforced by SQLite's C authorizer:
  - `mode: 'admin'` — DDL, DML, and trigger management (trusted reducer logic).
  - `mode: 'user'` — DML (`INSERT`/`UPDATE`/`DELETE`/`SELECT`) plus optional `ddl` allowlist (`createTable`, `alterTable`, `dropTable`, `indexOn`, `createView`, `dropView`). Never allowed to touch `_*` internal tables or `_rls_*` triggers.
  - `mode: 'readonly'` — pure `SELECT` queries and `validateExpr()`.
- `chronolog/rls` (`applyRls`, `sealRecipientsPolicy`, `groupBoxPolicy`) validates every user write predicate through SQLite's `mode: 'readonly'` parser (forbidding semicolons, sub-writes, and injection) before wrapping it in `BEFORE INSERT/UPDATE/DELETE` triggers with `RAISE(ABORT, ...)`.

## 7. Unified Admission (`$admission`) & Kernel-Enforced Immutability (`$seals`)

`$admission` unifies four concerns in one state-defined module:
1. **Per-operation fail-closed authorization (`authorize(state, tx, ctx)`):** Invoked automatically by `TopicKernel` before any non-`$admission` topic reducer runs; local topic reducers can only monotonically tighten, never weaken global admission.
2. **Optional semantic post-conditions (`verify(before, after, tx, ctx)`):** Pure, flat post-execution invariant check over `before`/`after` topic snapshots; failure rolls back the entire atomic multi-topic transaction.
3. **Consensus-agnostic history admission (`admit(state, { logId, ops, evidence, pinnedFrontier }, ctx)`):** Evaluates time-scoped `schedule` policies (`open`, `signed-frontier`, `threshold-quorum`, `member-quorum`, `optimistic-challenge`, `merkle-anchor`, `pinned-checkpoint`). Operations with `authorTimestampMs <= closedThroughMs` absent from `includedOpIds` are deterministically excluded. A locally pinned frontier fixes the included set through its closed time, including when subsequent evidence advances that time. For private logs, evidence shared with blind hosts is public. Use an open history for workflows that cannot disclose checkpoint inclusions.
4. **Ephemeral signal authorization (`query('$admission', { kind: 'signals', author })`):** `$admission.signals.rules` is an ordered list of `{ topicPattern, effect: 'allow' | 'deny', authors, maxTtlMs?, allowRelay? }`. `topicPattern` is an exact topic, `'*'` or a trailing-`*` prefix. Each `authors` entry is `'*'`, a 64-hex public key (one subject), a capability of the shared grammar (`reader`, `writer`, `administrator`, `publisher`, `member`, `guardian`, `agent`, `scope:<name>`), or an array of those that must all hold. `$admission` resolves the rules whose authors match one author, in order; the verifier (`signalRulesAllow` in `@chronolog/signals`) lets the first of them whose topic matches decide, and denies a topic no rule matches. Rules never list keys to stay current: a newly admitted writer matches `writer` at once. A malformed policy denies everything. The default is `[{ topicPattern: '*', effect: 'allow', authors: ['reader'] }]`. Sessions cache the resolution per `(stateRoot, author)` for at most 30 s (member expiry), so revocations take effect immediately on `@chronolog/signals` live lanes.

`$seals` is a plain-data, kernel-enforced monotonic ratchet table (`{ reducers, paths }`):
- Existing seals can never be removed or weakened (`append-only` may tighten to `frozen`, never reverse), enforced directly by `TopicKernel` before every commit.
- `reducers[topic] = true` pins the topic's resolved `(moduleRef, export, config)` (including resolved `$reducers.imports` CAS hashes).
- `paths[topic][dotPath] = 'frozen' | 'append-only'` locks a JSON subtree forever (auto-sealing `reducers[topic]` by default unless `allowMutableReducer: true` is specified).
- On private logs `$seals.paths` may only name `$*` topics (`seal:private_path_public`). Path seals of application topics live in the encrypted topic `chronolog.seals.<group>` of the topic's key group (`chronolog/seals:privateSeals`, which must be bound to that group). The kernel enforces them exactly like `$seals.paths` (monotonic, `frozen` / `append-only`), but only inside that group's partition and only for that group's topics (`seal:private_path_foreign_group`), so the blind host never sees private topic paths.

### Snapshot trust

`snapshotTrust` decides whose snapshot bundles (§4) a replica adopts without replaying the ops they cover. It is set at genesis (`createLogGenesis({ snapshotTrust })`) and changed by an administrator's `setSnapshotTrust { mode }`, a last-writer-wins register in canonical order on every preset; `query('$admission', { kind: 'snapshotTrust' })` reads it (`verify` when unset).

- `verify` (default): another device's bundle is adopted provisionally and serves reads at once; a background replay of the covered ops verifies it once they are held. The bundle is kept in the replica's store (`v2/<logId>/provisional-snapshot`) and re-staged on open until it settles, is rejected or is replaced, so a reload during a first visit re-adopts it instead of replaying; the provisional state itself is never sealed into the local cache.
- `administrators`: a bundle sealed by a member who was an administrator at the bundle's frontier is trusted for the ops it covers, with no replay; ops after the frontier materialize normally. `session.auditSnapshot()` can still replay the covered ops later.
- `none`: another device's bundle is never adopted; the replica replays its ops before reads (high assurance). Its own sealed local cache is still used.

The decision is made from the bundle header (`sealer`, frontier) checked against the replica's own `$admission` (its control replay of verified public ops, at the frontier's time), never from bundle or host state. A replay that does not reproduce a bundle's roots discards it, re-derives from ops (live views re-publish), reports `{ kind: 'snapshot_rejected', sealer, frontier, reason: 'replay_mismatch', trusted }` in `status.snapshotRejections`, and the replica never adopts that sealer's bundle for that frontier again.

**Trade-off.** Trusting administrators' snapshots means trusting them not to forge state, including content attributed to other authors: an administrator can seal any topic state, which it could not produce with signed ops alone (every op names and is signed by its author). Under `verify` and `none` a snapshot can never put content in another author's name; under `administrators` only an audit (or a later full replay) detects such a forgery.

### Member and lockbox maps

`$admission.members` (every preset) and each flat epoch's `boxes` in a key group are **bucketed keyed maps**: `{ [pk.slice(0, 2)]: { [pk]: value } }`, 256 buckets by the first public-key byte. A bucket exists exactly while it holds a key, so from the first write on the shape is a function of the key set and every replica stores it byte-identically. A one-member admission, update or grant rewrites one bucket and the bucket index, not the whole map. Reads also accept the flat form `{ [pk]: value }` (genesis documents, which `createLogGenesis` still writes flat, and states written by older std modules; a 64-hex key is a value, a 2-hex key a bucket) and, for `members`, the array form of logs created before members were keyed. The first write after such a state stores the whole map bucketed. Rosters and every list iterate in public-key order in either form. Clients read lockboxes with `keyedMapGet` / `keyedMapKeys` (`@chronolog/peer-session`), never `boxes[pk]`. Operation inputs (`rotateGroupEpoch.boxes`, `grantGroupBoxes.epochBoxes`) stay flat `{ [pk]: box }` maps.

### Attested policy, roles and invites

The attested policy of `chronolog/admission:attestedAdmission`, `$admission.admission`, holds `hostKey`, `mode` (`attested` | `strict`), `accounts`, `grant` (owner grant), `agentGrant`, `invites`, `removed` and `groupPolicy`. It is written whole only at genesis. Afterwards each field has its own administrator action, evaluated over the merged state in canonical order:

- Single-valued fields are last-writer-wins registers in canonical order: `setMode { mode }`, `setOwnerGrant { grant }`, `setAgentGrant { grant }`, `pinHostKey { hostKey }`, `setGroupPolicy { groupPolicy }`. A grant is `{ reader, writer, administrator, publisher, scopes? }`. Unset flags take the defaults: owner grant, full administrator; agent grant, reader + writer. An unset `publisher` follows `administrator`.
- Set-valued fields change only through add/remove actions: `addAccount` / `removeAccount { account }`, `createInvite { invite }` / `revokeInvite { inviteId }`, and `removeMember { publicKey }`, which records the key in `removed` (an administrator's re-admission clears it).
- An invite id is created once (`invite_exists`), so revocation is final and a use count never resets.

Concurrent edits of different fields therefore never conflict, and no stale whole-object rewrite can drop a removal or un-revoke an invite. There is no whole-policy replacement action.

**Who may admit whom.** An administrator may admit any member with any role. Any other current reader may admit only a newcomer that carries a valid host attestation (`chronolog/host-attestation/v2`, bound to `logId` and in its time window at the operation's `authorTimestampMs`: `issuedAt - 2 min <= authorTimestampMs <= issuedAt + 1 h` and `authorTimestampMs < expiresAtMs`, so an admission can be dated neither before the host issued the attestation nor long after; `HOST_ATTESTATION_SKEW_MS`, `HOST_ATTESTATION_MAX_AGE_MS` in `@chronolog/protocol`; rejections `attestation_issued_invalid`, `attestation_not_yet_valid`, `attestation_stale`, `attestation_expired`), outside `strict` mode, not in `removed`, and only with exactly the grant the on-log policy pre-authorizes for the attested subject:

- the owner `grant` for an attested account in `accounts`;
- `agentGrant` when that account's attestation has `subject: 'agent'`;
- the invite's role (`reader` | `writer` | `admin`, with optional `publisher` and `scopes`) for an attestation naming a live invite.

That grant can include `administrator`. The authority comes from the policy plus the host attestation, not from the admitter, so the admitter's own role does not bound it. The member's `subject` must equal the attested `subject` (`attestation_subject_mismatch`), and a member whose `subject` is `'agent'` holds the `agent` capability.

**Invite caps.** `invites[i].uses` counts the new members admitted under the invite, in canonical order (re-admitting an existing member does not count). A non-administrator admission under an invite whose `uses` has reached `maxUses` is rejected (`invite_exhausted`); `maxUses: 1` is a single-use invite. Of two concurrent redemptions of a single-use invite, every replica accepts the canonically earlier one and rejects the other.
