# Chronolog architecture

Chronolog is a **local-first, freely programmable deterministic CRDT runtime** for JavaScript, WebAssembly and edge runtimes. It turns any deterministic state transition function (a relational SQLite database with FTS5 and vector search, a pure WebAssembly kernel, a static web release) into a strongly eventually consistent, end-to-end encrypted, offline-capable replicated system.

- **Freely programmable and self-bootstrapping:** the genesis operation defines the rules by which later operations reduce state, including the rules for changing the rules: `$reducers` (code), `$admission` (membership, authorization and history admission), `$seals` (irreversible immutability), `$keys` (key groups), `$publications` (static releases), `$mounts` (cross-log dependencies) and `$builders` (build trust).
- **One Merkle-DAG content-addressed store (CAS):** code packages, directory trees, public and encrypted blobs, 4 KiB-paged SQLite databases, TreeKEM key trees, build derivations and attestations share one hash space with exact mark-and-sweep GC, one-round-trip subgraph pulls and untrusted HTTP mirrors.
- **Deterministic execution across JS and WebAssembly:** reducers run in QuickJS-NG with scoped package resolution, per-package capability attenuation and one deterministic fuel budget, or as instrumented pure WebAssembly (`chronolog:wasm`, `runtime: 'wasm-pure'`).
- **Challengeable derivations:** builds, page publications, state and control snapshots and notary checkpoints are one model: a pinned `chronolog-drv/v2` function over pinned (private: salted) inputs, vouched for by signed claims. Clients independently verify the computation and use their own output on a mismatch, and a quorum-confirmed `$builders` challenge sanctions the dishonest signer or the false challenger. See [Derivations, claims, challenges and sanctions](DERIVATIONS.md).

---

## Core Architecture

### Verified cross-log sharing

[Observations](SHARING.md) connect independently governed logs through strict replay exports or a fixed transparent proof-backed device predicate. Every receiver verifies the computation; source disclosure and target permissions remain separate. Evidence joins by exact source coverage and can retract maintained permissions and dependent writes. The initial profiles are bounded and single-hop; see the guide for privacy, retention and proof limits.

## 1. A Flat, Timestamp-Ordered Operation Set

A log is an **unordered set** of standalone, ML-DSA-65-signed operations. A root log's identity is its genesis hash; a branch extends that identity with a Merkle chain of signed branch origins. Every operation signs its target `logId`, and state-defined admission decides whether a destination also accepts selected source logs. Ordinary operations carry no causal parent links.

Every replica derives the same total order by sorting the operations it has seen:

```text
(authorTimestampMs ASC, authorPublicKey ASC, opId ASC)
```

No peer, relay, host or validator assigns order. Replication is set reconciliation (sync-v3 range fingerprints over Iroh, WebRTC, WebSocket or HTTP) plus on-demand subgraph pulls for referenced CAS hashes.

### 2. O(changed) Rollback-and-Replay over One CAS

Convergence is a property of deterministic reduction, not of bespoke merge algorithms:

```text
State  = Map<TopicName, StateValue>
Kernel : (State, Operation) -> State
```

- **Offline authoring:** devices sign and persist operations before any network I/O and materialize them locally at once.
- **Partitioned state roots:** each topic hash is recomputed only when the topic changes. Topic hashes combine into one root per partition (the `public` partition plus one per key group), and partition roots combine into the log's `stateRoot` (`chronolog/state/v4`); history digests work the same way. A blind host and every full replica agree on the `public` partition, whatever groups they can decrypt (`session.partitionRoots()`).
- **Late arrivals:** an earlier-timestamped operation rewinds to the preceding snapshot and replays only the suffix. A local success is therefore provisional, and replay costs more the further back a late operation lands ([measured replay costs](PERFORMANCE.md#ordered-sqlite-insertion)).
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
- **Reducer context:** reducers see deep-frozen inputs and a `ctx` with `ctx.logId`, `ctx.topic()`, `ctx.query()`, `ctx.can('writer' | 'scope:x'[, actor])`, `ctx.reject()`, `ctx.mount()` and `ctx.mountQuery()`. `Date`, `Math.random` and `Intl` are removed. `chronolog:crypto` is `crypto@4`: SHA-256, HMAC-SHA256, ML-DSA-65 and P-256 (`verifyP256(pub, msg, sig, 'der' | 'compact')`; the format is required).
- **One deterministic fuel budget:** `GenesisLimits.maxFuel` is required and part of the signed genesis (genesis builders fill in a default). One `FuelMeter` per call covers QuickJS, nested `ctx.query()` calls, host bridges (charged per byte), metered WASM and SQLite (VDBE steps and page reads). QuickJS also has a deterministic stack limit. The outcome is `vm:fuel_exhausted` or `vm:stack_exhausted` at the same point on every replica. A wall-clock watchdog applies only to local reads (`local: true`), never to consensus calls, which run in a fresh runtime. A missing CAS node raises an uncatchable `MissingDependencyError` until it is fetched.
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

### 6. Forks, Branches and Reviewed Imports

- **Branch origin:** a signed origin commits the child's effective genesis and links it to its parent's identity. The branch author may replace application state, reducers, admission, keys and seals for the child.
- **Fixed origin, configurable following:** every branch pins an exact parent history and its replay-derived state, then applies an unrestricted genesis rewrite. The closed/open presets choose initial source-admission rules. Subsequent parent operations always run under the child's roles and reducers; they cannot reconstruct its origin or reapply copied history.
- **Cooperative branches:** `$branches` records member notices, administrator-selected operation hashes, whole-branch inclusion and closure. Notifications alone grant no import permission. `includeHistory` and `mergeBranch` import a selected history atomically under the destination's pre-inclusion permissions.
- **Cherry-pick and merge:** destination-signed operations can carry an original signed operation as verified `importedFrom` provenance. They run at the destination author's timestamp under the destination's admission and reducers; importing never impersonates the original author. The source signature proves authorship, not acceptance or semantic compatibility.

See [Branching and merging](BRANCHING.md) for the session API, replay semantics, private-state bootstrap and policy recipes.

---

## SQLite as a Replicated Topic (`chronolog-db` and `chronolog/sql`)

Rollback-and-replay works for any deterministic reducer over CAS, so a relational database is an ordinary topic reducer (`chronolog/sql`):

- **Merkle-paged SQLite + FTS5 + `sqlite-vec` in WebAssembly:** stock SQLite compiled to `sqlite-cas.wasm` over a 4 KiB Merkle-paged VFS. A commit flushes only dirty pages and returns a 32-byte `dbRoot`; rewinding across `CREATE TABLE`, `ALTER TABLE`, indexes and triggers is a pointer swap.
- **Deterministic profile and read-only introspection:** `random()` and `randomblob()` are disabled; `datetime('now')` and `localtime` resolve to the operation's UTC `op_time()`. The kernel binds `actor()`, `op_id()`, `operation_id()`, `op_time()`, `tx_visibility()`, `chronolog_can(capability[, actor])`, `chronolog_topic(name)`, `chronolog_topic_last_op(name)`, `chronolog_op(op_id)`, `chronolog_author_last_op([author])` and `chronolog_topic_query(topic, input_json)`, plus three eponymous read-only virtual tables: `chronolog_tx`, `chronolog_topics` and query-only `chronolog_history`. SQLite work is charged to the reducer's fuel budget.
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

Presets, all from `chronolog/admission`, are built by `defineAdmission(model)` from one shared core: `attestedAdmission` (the default: host-attested membership plus guardian M-of-N recovery), `openAdmission` (public logs with blocking and vouching), and `multisigAdmission` (M-of-N governance without a host). `createAdmission({ base, reduce?, authorizeLogTarget?, authorize?, verify?, admit?, query? })` overlays custom hooks on any preset. The target hook is replaceable; the role overlay only tightens the base decision. Standard `$admission.logTargets` rules configure allowed sources, topics, timestamps and exact operation hashes, with optional `$branches` registry grants. Every member record carries `admittedBy`. Host attestations use `chronolog/host-attestation/v2`: the payload names the `logId` and an `expiresAtMs`, and attested wrap keys must match the member record.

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

- **Snapshots:** a replica can boot from a materialized snapshot. A candidate must reproduce the independently derived state before it can serve reads or confer permissions. See the [CRDT contract](CRDT_CONTRACT.md).
- **Reactive views:** `createLiveView` (coherent snapshots with topic and SQL-table invalidation), `forwardSessionEvents` (explicit retractions on suffix rewind) and `createViewStore` (local drafts).
- **Signals:** `@chronolog/signals` is a signed, bounded, ephemeral live lane governed by the `$admission` signal rules.

---

## Standard Modules

Chronolog pins 24 ES modules into public CAS at genesis. They are defaults, not built-ins: once pinned, each is ordinary on-log code that a log may configure, replace or upgrade under its own `$reducers` governance and `$seals`.

| Category | Module | Purpose |
| --- | --- | --- |
| **Control plane** | `chronolog/admission` | `$admission`: `defineAdmission`, `attestedAdmission`, `openAdmission`, `multisigAdmission`, `createAdmission`, and `adminOnlyReducers`. |
| | `chronolog/branches` | `registeredBranches` (`$branches`): cooperative notices, selective operation grants, inclusion and closure. |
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
      action: 'migrate',
      statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL)'],
      policies: {
        tasks: { insert: 'NEW.owner = actor()', update: 'OLD.owner = actor()', delete: 'OLD.owner = actor()' },
      },
    },
  }],
}
const dryRun = await session.simulate(migration)   // { ok, outcome, rejectionCode, changedTopics, ... }
if (dryRun.ok) await (await session.submit(migration)).materialized()

const rows = await session.query('tasks', { sql: 'SELECT id, owner, title FROM tasks ORDER BY id', format: 'objects' })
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

```text
Signed Operations (flat set ordered by authorTimestampMs, author, opId)
        │
        ▼
  TopicKernel ($admission gate, $seals, key-group partitions, state/v4 roots)
        ├──► QuickJS-NG Sandbox (scoped chronolog-pkg/v1, one FuelMeter, deterministic stack)
        │        ├── chronolog/sql        (declarative SQL, preconditions, RLS)
        │        ├── chronolog:sqlite     (SQLite + FTS5 + sqlite-vec on 4 KiB Merkle CAS)
        │        ├── chronolog:wasm       (instrumented pure WASM modules)
        │        ├── chronolog:crypto     (crypto@4: sha256, hmacSha256, verifyMLDSA65, verifyP256, canonicalJson)
        │        ├── chronolog:cas        (explicit-link content-addressed put/get)
        │        └── ctx.mountQuery()     (verified cross-log $mounts)
        └──► WasmSandbox (standalone runtime: 'wasm-pure')
        │
        ▼
  ContentAddressedStore (pkg, tree, blob, enc-blob, keytree, drv, SQLite pages)
        ├──► BytesStore (Memory | Browser IndexedDB | Node 22+ node:sqlite)
        ├──► Peer sync (sync-v3 + cas-want subgraphs over Iroh / WebRTC / WebSocket)
        ├──► HTTP sync (sync-v3 over POST /sync/control and /sync/mailbox)
        └──► WinterCG HTTP CAS & Derivation Mirror (@chronolog/peer-session/mirror)
```

Chronolog requires **Node.js >= 22.15** and has **no native C/C++ build dependencies**:

- **Node.js:** durable storage on the built-in `node:sqlite`. One process owns a device directory: `openExclusiveSqliteFence()` holds an OS-level exclusive SQLite lock, and `startNativeIpcServer({ fence })` serves other local processes only while that fence is held.
- **Browsers:** each tab's dedicated Worker owns keys, storage and reducer execution over shared multi-tab IndexedDB; the page imports a passive RPC facade (`@chronolog/peer-session/browser`) that never loads storage, QuickJS or SQLite. `connectTabWorkerOwner` / `serveTabWorkerOwner` wire up the Worker, its services and network leader election ([browser storage](browser-storage.md)).
- **Edge runtimes (Cloudflare Workers):** QuickJS-NG and `sqlite-cas.wasm` accept pre-compiled `WebAssembly.Module`s, and `createWorkerdWasmPlugin` bundles them with content-hashed names. `@chronolog/peer-session/kernel` and `/mirror` have no `node:*` imports. `runEphemeralHostedSession()` runs RAM-only sessions for hosted gateways and zeroes every key when done.

### Repository Packages

| Package | Responsibility |
| --- | --- |
| [`@chronolog/canonical`](../packages/canonical/README.md) | Canonical CBOR, domain-separated hashing, bytes and schema helpers. |
| [`@chronolog/crypto`](../packages/crypto/README.md) | ML-DSA-65 and P-256 verification, HMAC, RFC 9180 HPKE with mandatory ML-KEM-768, Key-Tagged TreeKEM, the epoch AEAD suite, mailbox keys, Shamir sharing. |
| [`@chronolog/protocol`](../packages/protocol/README.md) | Genesis, operation and encrypted-envelope formats, topic configuration, canonical order. |
| [`@chronolog/records`](../packages/records/README.md) | `BytesStore` implementations, the Merkle-DAG `ContentAddressedStore` and its codecs, framed peer channels. |
| [`@chronolog/authority`](../packages/authority/README.md) | Signed records, application input schemas, admission evidence, host attestations. |
| [`@chronolog/materializer`](../packages/materializer/README.md) | `TopicKernel`, `QuickJsSandbox`, `WasmSandbox`, derivations, attestations, and the 23 standard modules. |
| [`chronolog-db`](../packages/sqlite-cas/README.md) | Deterministic SQLite + FTS5 + `sqlite-vec` WASM over a 4 KiB Merkle-paged CAS VFS. |
| [`@chronolog/signals`](../packages/signals/README.md) | Signed, bounded, ephemeral live messages. |
| [`@chronolog/transport-webrtc`](../packages/transport-webrtc/README.md) | WebRTC data-channel and media transport with in-band negotiation. |
| [`@chronolog/transport-websocket`](../packages/transport-websocket/README.md) | Two-lane WebSocket peer transport. |
| [`@chronolog/peer-session`](../packages/peer-session/README.md) | `ApplicationSession`, genesis builders, HTTP sync, tab owners, the blind-host kernel (`/kernel`), the CAS mirror (`/mirror`), native ownership, views and tools. |
| [`@chronolog/pack`](../packages/pack/README.md) | Deterministic esbuild packer, determinism linter, tarball ingester, lockfile, registry client. |

---

## Development

```sh
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm docs:check
```

Standalone tarballs:

```sh
pnpm package:authority   # @chronolog/authority
pnpm package:session     # @chronolog/peer-session (zero native builds)
pnpm package:signals     # @chronolog/signals
pnpm package:pack        # @chronolog/pack
```

## Documentation

- [Chronolog CRDT Contract](CRDT_CONTRACT.md): formal invariants for ordering, partitioned state roots, the public/encrypted partition, reducers, SQLite-CAS, key groups, admission, seals, mounts, builders, signals and snapshot trust.
- [Sub-Linear Group Key Rotation](SUBLINEAR_GROUP_ROTATION.md): Key-Tagged TreeKEM over structural-sharing CAS DAGs.
- [Unified CAS, Packages, Derivations & Registry](PACKAGES_AND_DERIVATIONS.md): CAS formats, fuel and WASM instrumentation, mirrors, `$mounts`, `$builders`, `@chronolog/pack` and the registry log.
- [Derivations, claims, challenges and sanctions](DERIVATIONS.md): one derivation model, salted private inputs, independent computation verification, quorum-resolved challenges and sanctions.
- [Authored Operation-Set Guide](authored-operation-set.md): operation lifecycle, offline authoring, rewrapping, retention, views and checkpoints.
- [Browser Storage Architecture](browser-storage.md): multi-tab IndexedDB, tab owners and capability probing.
- [Log templates](TEMPLATES.md): many logs from one pinned reducer set and `planReducerSync` upgrades.
- [Branching and merging](BRANCHING.md): Merkle branch identities, closed/open branches, registration, reviewed cherry-picks and selective merges.
- [Performance](PERFORMANCE.md): the sync-v3 protocol, kernel cost model and the `pnpm bench` harness.
- [Reducer worker](KERNEL_WORKER.md): reducer calls off the session thread (`reducerHost`), so a long call never stalls sync, storage, queries or signing.
- [Documentation Index](README.md).
