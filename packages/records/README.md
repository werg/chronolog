# `@chronolog/records`

Storage and framing for Chronolog: the `BytesStore` interface and its implementations, the unified Merkle-DAG `ContentAddressedStore` with its object codecs, and bounded framed peer channels.

## Byte stores

- **`BytesStore`:** an async key/value interface with batched writes (`writeBytesMany`, `readBytesMany`, `deleteBytesMany`), `durability: 'relaxed' | 'strict'`, and optional prefix iteration.
- **`MemoryBytesStore`:** in-memory, for tests and ephemeral hosts.
- **`NativeBytesStore` (`@chronolog/records/native`):** Node's built-in `node:sqlite`, no native build step.
- **`IndexedDbBytesStore` (`@chronolog/records/indexeddb-browser`):** multi-tab ACID IndexedDB store with an atomic delta changelog. The changelog is pruned to what every live tab has acknowledged, bounded by `changelogWindow`; a tab whose cursor fell below the pruned floor gets `reset: true` and rescans. `probeIndexedDbBytesStore()` tests a scratch database.
- **Record envelopes (`record-envelope.ts`):** every stored value is length-bounded and checksummed (`MAX_RECORD_VALUE_BYTES`, `crc32`).

`compareAndSwap(key, expected, next, options?)` is an optional atomic publication capability implemented by all three stores. It replaces a value only when its current bytes exactly match `expected`; `null` requires the key to be absent, and differs from an empty byte array. Both input buffers are captured when called. A successful swap has the same persistence guarantee as a write with those options. A failed comparison changes neither the value nor its delta changelog. The IndexedDB implementation compares and writes in one transaction shared across connections and tabs, including the changelog update; the native worker uses one SQLite transaction with `synchronous=FULL`. Memory storage provides atomicity within the shared store object and remains ephemeral.

Consumers that publish a shared mutable index must check this capability before compacting the records it replaces. A `get` followed by `put`, or a queue on one store object, cannot substitute for a comparison atomic across all writers. Without the capability, retain the original records.

`conditionalBatch({ key, expected }, mutations, options?)` extends the same atomic comparison to a bounded transaction of puts and deletes. Each mutation is `{ key, value }`, with `null` deleting the key. All three stores implement it in the same transaction machinery as `compareAndSwap`; duplicate mutation keys are rejected. The 128-mutation limit includes application data and every revision or ownership record. A mismatch performs no mutations and emits no changelog entries. Transaction failures, including quota failures, roll back the batch. A lost acknowledgement after commit is uncertain: the retention helper propagates that error and never treats it as permission to retry an allocation. Buffers are captured before queued work, and successful results respect the requested durability. Consumers must not emulate this capability using separate reads and writes.

### Shared CAS ownership

`CasRetention` stores local availability metadata outside the collectible CAS namespace. It does not change CAS hashes, signed operations, execution state or admission. Construct it over the same `BytesStore` and CAS prefix as the node store. `supported` requires a real `conditionalBatch` backend and prefix enumeration; unsupported stores cannot perform destructive shared-store collection.

Each owner has a sorted set of root hashes. Durable named owners union roots by default, so input/resource ownership survives replacement of an acceleration cache. Named `mode: 'replace'` changes require `tryCommit` with the corresponding reference/data write in that same guarded transaction; the retrying `commit` helper rejects them. Retrying a storage transaction does not establish which replica state is newer.

Use `createOwner({ label, roots, parent?, writes? })` to allocate independent live owners for sessions, pending publications and captured views. Their revision-derived tokens have one lifetime: updates require an existing token, and release deletes its record. For a CAS batch, `casRetentionOwner(revision, label)` chooses a token and `{ owner: token, create: true, roots }` creates it in the same `tryCommit` as the node writes. A token can only be created under its original revision guard, so a delayed creation cannot resurrect a released owner. Subsequent ephemeral updates replace roots by default or explicitly union them.

`commit({ owners, writes, requireActive })` atomically publishes ownership changes, optional data/reference mutations and a new catalogue revision. `tryCommit(revision, update)` returns `null` on contention, allowing a CAS writer to rebuild its batch when the sweep epoch changed. `snapshot()` reads a stable union across every owner in this CAS namespace. A collector marks from that union and calls `sweep(snapshot.revision, nodes)` for bounded deletion; any intervening publication invalidates the deletion guard. Successful deletion also advances `revision.sweep`, allowing other CAS instances to invalidate cached claims that bytes are still persisted.

Automatic `commit` and `createOwner` calls may reuse the helper's last observed revision as an optimistic guard, avoiding a redundant metadata read. The backend still compares the exact revision bytes atomically. A failed comparison refreshes the revision; an uncertain storage error clears the hint and propagates without retrying the mutation. Public `revision()` calls and both stability checks in `snapshot()` always read fresh storage. Owner records are not cached.

Pending publications use an empty live parent and bounded child owners for every persisted chunk, so an unfinished graph stays available after a crash. Child publication requires its parent to remain live. Finalization publishes durable roots and releases the parent in one transaction; explicit discard releases that parent and prevents a stale publisher from recreating its holds. `snapshot().obsoleteOwners` identifies child metadata left behind by retired parents, and `prune(revision, owners)` deletes those records in bounded guarded batches. Temporary views and publications do not accumulate permanent tombstones. Explicit release of a durable named owner does leave a terminal record, preventing stale durable publications from reviving it. There is no lease expiry or age-based inference that a writer has died. Captured views remain retained until explicitly released. Existing CAS bytes without a catalogue fail with `CAS_RETENTION_UNINITIALIZED`; they are never silently treated as unowned garbage.

## Content-addressed store

`ContentAddressedStore` holds canonical explicit-link `CasNode`s, `hash = hashDomain('cas', cbor([bytes, sortedUniqueLinks]))`, in a `public` or `private` partition. It supports verified batch puts (`putManyVerified`), subgraph collection for one-round-trip pulls, and exact mark-and-sweep GC.

Async `put` is durable before returning. `put(bytes, links, partition, { staged: true })` explicitly joins an active replay batch and is persisted by `flushBatch`; without an active batch it remains durable. The opt-in does not change ordinary writes made concurrently with a replay batch.

### Private access in a shared device store

Use `new ContentAddressedStore({ store, scope: verifiedLogId })` for a log. `ApplicationSession.open` verifies genesis and supplies this scope before indexing or importing nodes. Private reads, synchronous caches, full exports and dependency prefetch require that log's explicit grant; public nodes remain shared. A CAS hash, link, provenance reference, retention root or application alias does not grant access. Supplying a node's verified canonical bytes grants only that node to the receiving log, so selective fork provisioning does not expose omitted parent state even when both logs use one physical store.

The private physical record stores one canonical body and its sorted log grants. Adding a grant uses the backend's real `conditionalBatch` transaction under the shared retention revision, preserving concurrent grants and collection fences. Hashes and exported wire bytes remain unchanged. Private writes by a scoped store require atomic storage and prefix enumeration (`CAS_SCOPE_REQUIRES_ATOMIC_STORE` otherwise); wrappers must forward an actual backend capability. A serial owner queue or separate get/put calls are insufficient. Memory, native SQLite and IndexedDB stores provide it.

An unscoped CAS is a trusted host utility for physical maintenance and cannot be passed to application reducers or peer serving. Its private writes grant no log by default. Collection traverses the complete physical graph to preserve all owners without granting the caller access to other logs' nodes. Grants are local access metadata, separate from durable retention, cryptographic keys and admission policy; they disappear with the collected physical record.

### Publishing and retaining a graph

Raw CAS puts create unrooted immutable values. Use `beginPublication()` when constructing a graph in a shared store: its scoped `cas` has the same read cache and partition rules, while each node write atomically acquires a temporary hold. Publish the graph's durable roots and its application reference together before completing that hold:

```ts
const publication = await cas.beginPublication()
try {
  const leaf = await publication.cas.put(new TextEncoder().encode('page content'))
  const root = await publication.cas.put(new Uint8Array(), [leaf])
  await publication.finish({
    owners: [{ owner: `saved-page/${root}`, roots: [root] }],
    writes: [{ key: `saved-page/${root}`, value: new TextEncoder().encode(root) }],
  })
} finally {
  await publication.abort() // Idempotent after success, cancellation or a lost commit reply.
}
```

The example uses an immutable reference. A mutable cache or draft must read its current record under `cas.retention.revision()` and pass that revision to `finish(update, { revision })`. A `false` result leaves the publication alive; reread the record and recheck its generation before retrying. The caller must decide whether it still owns that slot. `finish` seals the scope synchronously before awaiting storage, so a late write cannot fall outside its final roots. An uncertain error leaves it sealed until explicit retirement. Aborting removes only this publication's hold; independent views, logs and successfully published references remain protected.

Replay batches use an explicit handle: `const batch = cas.beginBatch()`, followed by `await cas.flushBatch(batch)` or `cas.rollbackBatch(batch)`. Every concurrent replay retains its own staged bytes. Closing an old handle cannot close a different replay, and a flush records only the partitions it actually persisted. A batch may transfer its result to an allocated live owner with `flushBatch(batch, { retention: { owner, roots } })`. Within a publication, use `publication.cas.beginBatch()` and its scoped writer; the outer hold survives the flush until its reference commits.

`await cas.pin(hash)` creates an independent durable local hold; `await cas.unpin(hash)` retires only that store instance's pin. `collectGarbage(extraRoots)` marks the union of **all** durable owners, live states, views, pins and unfinished publications in the shared CAS namespace. Each deletion batch is conditional on the mark revision. A racing publication forces another mark. `deleteNodes` obeys the same ownership rule, including when content is explicitly discarded. A changed sweep epoch invalidates cached claims of persistence before subsequent writes. Incapable backends skip destructive collection; an existing CAS without ownership metadata fails closed instead of assuming its bytes are expendable.

`prepareCasNode(bytes, links)` copies, encodes and hashes a node once, returning an opaque immutable handle. `putPrepared(handle, partition, options)` uses the same durability and partition rules as `put`; `putPreparedSync` stages it like `putSync`. Reusing a prepared node in another store, after rollback or after garbage collection still performs the required write. A prepared handle is reusable host computation, not proof that the bytes are available in a particular store or partition.

CAS verification also reuses a previous hash calculation when the expected hash selects an immutable byte sequence that matches the entire input exactly. This process-local memo retains at most 16,384 nodes and 16 MiB of accounted data; encoded nodes larger than 128 KiB bypass it. Canonical structure, partition access and durable storage are checked independently. Changed or corrupted bytes require a fresh hash and still fail verification; deterministic reducer read charges are unchanged.

Object codecs (`cas-objects.ts`):

| Format | Helpers |
| --- | --- |
| `chronolog-blob/v1` (64 KiB leaves, 64-way fanout) | `putBlobDag`, `readBlobDag`, `readBlobDagSync`, `statBlobDag`, `blobDagIndex`, `verifyBlobDagIndex`, `computeBlobDagHash` |
| `chronolog-enc-blob/v1` (epoch-encrypted chunks) | `encodeEncBlobManifest`, `decodeEncBlobManifest` |
| `chronolog-pkg/v1` | `putPackageDag`, `encodePackageNode`, `decodePackageNode`, `tryDecodePackageNode`, `assertValidPackageNode`, `computePackageHash`, `resolvePackageRelativePath` |
| `chronolog-tree/v1` | `putTreeDag`, `encodeTreeNode`, `decodeTreeNode`, `normalizePosixPath` |
| `chronolog-drv/v1` | `putDerivationNode`, `encodeDerivationNode`, `decodeDerivationNode`, `assertValidDerivationNode` |
| `chronolog-shared/v2` | `sharedRef`, `putSharedValue`, `readSharedValue`, `readSharedValueSync`, `validateSharedValue`, `putSharedMap`, `readSharedMap`, `readSharedMapEntries`, `sharedMapSize`, `sharedMapSizeSync`, `lookupSharedMap`, `lookupSharedMapSync`, `lookupSharedPath`, `lookupSharedPathSync`, `updateSharedMap` |

References use `casRef`, `parseCasRef` and `tryParseCasRef` (`cas:sha256-<64 hex>`). See [CAS, packages and derivations](../../docs/PACKAGES_AND_DERIVATIONS.md).

### Shared logical JSON values

`putSharedValue(cas, value, partition)` stores a complete logical JSON value. Parts can already exist in CAS and be passed as opaque `sharedRef(ref)` holes. Inline and referenced forms produce **the same root**, and `readSharedValue` returns ordinary JSON with the holes expanded. Ordinary strings and objects that happen to contain a CAS address remain ordinary data.

```ts
const shared = await putSharedValue(cas, { text: 'Reusable state' }, 'public')
const first = await putSharedValue(cas, { page: { text: 'Reusable state' } }, 'public')
const second = await putSharedValue(cas, { page: sharedRef(shared) }, 'public')
// first === second
```

Objects use a canonical compressed binary trie over SHA-256 key digests. Each leaf holds at most 16 sorted key/reference pairs, so a small receipt or configuration object needs one index page. A larger subtree splits at its first differing digest bit; deleting back to 16 entries collapses it again. A full-digest collision remains one sorted terminal bucket, subject to the ordinary entry and node-byte limits. Leaf prefixes are derived from their keys instead of stored redundantly. Arrays use the same stable keyed storage for their numeric indices while retaining ordered array semantics. Strings above 64 KiB use fixed UTF-8 byte chunks. This shape depends only on the logical value, including after insertion and deletion.

`updateSharedMap(cas, root, changes, partition)` copies only each changed key's trie path. `undefined` deletes a key and `null` stores JSON null. `lookupSharedMap` and `lookupSharedPath` return a typed reference to the selected value without materializing sibling values. `readSharedMap` (also exported as `getSharedMap`) expands the complete object; `validateSharedValue` audits the complete graph without retaining its materialized containers. Persistent updates validate the paths they access and retain unvisited sibling references.

`sharedMapSize` and `sharedMapSizeSync` read the committed member count from the canonical object root without loading its entry trie. They validate that root and its explicit links; use `validateSharedValue` when the whole descendant graph must be checked.

`readSharedMapEntries` validates the map trie and returns sorted `[key, SharedReference]` pairs without loading the values. A caller can inspect selected fields through `lookupSharedPath` while large payload subtrees remain absent. Enumeration still visits every map key; it does not claim constant work.

`readSharedValueSync`, `lookupSharedMapSync` and `lookupSharedPathSync` use the same canonical traversal with `cas.getSync`. A cold node throws `SharedValueMissingDependencyError`; it never becomes a missing key or JSON null. This lets synchronous VM and SQL callbacks suspend while their caller hydrates just the requested path. Async and sync readers accept `SharedValueReadOptions.onRead(encodedBytes)`, called for every visited node, including repeated cached reads, so deterministic metering is independent of cache residency.

Shared-value writes accept `SharedValueWriteOptions.staged` with the same explicit batch semantics. Replay can build many persistent map paths and flush them together; ordinary `putSharedValue`, `putSharedMap` and `updateSharedMap` calls remain durable. Bounded host caches reuse decoded nodes, key digests and prepared canonical nodes. Locally constructed nodes retain their validated logical metadata, avoiding a redundant decode on the first read; immutable copies have the same UTF-8 values as a cold reader. Every read still checks CAS availability and the requested partition and pays its full logical read cost; every write still enforces its limits and requested durability. Cache contents never change the wire encoding or logical root.

Public writes resolve supplied holes through public CAS only. Private writes may reuse public or private subtrees; reading takes an explicit allowed partition (`'any'` by default). Missing nodes throw `SharedValueMissingDependencyError` with `hash` and `partition`. Explicit DAG links support ordinary CAS synchronization and garbage collection.

Each call bounds logical depth, visited nodes, encoded bytes and container members through `SharedValueLimits`. Defaults are depth 128, 5 million node visits, 512 MiB and 1 million members per container; depth cannot exceed 256. Cyclic JavaScript inputs, sparse arrays, getters and non-JSON values are rejected. Every node is at most 4 MiB and an object key at most 64 KiB of UTF-8. Reads validate canonical structure and explicit links; repeated shared subtrees count toward expansion limits.

## Framed channels

`FramedPeerConnection` (a reliable lane plus a `PeerLiveLane`), `framePeerMessageChannels`, `frameMessageChannel`, `framePeerStream`, `frameLivePeerStream`, with bounded message sizes (`PEER_MESSAGE_LIMITS`), credit-based backpressure and write deadlines. WebRTC and WebSocket transports both use this framing.
