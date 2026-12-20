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

`commit({ owners, writes, requireActive })` atomically publishes ownership changes, optional data/reference mutations and a new catalogue revision. `tryCommit(revision, update)` returns `null` on contention, allowing a CAS writer to rebuild its batch when the sweep epoch changed. `commitGuarded(attempt)` retries such a guard-dependent transaction in the handle's lanes (CAS node writes, publication pruning and content cache leases use it): the first attempt runs beside allocations like `commit`, and a lost attempt retries with the allocation lane held too, so this handle's own holds and releases cannot win every round against a write's longer window. A retry then loses only to another handle or process on the same store. From the second retry on, `commitGuarded`, `commit`, `createOwner` and `snapshot` wait a jittered pause (1 ms doubling to 50 ms) so contending handles spread out, and they still give up with `CAS_RETENTION_CONTENTION` after 128 definite conflicts. `snapshot()` reads a stable union across every owner in this CAS namespace. A collector marks from that union and calls `sweep(snapshot.revision, nodes)` for bounded deletion; any intervening publication invalidates the deletion guard. Successful deletion also advances `revision.sweep`, allowing other CAS instances to invalidate cached claims that bytes are still persisted.

Automatic `commit` and `createOwner` calls may reuse the helper's last observed revision as an optimistic guard, avoiding a redundant metadata read. The backend still compares the exact revision bytes atomically. A failed comparison refreshes the revision; an uncertain storage error clears the hint and propagates without retrying the mutation. Public `revision()` calls and both stability checks in `snapshot()` always read fresh storage. Owner records are not cached.

Pending publications use an empty live parent and bounded child owners for every persisted chunk, so an unfinished graph stays available after a crash. Child publication requires its parent to remain live. Finalization publishes durable roots and releases the parent in one transaction; explicit discard releases that parent and prevents a stale publisher from recreating its holds. `snapshot().obsoleteOwners` identifies child metadata left behind by retired parents, and `prune(revision, owners)` deletes those records in bounded guarded batches. Temporary views and publications do not accumulate permanent tombstones. Explicit release of a durable named owner does leave a terminal record, preventing stale durable publications from reviving it. There is no lease expiry or age-based inference that a writer has died. Captured views remain retained until explicitly released. Existing CAS bytes without a catalogue fail with `CAS_RETENTION_UNINITIALIZED`; they are never silently treated as unowned garbage.

## Content-addressed store

`ContentAddressedStore` holds canonical explicit-link `CasNode`s, `hash = hashDomain('cas', cbor([bytes, sortedUniqueLinks]))`, in a `public` or `private` partition. It supports verified batch puts (`putManyVerified`), subgraph collection for one-round-trip pulls, and exact mark-and-sweep GC.

Async `put` is durable before returning. `put(bytes, links, partition, { staged: true })` explicitly joins an active replay batch and is persisted by `flushBatch`; without an active batch it remains durable. The opt-in does not change ordinary writes made concurrently with a replay batch.

### Compressed bodies

A stored node body is either the canonical node itself (`identity`, first byte `0x82`) or its `deflate-raw` frame (`cas-body-encoding.ts`): the magic `CZB1`, the plain length as a big-endian u32, then RFC 1951 raw deflate. Only the plain canonical bytes are ever hashed, signed, cached or handed to a reader, so CAS ids, Merkle roots, signatures, derivations and replica state are the same whichever encoding a store or peer holds. The first byte tells the two apart, so bodies written before compression existed, or by a store with `compression: 'none'`, read unchanged.

- **At rest:** `ContentAddressedStore` writes a body compressed (`CasOptions.compression`, default `deflate-raw`) when it is at least 512 bytes, its byte entropy (over at most a 4 KiB sample) is below 7 bits per byte, and the frame saves at least 1/8. Ciphertext and packed media stop at the entropy check, about 20 times cheaper than deflate. Private bodies are compressed inside their grant envelope. Every `BytesStore` (memory, node:sqlite, IndexedDB, a host's SQL table) gets this without change, since the store only ever sees the framed value. Reads inflate synchronously, so `getSync`, `MerklePageFile`, SQLite-CAS and machine pages work as before once a node is faulted in; the in-memory cache holds plain bytes, so the hot read path never inflates.
- **Bounds:** a frame declaring more than the store's node limit (`maxChunkBytes` + 64 KiB, hard cap 256 MiB) is refused before anything is allocated, and inflation writes into a buffer of exactly the declared length plus one byte, so a stream that would inflate further is refused rather than truncated. A corrupt frame reads as `CAS_CORRUPT: <hash>`, like a body whose hash differs.
- **In transfer:** `collectSubgraph({ compression: 'deflate-raw' })` and `getTransferBody(hash)` return a public node as its stored frame (never deflating again; a node stored plain did not save enough). `putManyVerified`, `putRaw` and `plainCasTransferBody(hash, body, max, budget)` accept frames, inflate them within bounds and check the hash of the plain bytes; a frame that does not stand for its hash is refused like any wrong bytes. A store that compresses keeps a frame it received as it came instead of deflating the node again (deflate costs several times inflate, more so in browsers, which run fflate): a frame given to `putManyVerified`, or the plain bytes `plainCasTransferBody` or `inflateCasTransferFrame` inflated from one, which remember their frame. `getTransferBody(hash, compression, { links: true })` also answers the node's links from the bytes it just checked, so a host walking a closure reads each node once. A store opened with `compressWrites: false` (a scratchpad's disposable overlay, `createOverlay({ compressWrites: false })`) deflates none of its own writes, keeps received frames as they came, and reads and sends what it holds plain as plain. One call inflates at most `CAS_TRANSFER_MAX_INFLATED_BYTES` (64 MiB) in all, so a batch of small frames cannot expand without bound. Private nodes always travel plain.
- **Device checkpoints** export private bodies plain (`plainPrivateCasValue`): checkpoint frames are not padded, and a compressed private body would show how compressible its plaintext is.

The codec is [`fflate`](https://github.com/101arrowz/fflate) 0.8.3, pinned: pure JavaScript, with synchronous `deflateSync`/`inflateSync` that run unchanged on Node, browsers and workerd (Tier 1: no host-native code, no WASM to pin). It was already in the lockfile through `tla-ts`. `CompressionStream` is asynchronous only, so it cannot serve the synchronous read paths, and `node:zlib` exists only on Node. Compressed output need not be identical across hosts, since nothing hashes it; inflation is fully specified by RFC 1951. `bench/cas-compression.bench.ts` measures sizes and throughput (see [Performance](../../docs/PERFORMANCE.md#cas-body-compression)).

### Private access in a shared device store

Use `new ContentAddressedStore({ store, scope: verifiedLogId })` for a log. Verify genesis before using its log ID to scope indexing or imports. Private reads, synchronous caches, full exports and dependency prefetch require that log's explicit grant; public nodes remain shared. A CAS hash, link, provenance reference, retention root or application alias does not grant access. Supplying a node's verified canonical bytes grants only that node to the receiving log, so selective fork provisioning does not expose omitted parent state even when both logs use one physical store.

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

Demand paging retains current main behavior: `ensureLoaded(hash, partition, { siblingsOf })` may read ahead through explicit links, bounded by node count and half the cache byte capacity. `retainReads()` holds the authorized working set while an invocation restarts after a fault; release it when that invocation ends. Read retention never upgrades a public fallback into a private grant. `bytesWritten` reports physical CAS bytes written, and `trackRecentWrites()` enables the optional one-collection `spareRecent` grace period. Explicit `deleteNodes` bypasses that grace period while continuing to protect durable owners, so content discard and cache pruning can remove newly written, unowned bytes immediately. Durable publication holds remain the cross-session availability contract. Verified `putRaw` always writes its supplied canonical bytes, including when a key is already indexed, so it can repair corrupt storage without losing private grants.

Object codecs (`cas-objects.ts`):

| Format | Helpers |
| --- | --- |
| `chronolog-blob/v1` (64 KiB leaves, 64-way fanout) | `putBlobDag`, `readBlobDag`, `readBlobDagSync`, `statBlobDag`, `blobDagIndex`, `verifyBlobDagIndex`, `computeBlobDagHash` |
| `chronolog-enc-blob/v1` (epoch-encrypted chunks) | `encodeEncBlobManifest`, `decodeEncBlobManifest` |
| `chronolog-pkg/v1` | `putPackageDag`, `encodePackageNode`, `decodePackageNode`, `tryDecodePackageNode`, `assertValidPackageNode`, `computePackageHash`, `resolvePackageRelativePath` |
| `chronolog-tree/v1` | `putTreeDag`, `encodeTreeNode`, `decodeTreeNode`, `normalizePosixPath` |
| `chronolog-drv/v2` | `putDerivationNode` (refuses unsalted private inputs in a public node), `encodeDerivationNode`, `decodeDerivationNode`, `assertValidDerivationNode`, `derivationInput`, `derivationInputRefs` |

References use `casRef`, `parseCasRef` and `tryParseCasRef` (`cas:sha256-<64 hex>`). See [CAS, packages and derivations](../../docs/PACKAGES_AND_DERIVATIONS.md).

For untrusted computation inputs, use `readBlobDag(cas, hash, partition, { canonical: true, maxBytes })` directly. This mode requires a nonnegative safe byte limit and accepts a linkless raw leaf or the exact tree topology produced by `putBlobDag`. It checks branch metadata before decoding, authenticates every explicit child link, and checks subtree and leaf lengths at their expected depth. A false zero-byte claim or a repeatedly nested DAG cannot turn a small declared input into unbounded traversal. The ordinary `statBlobDag` metadata read alone does not establish those guarantees. `decodeDerivationNode(bytes, links)` additionally checks a derivation's exact explicit function/input links; the evaluator always uses that check before execution or memo reuse.

`readMerklePageGraph(cas, rootHash, partition, { maxBytes })` validates and returns a complete typed page-file graph for a synchronous executor. Manifest links must name the declared tree root, interior links must match their nonzero hash slots, and leaves must have the declared page size and no child links. The budget counts each distinct node's payload, 32 bytes per link and 64 bytes of metadata. Sparse logical length does not allocate its full contents. The returned graph can be staged in an isolated CAS without depending on the caller's cache or on unrelated inputs supplying missing edges.

## Framed channels

`FramedPeerConnection` (a reliable lane plus a `PeerLiveLane`), `framePeerMessageChannels`, `frameMessageChannel`, `framePeerStream`, `frameLivePeerStream`, with bounded message sizes (`PEER_MESSAGE_LIMITS`), credit-based backpressure and write deadlines. WebRTC and WebSocket transports both use this framing.
