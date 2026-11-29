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

## Content-addressed store

`ContentAddressedStore` holds canonical explicit-link `CasNode`s, `hash = hashDomain('cas', cbor([bytes, sortedUniqueLinks]))`, in a `public` or `private` partition. It supports verified batch puts (`putManyVerified`), subgraph collection for one-round-trip pulls, and exact mark-and-sweep GC.

Async `put` is durable before returning. `put(bytes, links, partition, { staged: true })` explicitly joins an active replay batch and is persisted by `flushBatch`; without an active batch it remains durable. The opt-in does not change ordinary writes made concurrently with a replay batch.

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
