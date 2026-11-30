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

Object codecs (`cas-objects.ts`):

| Format | Helpers |
| --- | --- |
| `chronolog-blob/v1` (64 KiB leaves, 64-way fanout) | `putBlobDag`, `readBlobDag`, `readBlobDagSync`, `statBlobDag`, `blobDagIndex`, `verifyBlobDagIndex`, `computeBlobDagHash` |
| `chronolog-enc-blob/v1` (epoch-encrypted chunks) | `encodeEncBlobManifest`, `decodeEncBlobManifest` |
| `chronolog-pkg/v1` | `putPackageDag`, `encodePackageNode`, `decodePackageNode`, `tryDecodePackageNode`, `assertValidPackageNode`, `computePackageHash`, `resolvePackageRelativePath` |
| `chronolog-tree/v1` | `putTreeDag`, `encodeTreeNode`, `decodeTreeNode`, `normalizePosixPath` |
| `chronolog-drv/v2` | `putDerivationNode` (refuses unsalted private inputs in a public node), `encodeDerivationNode`, `decodeDerivationNode`, `assertValidDerivationNode`, `derivationInput`, `derivationInputRefs` |

References use `casRef`, `parseCasRef` and `tryParseCasRef` (`cas:sha256-<64 hex>`). See [CAS, packages and derivations](../../docs/PACKAGES_AND_DERIVATIONS.md).

## Framed channels

`FramedPeerConnection` (a reliable lane plus a `PeerLiveLane`), `framePeerMessageChannels`, `frameMessageChannel`, `framePeerStream`, `frameLivePeerStream`, with bounded message sizes (`PEER_MESSAGE_LIMITS`), credit-based backpressure and write deadlines. WebRTC and WebSocket transports both use this framing.
