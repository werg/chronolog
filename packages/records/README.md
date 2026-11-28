# `@chronolog/records`

Storage and framing for Chronolog: the `BytesStore` interface and its implementations, the unified Merkle-DAG `ContentAddressedStore` with its object codecs, and bounded framed peer channels.

## Byte stores

- **`BytesStore`:** an async key/value interface with batched writes (`writeBytesMany`, `readBytesMany`, `deleteBytesMany`), `durability: 'relaxed' | 'strict'`, and optional prefix iteration.
- **`MemoryBytesStore`:** in-memory, for tests and ephemeral hosts.
- **`NativeBytesStore` (`@chronolog/records/native`):** Node's built-in `node:sqlite`, no native build step.
- **`IndexedDbBytesStore` (`@chronolog/records/indexeddb-browser`):** multi-tab ACID IndexedDB store with an atomic delta changelog. The changelog is pruned to what every live tab has acknowledged, bounded by `changelogWindow`; a tab whose cursor fell below the pruned floor gets `reset: true` and rescans. `probeIndexedDbBytesStore()` tests a scratch database.
- **Record envelopes (`record-envelope.ts`):** every stored value is length-bounded and checksummed (`MAX_RECORD_VALUE_BYTES`, `crc32`).

## Content-addressed store

`ContentAddressedStore` holds canonical explicit-link `CasNode`s, `hash = hashDomain('cas', cbor([bytes, sortedUniqueLinks]))`, in a `public` or `private` partition. It supports verified batch puts (`putManyVerified`), subgraph collection for one-round-trip pulls, and exact mark-and-sweep GC.

Object codecs (`cas-objects.ts`):

| Format | Helpers |
| --- | --- |
| `chronolog-blob/v1` (64 KiB leaves, 64-way fanout) | `putBlobDag`, `readBlobDag`, `readBlobDagSync`, `statBlobDag`, `blobDagIndex`, `verifyBlobDagIndex`, `computeBlobDagHash` |
| `chronolog-enc-blob/v1` (epoch-encrypted chunks) | `encodeEncBlobManifest`, `decodeEncBlobManifest` |
| `chronolog-pkg/v1` | `putPackageDag`, `encodePackageNode`, `decodePackageNode`, `tryDecodePackageNode`, `assertValidPackageNode`, `computePackageHash`, `resolvePackageRelativePath` |
| `chronolog-tree/v1` | `putTreeDag`, `encodeTreeNode`, `decodeTreeNode`, `normalizePosixPath` |
| `chronolog-drv/v1` | `putDerivationNode`, `encodeDerivationNode`, `decodeDerivationNode`, `assertValidDerivationNode` |

References use `casRef`, `parseCasRef` and `tryParseCasRef` (`cas:sha256-<64 hex>`). See [CAS, packages and derivations](../../docs/PACKAGES_AND_DERIVATIONS.md).

## Framed channels

`FramedPeerConnection` (a reliable lane plus a `PeerLiveLane`), `framePeerMessageChannels`, `frameMessageChannel`, `framePeerStream`, `frameLivePeerStream`, with bounded message sizes (`PEER_MESSAGE_LIMITS`), credit-based backpressure and write deadlines. WebRTC and WebSocket transports both use this framing.
