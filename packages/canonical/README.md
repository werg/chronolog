# `@chronolog/canonical`

Deterministic encoding and hashing primitives shared by every Chronolog package. It has no dependencies on storage, crypto keys or runtimes.

## Exports

- **Canonical CBOR (`cbor.ts`):** `encodeCanonicalCbor`, `decodeCanonicalCbor`, `assertCanonicalCbor`, with bounded decoding (`DEFAULT_DECODE_LIMITS`). Non-canonical input is rejected, so equal values always have equal bytes.
- **Domain-separated hashing (`hash.ts`):** `sha256`, `hashDomain`, `hashDomainSync`, `domainSeparatedBytes`, and the `HASH_DOMAINS` table (`chronolog/genesis/v1`, `chronolog/op/v1`, `chronolog/envelope/v1`, `chronolog/cas/v1`, `chronolog/topic/v1`, `chronolog/state/v4`, `chronolog/partition-state/v1`, `chronolog/history/v2`, `chronolog/partition-history/v1`, `chronolog/revision/v1`, ...).
- **Synchronous SHA-256 (`sync-hash.ts`):** `sha256Sync`, `createSha256` (incremental).
- **Bytes (`bytes.ts`):** `utf8`, `decodeUtf8`, `concatBytes`, `compareBytes`, `equalBytes`, `bytesToHex`, `hexToBytes`, `copyBytes`.
- **Schema helpers (`schema.ts`):** `integerMap`, `expectMap`, `expectArray`, `expectBytes`, `expectString`, `expectBoolean`, `expectBigint`, `expectUint`, `expectUint64`, `expectInt64`, `required`, `optional`, `assertKnownIntegerKeys`.
- **Errors (`errors.ts`):** `CanonicalError`, `canonicalInvariant`.
- **Counters (`perf.ts`):** `perfCount`, `perfTime`, `perfTimeAsync`, `perfCounters`, `resetPerfCounters` for benchmarks.

`pnpm test:fuzz` runs the CBOR fuzz suite.
