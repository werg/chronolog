# Chronolog Documentation

- [Chronolog CRDT Contract](CRDT_CONTRACT.md): formal invariants for ordering, partitioned state roots and history digests, the public/encrypted partition, scoped QuickJS-NG and pure-WASM reducers, deterministic SQLite-CAS, write RLS, key groups, admission, seals, mounts, builders, signals and snapshot trust.
- [Unified CAS, Packages, Derivations & Registry](PACKAGES_AND_DERIVATIONS.md): the CAS DAG formats, scoped execution, the single fuel budget and WASM instrumentation, `$mounts`, `$builders`, WinterCG CAS mirrors, `@chronolog/pack` and the registry log.
- [Derivations, claims, challenges and sanctions](DERIVATIONS.md): one derivation model for builds, publications, snapshots and checkpoints; salted private inputs; client verification modes; quorum-resolved challenges; sanctions.
- [Verification Architecture](VERIFICATION.md): attested on-log verification derivations (`chronolog-verify-result/v1`, `kind: 'verify'`), `$seals.specs` monotonic specification seals, Tier 0 `packReducers` verification, TLA+ (`tla-ts`), Byzantine DST, cryptographic models, and Lean 4 proof-carrying reducers.
- [Authored Operation-Set Guide](authored-operation-set.md): authoring, dry runs, idempotency, replication, reconnect rewrapping, retention, reactive views, snapshots and checkpoints.
- [Browser Storage Architecture](browser-storage.md): multi-tab IndexedDB, tab-owner Workers, network leader election and capability probing.
- [Sub-Linear Group Key Rotation](SUBLINEAR_GROUP_ROTATION.md): CRDT-native O(log N) Key-Tagged TreeKEM over structural-sharing CAS DAGs.
- [Log templates](TEMPLATES.md): many logs from one pinned reducer set, cheap per-session genesis, and upgrading logs with `planReducerSync`.
- [Branching and merging](BRANCHING.md): Merkle branch identities, source-target admission, closed/open branches, registration, cherry-picks and selective merges.
- [Performance](PERFORMANCE.md): the sync-v3 protocol, kernel cost model and the `pnpm bench` harness.
- [Reducer worker](KERNEL_WORKER.md): reducer calls off the session thread (`reducerHost`), so a long call never stalls sync, storage, queries or signing.

## Package Guides

- [`@chronolog/peer-session`](../packages/peer-session/README.md): the session API, key groups, admission, HTTP sync, tab owners, `/kernel` (`replayBlindHostControl`, `runEphemeralHostedSession`), `/mirror` (`createCasMirrorHandler`, `createHttpSyncHandler`), native ownership and retention.
- [`@chronolog/materializer`](../packages/materializer/README.md): `TopicKernel`, `QuickJsSandbox`, `WasmSandbox`, fuel and stack limits, derivations, attestations and the standard modules.
- [`chronolog-db`](../packages/sqlite-cas/README.md): Merkle-paged SQLite + FTS5 + `sqlite-vec`, the deterministic profile, introspection functions and virtual tables.
- [`@chronolog/authority`](../packages/authority/README.md): signed records, application descriptions, admission evidence and host attestations.
- [`@chronolog/crypto`](../packages/crypto/README.md): ML-DSA-65, external P-256 verification, RFC 9180 HPKE with mandatory X-Wing, TreeKEM, the epoch AEAD suite and Shamir sharing.
- [`@chronolog/protocol`](../packages/protocol/README.md): genesis, operations, encrypted envelopes and canonical order.
- [`@chronolog/canonical`](../packages/canonical/README.md): canonical CBOR and domain-separated hashing.
- [`@chronolog/records`](../packages/records/README.md): byte stores, the content-addressed store and framed channels.
- [`@chronolog/signals`](../packages/signals/README.md): signed ephemeral live-lane messages.
- [`@chronolog/transport-webrtc`](../packages/transport-webrtc/README.md): WebRTC data-channel and media transport.
- [`@chronolog/transport-websocket`](../packages/transport-websocket/README.md): two-lane WebSocket transport.
- [`@chronolog/pack`](../packages/pack/README.md): reducer packer, determinism linter, tarball ingester, lockfile and registry client.
- [`@chronolog/verify`](../packages/verify/README.md): shared deterministic verification engines (`tla-ts`, `chronolog-prop-qjs`, `fast-check`, `DstCluster`, and Lean 4 / `nanoda` proof-certificate checking).

- [Post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md): hard cutover, verification and deployment boundaries.
