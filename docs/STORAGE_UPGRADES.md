# Upgrading existing device stores

The shared-CAS ownership and private-scope format can reopen **current-cryptography stores** with complete device-signed local caches and an older unscoped CAS layout. The clean `650ceada` post-quantum package is a verified example: it already uses ML-DSA-65 identities and mandatory X-Wing wrapping, but writes raw private CAS bodies without a retention catalogue. Such stores can reopen without supplying their genesis, reducer code, content or CAS nodes again. The upgrade keeps original CAS hashes, signed operations, device keys, application state and encrypted attachment references. It runs before a session imports supplied nodes or publishes a new genesis.

## Cryptographic cutover

This is a storage-ownership upgrade within the current cryptographic contract. It does not convert or accept Ed25519 identities, classical-only wrapping keys, or old signatures. The [post-quantum cutover](POST_QUANTUM_CRYPTOGRAPHY.md) intentionally provides no old-key migration or verification fallback.

A saved pre-cutover device, including the actual `ce8f010b` fixture, is rejected by `openApplicationDevice` with `APPLICATION_DEVICE_INVALID` before storage migration or writes. Passing `create: true` does not replace that device. A fresh post-quantum identity cannot take over its data store: the existing storage binding rejects the mismatch with `APPLICATION_DATA_STORAGE_BINDING_INVALID`. Original records remain unchanged for separate recovery or export with a compatible historical runtime; they are not silently relabeled as post-quantum data. Keep that recovery separate from current-format stores and never clear identity or migration metadata to force an open.

## The upgrade boundary

Older stores have raw private CAS bodies and no retention catalogue. The old representation does not say which log may read each private body. Treating every existing body as belonging to the first log opened would expose unrelated logs. Treating those bodies as unowned would make collection unsafe.

The upgrade uses a frozen local import manifest:

1. Exclude old-runtime writers and enter a durable preparation state. Ordinary CAS publication and collection fail with `CAS_RETENTION_LEGACY_IN_PROGRESS` until physical retention is complete.
2. Enumerate the original physical CAS and pre-existing `v2/<logId>/genesis` records. Check each canonical genesis against its stored log ID. Fully verify each local materialized cache's device signature, log identity, state and partition roots, execution roots and coverage. The cache must be sealed by the identity bound to this storage and cover the held durable facts; the ordinary `ownStore` verification shortcut is not used.
3. Freeze each valid log's exact private-node set from its saved genesis, authenticated cache and verified explicit DAG links. New caller-supplied genesis, application aliases, later caches and later hash references cannot enter this set. A missing referenced body is not permission to claim a body that arrives later.
4. Durably retain **every original physical body**, including bytes belonging to closed logs, blocked logs and unattributed data. Bounded owner batches are staged behind the migration fence. Only after every bucket and the immutable manifest are verified does one atomic transaction publish the first usable retention revision.
5. Install each log's frozen private grants through ordinary verified scoped writes. Interrupted grants are idempotent and can resume after a crash or a lost acknowledgement. A completion receipt is written only after that log's grants finish.

The signed local cache establishes a trusted maintenance import boundary. It does not change ordinary access rules: a hash, link, provenance record, retention owner or application alias grants no private access. Future private bytes still require an explicit verified import into the receiving log.

The first new-version open may be a newly created log. The migration still freezes all pre-existing logs before that new genesis is stored, and the new log receives no legacy grants. A later reopen cannot expand the frozen cohort.

## Backend ownership

The built-in stores expose `legacyCasUpgradeSafe: true`:

| Store | Exclusion of old writers |
| --- | --- |
| `NativeBytesStore` | Its existing exclusive SQLite handle excludes competing processes for the handle lifetime. |
| `IndexedDbBytesStore` | Database version 5 closes cooperative version-4 connections through `versionchange`. A blocked upgrade fails explicitly; a version-4 binary cannot reopen a version-5 database. |
| `MemoryBytesStore` | Its independent in-process state is not shared with an older runtime. |

A custom adapter must exclude every pre-scoped-CAS writer across processes and tabs before exposing that capability, and keep that exclusion for the handle lifetime. A queue on one object, a newly introduced lock that old code never takes, or `conditionalBatch` alone is insufficient. Ordinary current-format storage still requires genuine atomic `conditionalBatch` and enumeration. A wrapper must forward the real backend's capabilities accurately.

Opening migrated storage with a pre-migration binary is unsupported. In particular, do not restart an older native owner over an upgraded database. Browser callers should close or reload old tabs when an upgrade is blocked; the backend does not bypass them.

## Explicit recovery diagnostics

Migration preserves original physical bodies when it cannot establish a log's private grants. A blocked log fails before new application writes. Other valid logs in the same store can still migrate and open.

| Error | Meaning and recovery boundary |
| --- | --- |
| `SESSION_LEGACY_CACHE_REQUIRED` | This saved log has no local materialized cache. Recover from an authenticated pre-upgrade backup or resynchronize into a fresh store from an authorized replica. |
| `SESSION_LEGACY_CACHE_INVALID` | The saved cache fails full checks, is not a plaintext local state cache, or belongs to another device. Preserve the store and use an authenticated backup or replica. |
| `SESSION_LEGACY_CACHE_STALE` | Durable facts extend beyond the signed cache. A crash before best-effort cache persistence can produce this state. Those facts may require private resources absent from the older cache, so the upgrade preserves them and requires recovery instead of opening a partially materialized log. |
| `SESSION_LEGACY_GENESIS_INVALID` | The saved genesis is malformed or does not match the stored log ID. Preserve the original records for recovery. |
| `SESSION_LEGACY_CAS_INVALID` | A body needed by authenticated historical evidence is corrupt or changes during preparation. Preserve the store and restore authenticated content. |
| `SESSION_LEGACY_STORE_EXCLUSIVE_REQUIRED` | The adapter has not established exclusion of old writers. Use a correctly fenced adapter or trusted offline maintenance. |
| `SESSION_LEGACY_STORAGE_BINDING_INVALID` | The storage's original device binding does not match the opening device. Do not substitute another identity. |
| `CAS_RETENTION_LEGACY_IN_PROGRESS` | An ordinary CAS operation encountered the migration fence. Reopen through the session upgrade path to resume its durable progress. |
| `CAS_RETENTION_LEGACY_CORRUPT` | A selected migration chunk, staged owner or completion record fails verification. Preserve the store and recover the original metadata; do not clear the fence and run collection. |

A blocked status is part of the frozen manifest. Replacing a cache after selection does not silently authorize more private bytes. Migration currently requires a valid, complete own-device cache even for a saved log that has never materialized an operation. Cache-less, stale or damaged stores therefore need explicit recovery; the automatic path does not replay them through unrestricted private CAS. Uncovered rewrapped envelopes are conservatively treated as stale as well.

Before a planned upgrade, flush the old runtime's materialized cache, close its sessions cleanly, and preserve an authenticated device backup. If the upgrade has already frozen a blocked log, retain that store unchanged and recover through a fresh store or an authorized replica. Replacing the blocked cache or removing migration metadata is not an automatic recovery procedure.

## Retention and storage cost

The named `legacy/<manifest>/<chunk>` owners deliberately keep every pre-upgrade physical node. They remain after individual logs reopen, so unknown bytes and unopened logs cannot be collected accidentally. New writes use the normal ownership and collection rules.

This conservative baseline may retain old garbage. Automatically retiring it would require complete availability accounting for every old log and unattributed resource; successful opening of one log is insufficient. This upgrade does not perform that cleanup. Grant installation adds local framing and metadata, so the first upgrade also needs free storage for that metadata.

For host-maintained non-session stores, `CasRetention.bootstrapLegacy({ beforePrepare?, prepare })` exposes the same resumable physical-retention protocol. It is a trusted maintenance API: callers must exclude old writers, authenticate any returned per-log evidence and explicitly import verified scoped nodes themselves. The opaque payload and physical retention alone confer no access.

## Verification

The checked-in [current-suite historical fixture](../test/fixtures/legacy-store/README.md) was produced and reopened by the actual clean `650ceada` package. It contains two private logs, shared and distinct private modules, encrypted reducer registries, application state, attachments, folded outcome pages and checkpoints, plus unattributed private bytes and a public pointer to private content. A separate original `ce8f010b` fixture checks rejection without replacing its identity or changing any stored byte; it is not a successful post-quantum upgrade fixture.

Session regressions verify the fixture's original signatures before exercising current-version reopen, new writes, cross-log isolation, conservative collection, lost acknowledgements and recovery errors. The generated `@chronolog/verify` property tries new origins, application aliases, bare hashes, CAS references and linked pointers before and after reopening. `LegacyStoreMigration.tla` checks frozen selection, complete physical retention before collection, crash/resume and the absence of grants for new scopes; mutation tests require the checker to reject widened selection and premature collection. Records tests also interrupt a 65,537-node bootstrap across backend transaction limits. Browser storage qualification exercises the old-connection fence, blocked upgrade, downgrade rejection and retained bytes after retry.
