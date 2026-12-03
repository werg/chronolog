# Historical shared-store fixtures

## Supported current-suite storage upgrade

`pq650-shared-store.json.gz` contains synthetic data written and successfully reopened by the clean published `@chronolog/peer-session` package from Chronolog commit `650ceada0a63fa8d6626f7423e6c1a057294e152`, source tree `a32b99d6321773e6ebdb20432c7fea56f79f23bc`. The archive SHA-256 is `368f19ed7e106c2fb756e820a3d6c1b22def93334ff9f8a40124f046d7a96343`; it comes from the successful [package/browser workflow](https://github.com/werg/chronolog/actions/runs/47078347889). The fixture records this provenance and a digest over its complete stored-entry list.

This real package already uses ML-DSA-65 identities and mandatory X-Wing wrapping. It predates the scoped-CAS merge and writes unframed private bodies without a retention catalogue. It therefore supplies the positive storage-layout upgrade case without introducing any classical-key compatibility.

The two private logs share one synthetic device. Each has a distinct private genesis module, an encrypted private reducer registry, saved application state, folded outcome pages and checkpoints, and an encrypted attachment. They also share one module. An unattributed private body and a public node linking to private bodies test that migration retains unknown bytes without granting access through references.

Every identity, secret key and content value in these fixtures was generated for tests. They provide no access to a real application or account.

To regenerate, extract that exact historical package and provide its dependencies, then run from the repository root:

```sh
node test/fixtures/legacy-store/generate-pq650-store.mjs /absolute/path/to/extracted/package
node test/fixtures/legacy-store/generate-pq650-stale-delta.mjs /absolute/path/to/extracted/package
```

The generator checks package provenance, verifies every original CAS body against its key, confirms that no retention catalogue or private grant framing was written, and reopens both logs through the historical package before saving the fixture. Regeneration produces fresh synthetic identities and encrypted bytes. Do not regenerate these fixtures with current code; the regression must continue to consume the genuine old storage representation.

The session regression verifies the device signatures and folded-history fields before testing current-version migration, isolation, conservative collection, interrupted writes and explicit diagnostics. The generated `@chronolog/verify` property exercises new references and scopes against the same immutable historical bytes.

`pq650-stale-cache-delta.json.gz` adds authenticated durable facts newer than the first log's saved cache. It installs a private reducer through a pinned CAS reference, writes state using it, and installs a public reducer, while preserving the previous signed cache. This represents a crash before best-effort cache replacement. The historical package successfully reopens those exact saved bytes and recovers the newer private state. Current storage migration must return `SESSION_LEGACY_CACHE_STALE`, preserve the original bytes and other logs, and retain that diagnostic on retry. Its tests independently cover public operations, encrypted envelopes, local pending records and packed envelopes; unsigned pack metadata cannot claim signed coverage.

## Unsupported pre-cutover identity

The original `ce8-shared-store.json.gz` and `ce8-stale-cache-delta.json.gz` remain unchanged. They were written and reopened by the clean published package from commit `ce8f010b514f5fbcc69fa7e05a716e8c15d22427`, archive SHA-256 `16b44317664b0981e7f1f8be6fe9cd3301e35c2e80cec0973923ca38988d98a0`. Their generators remain alongside them for historical reproduction.

The current cryptographic contract deliberately rejects those Ed25519 identities. Tests use the original base fixture to require `APPLICATION_DEVICE_INVALID`, including with `create: true`, and byte-for-byte preservation of every stored record. A fresh post-quantum identity must also be unable to rebind the saved data store. These are negative compatibility oracles; no current-version test claims that the old keys, signatures or logs are upgraded to the post-quantum protocol. See [the storage upgrade boundary](../../../docs/STORAGE_UPGRADES.md).
