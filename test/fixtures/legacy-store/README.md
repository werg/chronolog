# Historical shared-store fixture

`ce8-shared-store.json.gz` contains synthetic data written and successfully reopened by the clean published `@chronolog/peer-session` package from Chronolog commit `ce8f010b514f5fbcc69fa7e05a716e8c15d22427`. Its archive SHA-256 is `16b44317664b0981e7f1f8be6fe9cd3301e35c2e80cec0973923ca38988d98a0`. The fixture records the original source tree and a digest over its complete stored-entry list.

The two private logs share one synthetic device. Each has a distinct private genesis module, an encrypted private reducer registry, saved application state, folded outcome pages and checkpoints, and an encrypted attachment. They also share one module. An unattributed private body and a public node linking to private bodies test that migration retains unknown bytes without granting access through references.

Every identity, secret key and content value in this fixture was generated for these tests. They provide no access to a real application or account.

To regenerate, extract that exact historical package and provide its dependencies, then run from the repository root:

```sh
node test/fixtures/legacy-store/generate-ce8-store.mjs /absolute/path/to/extracted/package
```

The generator checks package provenance, verifies every original CAS body against its key, confirms that no retention catalogue or private grant framing was written, and reopens both logs through the historical package before saving the fixture. Regeneration produces fresh synthetic identities and encrypted bytes. Do not regenerate this fixture with current code; the regression must continue to consume the old representation.

The session regression verifies the device signatures and folded-history fields before testing current-version migration, isolation, conservative collection, interrupted writes and explicit diagnostics. The generated `@chronolog/verify` property exercises new references and scopes against the same immutable historical bytes.

`ce8-stale-cache-delta.json.gz` adds authenticated durable facts newer than the first log's saved cache. It installs a private reducer through a pinned CAS reference, writes state using it, and installs a public reducer, while preserving the previous signed cache. This represents a crash before best-effort cache replacement. The historical package successfully reopens those exact saved bytes and recovers the newer private state. Current migration must return `SESSION_LEGACY_CACHE_STALE`, preserve the original bytes and other logs, and retain that diagnostic on retry. Its tests independently cover public operations, encrypted envelopes, local pending records and packed envelopes; unsigned pack metadata cannot claim signed coverage.

Regenerate this compact delta only after regenerating its base fixture, using the same historical package:

```sh
node test/fixtures/legacy-store/generate-ce8-stale-delta.mjs /absolute/path/to/extracted/package
```
