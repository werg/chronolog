# Browser record storage

A browser device keeps two IndexedDB databases per device name (the profile id): a small identity store and a record store. Persisted live-view snapshots live in a third. All Chronolog state (signed operations, encrypted envelopes, admission evidence, retention receipts, key-group keys, the materialized cache, and every CAS node including `chronolog-db` SQLite pages) lives in the record store. Several tabs of the same profile open the same databases at the same time without an exclusive storage lock.

## Databases

| Database | Contents | Opened by |
| --- | --- | --- |
| `chronolog-metadata:<name>` | ML-DSA-65 signer identity, one ML-KEM-768 wrap key, device binding, retirement marker | `openBrowserDevice({ name })` |
| `chronolog-data:<name>` | `IndexedDbBytesStore`: values, an atomic delta changelog, and per-tab changelog cursors | First durable access (`device.openStorage()`) |
| `chronolog-views:<name>` | Persisted `createLiveView` snapshots | `createLiveView({ persistKey, profileId })` |

`wipeBrowserProfile(name)` deletes all three, with or without a session open. Open Chronolog connections close themselves on the deletion.

`openBrowserDevice` must run inside a dedicated Worker (`BROWSER_PEER_WORKER_REQUIRED` otherwise) and accepts names matching `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`. Opening the device reads only the identity store. Status checks, live signals, and publication reads do not open the record store.

Every value is wrapped in a bounded, checksummed record envelope. Writes default to `durability: 'relaxed'`; key material and other writes that must survive a crash pass `durability: 'strict'`.

## Multi-tab operation

Each tab runs its own dedicated Worker over the shared databases (`connectTabWorkerOwner` on the page, `serveTabWorkerOwner` in the Worker):

1. A Worker that writes facts appends to the record store's changelog and broadcasts `facts-updated` on a `BroadcastChannel`. It does not rebroadcast facts it ingested from the store itself; those carry the source tag `FACTS_SOURCE_STORE`.
2. Sibling Workers react by calling `session.syncFromStore()`, which reads changelog entries after their own cursor (`readChangesSince`) and merges them. Syncs coalesce: at most one runs and one is queued.
3. The changelog is pruned on every read. Entries that every live tab has acknowledged are deleted, and at most `changelogWindow` entries (default 65,536) are kept behind the latest sequence number. A tab whose cursor fell below the pruned floor (window overflow, or a tab frozen longer than `cursorTtlMs`, default 24 h) receives `reset: true` and rescans the store.
4. Networking is per tab. Every tab's Worker runs its own host sync and peer links under the shared device key; there is no network leader and no follower state. The embedding gives each tab its own connection instance, so a host or peer sees several tabs of one device as several ordinary connections. Facts one tab stores reach its siblings through the store, as above.

`connectTabWorkerOwner` never requests persistent storage; call `requestPersistentStorage()` on app install or the first undeliverable write, and read `persistentStorageState()` for diagnostics. It starts optional tab-side services through `onWorker` before the Worker boots, and on a non-persisted `pagehide` closes those services and retires the Worker (`pagehide: 'retire'`, the default). A document that starts the Worker itself (so its module loads during the page's own boot) passes it as `worker` (also on `createTabWorkerIdentity`); the attachment then boots and terminates that Worker instead of constructing one from `workerUrl`. See [peer-session tab owners](../packages/peer-session/README.md#browser-tab-owners).

## Capability probing

Run the scratch-only diagnostic inside the Worker before opening durable state:

```ts
import { probeBrowserCapabilities } from '@chronolog/peer-session/worker'

const report = await probeBrowserCapabilities()
// report.indexedDb: { supported, writable }
// report.crypto: { mldsa65, mlkem }
// report.events: { supported, backend: 'indexeddb' | null, reason? }
// report.sql: { apiEligible, qualified, reason }
```

The probe checks for a secure context, a dedicated or shared Worker, portable ML-DSA-65 and ML-KEM-768 encryption, Web Locks, WebAssembly, and a writable scratch IndexedDB database. It never touches the device's real databases.

## Browser matrix

| Environment | Notes |
| --- | --- |
| Chromium desktop | Covered by Playwright Worker tests |
| Chrome for Android | Physical-device verification is separate |
| Safari / iPadOS | Uses portable ML-DSA-65/ML-KEM-768; Worker and storage qualification on these devices remains separate |
| Missing ML-DSA-65/ML-KEM-768, writable IndexedDB, or a Worker | Unsupported; fails closed with no fallback |

## Error codes

- `BROWSER_PEER_WORKER_REQUIRED`: `openBrowserDevice` was called on a page instead of a Worker.
- `BROWSER_STORAGE_NAME_INVALID`: the device name does not match the allowed pattern.
- `BROWSER_IDENTITY_STORAGE_UNAVAILABLE` / `BROWSER_IDENTITY_STORAGE_BLOCKED`: the identity database cannot be opened, or an upgrade is blocked by another connection.
- `BROWSER_STORAGE_BACKEND_UNSUPPORTED`: IndexedDB is unavailable.
- `APPLICATION_DATA_STORAGE_MISSING` / `APPLICATION_DATA_STORAGE_BINDING_INVALID`: the record store is missing, or it is bound to a different device or application.
- `INDEXEDDB_STORE_VERSION_CHANGED`: another connection upgraded the record store; reopen it.

Verify with `pnpm exec tsx tools/test-browser-storage.ts`.
