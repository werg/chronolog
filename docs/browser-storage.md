# Browser record storage

A browser profile keeps its records in one IndexedDB database, and the pictures a page draws from first in a second. All Chronolog state (signed operations, encrypted envelopes, admission evidence, retention receipts, key-group keys, the materialized cache, and every CAS node including `chronolog-db` SQLite pages) lives in the record store. Several tabs of the same profile open the same databases at the same time without an exclusive storage lock.

## Databases

| Database | Contents | Opened by |
| --- | --- | --- |
| `chronolog-data:<name>` | `IndexedDbBytesStore`: values, content bodies among them; how many writes touched content bodies (it empties the read caches of other tabs) | `IndexedDbBytesStore.open(name)` |
| `chronolog-views:<name>` | Per log and account, answers to the queries the page asked first ([Pictures](ARCHITECTURE.md#pictures)) | `openPictures({ profileId, logId, account })` |

`wipeBrowserProfile(name)` deletes both, with or without a session open. Open Chronolog connections close themselves on the deletion.

A name matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`.

Builds of different age open the same database: a page that goes back to its last release, or a release beside a preview of the next. A browser lets a build open no database of a later version than the build asks for. So `chronolog-data:<name>` is created as version 1, which every build opens, and one that is there keeps its version. Only 0.16.0 made version 2, where content bodies written many at a time lie joined in packs of 16 with an index. Later builds read and write such a database as it is; 0.15 and before can't open it. A change to what the databases hold has to be one that the builds still in use can open, or wait until they are gone.

Every value is wrapped in a bounded, checksummed record envelope. Writes default to `durability: 'relaxed'`; key material and other writes that must survive a crash pass `durability: 'strict'`.

## Multi-tab operation

Each tab runs its own dedicated Worker over the shared databases (`connectTabWorkerOwner` on the page, `serveTabWorkerOwner` in the Worker):

1. A Worker that stored facts broadcasts `facts-updated` on a `BroadcastChannel`. It does not rebroadcast facts it ingested from the store itself; those carry the source tag `FACTS_SOURCE_STORE`.
2. Sibling Workers react by calling `session.syncFromStore()`, which reads what each domain's store holds after the checkpoint this session stands on, and merges it. Syncs coalesce: at most one runs and one is queued.
3. Networking is per tab. Every tab's Worker runs its own host sync and peer links under the shared device key; there is no network leader and no follower state. The embedding gives each tab its own connection instance, so a host or peer sees several tabs of one device as several ordinary connections. Facts one tab stores reach its siblings through the store, as above.

`connectTabWorkerOwner` never requests persistent storage; call `requestPersistentStorage()` on app install or the first undeliverable write, and read `persistentStorageState()` for diagnostics. It starts optional tab-side services through `onWorker` before the Worker boots, and on a non-persisted `pagehide` closes those services and retires the Worker (`pagehide: 'retire'`, the default). A document that starts the Worker itself (so its module loads during the page's own boot) passes it as `worker` (also on `createTabWorkerIdentity`); the attachment then boots and terminates that Worker instead of constructing one from `workerUrl`.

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

- `BROWSER_STORAGE_NAME_INVALID`: the profile's name does not match the allowed pattern.
- `BROWSER_STORAGE_BACKEND_UNSUPPORTED`: IndexedDB is unavailable.
- `INDEXEDDB_STORE_VERSION_CHANGED`: another connection upgraded the record store; reopen it.

Verify with `pnpm exec tsx tools/test-browser-storage.ts`.
