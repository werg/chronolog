# `@chronolog/peer-session`

The local-first Chronolog session runtime: signed authoring, deterministic replay, key groups, admission, CAS content, replication over WebRTC, WebSocket and HTTP, browser tab owners, a blind-host kernel, and a WinterCG CAS mirror. It has no native C/C++ build step and needs Node.js 22.15 or newer outside the browser.

## Entrypoints

| Import | Environment | Purpose |
| --- | --- | --- |
| `@chronolog/peer-session` | Universal (passive) | `createLogGenesis`, `createRegistryGenesis`, `createApplicationSession` (lazy-loads the runtime), `openApplicationDevice`, `createLiveView`, `createViewStore`, `forwardSessionEvents`, `mergeSessionChanges`, `createGuardedTx`, `createScopedApplicationTools`, `createApplicationOwner`, `createApplicationBackend`, `connectHttpSync`, `exportLogBlueprint`, `validateLogBlueprint`, `dryRunReducerUpgrade` (lazy), `queryFederatedSql` (lazy), `attachCasPinner`, device checkpoints, wrap-key helpers, and the `@chronolog/authority` exports. |
| `@chronolog/peer-session/kernel` | Edge / Workers / Node | `TopicKernel`, `QuickJsSandbox`, `WasmSandbox`, `replayBlindHostControl`, `extractControlAdmission`, `collectControlReferencedCasHashes`, `dryRunReducerUpgrade`, `runEphemeralHostedSession`, `readSnapshotBundleHeader`, `snapshotEvidence`, `evaluateDerivation`, `createWasiCasRunner`, attestation sign/verify, `ContentAddressedStore`, and the CAS object codecs (`pkg`, `tree`, `blob`, `drv`). No `node:*` imports. |
| `@chronolog/peer-session/mirror` | Edge / Workers / Node | `createCasMirrorHandler`, `createCasMirrorClient`, `createBytesStoreCasMirrorStore`, `createCasAdapterMirrorStore`, `resolveTrustedBuildOutput`, `createHttpSyncHandler`, `createHttpSyncClient`, `BlindSyncStore`. No `node:*`, QuickJS or SQLite imports. |
| `@chronolog/peer-session/workerd-plugin` | Node build time | `createWorkerdWasmPlugin`, an esbuild plugin for Cloudflare Workers (`workerd`). |
| `@chronolog/peer-session/native` | Node.js >= 22.15 | `openNativeDevice`, `openDisposableNativeDevice`, `NativeBytesStore`, `openExclusiveSqliteFence`, `startNativeIpcServer`, `connectNativeIpc`, `ensurePrivateDirectory` (built-in `node:sqlite`). |
| `@chronolog/peer-session/browser` | Browser main thread | `connectApplicationOwner` / `WorkerApplicationSession` (passive RPC facade), `connectTabWorkerOwner`, `createTabWorkerIdentity`, `coordinateNetworkLeader`, `requestPersistentStorage`, `persistentStorageState`, `wipeBrowserProfile`, `browserProfileDatabases`, `createIndexedDbSnapshotStorage`, `createLiveView`, `createViewStore`, `createScopedApplicationTools`, `createApplicationBackend`. No storage, QuickJS or SQLite imports. |
| `@chronolog/peer-session/worker` | Browser Worker | `openBrowserDevice`, `requestPersistentStorage`, `persistentStorageState`, `wipeBrowserProfile`, `browserProfileDatabases`, `createApplicationSession`, `createApplicationOwner`, `serveTabWorkerOwner`, `probeBrowserCapabilities`, `openWorkerWebRtcConnection`, `connectHttpSync`, `FACTS_SOURCE_STORE`. |
| `@chronolog/peer-session/webrtc` | Universal | `openWebRtcConnection`, `connectApplicationWebRtc`, `serveWorkerWebRtcConnections`, `openWorkerWebRtcConnection`. |
| `@chronolog/peer-session/webrtc-native` | Node.js | Pure-JS WebRTC via `werift` (`createNativePeerConnection`, `createNativeAudioTrack`, `connectNativeApplicationWebRtc`). |
| `@chronolog/peer-session/websocket` | Universal | `openWebSocketConnection`, `frameWebSocketPeerConnection`. |
| `@chronolog/peer-session/sqlite-cas.wasm` | Static asset | Pre-built SQLite + FTS5 + `sqlite-vec` CAS module (with `sqlite-cas-manifest.json`). |

## Core Session API

- **Authoring and reading:** `submit({ updates })`, `command(name, input)`, `simulate({ updates })`, `topic(name)`, `query(name, input)`, `queryAsOf(...)`, `describe()`, `readView()`, `readEvents()`, `inspectOperation(id)`, `waitOperation(...)`, `operations.{get, retry}`, `opOutcome(opId)`. Repeating `submit` with the same `operationId` returns the original durable operation. Every rejection except `operation_conflict` consumes the idempotency key.
- **Dry runs:** `simulate()` runs a submission against current state without signing or storing it and returns `{ ok, outcome, rejectionCode, rejectionDetail?, events, changedTopics, stateRoot }`.
- **Membership:** `admitMember(...)` updates `$admission` and, in the same operation, grants the new reader lockboxes for every held epoch of the default group from `minEpoch` (default 0); on a TreeKEM group an administrator also joins the reader to the tree. `removeMember(pk)` puts a rotation of every key group whose latest epoch the member holds (with `rotateOnRemove`, the default) ahead of the removal, and `$admission` rejects a reader removal without them (`rotation_required`). `can(capability, actor?)`, `admission.roster()` (members and permissions), and `backfillMissingEpochBoxes()`.
- **Admission (`session.admission`):** `status()`, `opStatus(opId)`, `equivocations()`, `schedulePolicy(...)`, `pinCheckpoint(...)`, `pinFrontier(frontier)`, `createCheckpoint({ throughMs })`, `submitEvidence(evidence)`, `bootstrapFromCheckpoint(evidence, snapshot)`.
- **Seals:** `seals()` (public `$seals`), `seal({ reducers, paths })`, and `privateSeals(group)`. On private logs, path seals on application topics go to the encrypted `chronolog.seals.<group>` topic of that topic's key group.
- **Key groups (`session.groups`):** `create({ members, admins?, topics?, distribution?, suite?, policy?, registry? })`, `rotate(group, ...)`, `addMember`, `removeMember`, `seal`, `unseal`, `unsealRows`, `hasKey`, `currentEpoch`, `list`, `get`, `groupOf(topic)`, `key`, `installKey`. Also `rotateEpoch`, `rotateTreeEpoch`, `setKeysPolicy`, `keysPolicy`, `currentEpoch`, `epochKey`, `hasEpochKey` (each takes an optional `group`), `installEpochKey(epoch, key, group?, registry?)`, `keysNeedsRotation()` (with `staleGroups` and per-group `groups`), `rotateWrapKey()`, `sealFor(recipients, payload)` / `unseal(box)`, `partitionRoots()`, and `wipeSecrets({ purgeStore? })`.
- **Social recovery:** `setupSocialRecovery`, `requestSocialRecovery`, `approveSocialRecovery`, `completeSocialRecovery()` (returns `restoredEpochs` and `restoredGroups`).
- **Packages, derivations and mounts:** `installPackage(...)`, `updateReducers(...)`, `mountLog(name, source)`, `evaluateDerivation(drvRef)`, `missingCasDependencies()`, and the `casMirrors` session option.
- **Releases:** `publishRelease(...)` (a `chronolog-tree/v1` `treeRoot` plus public CAS blobs) and `rollbackRelease(...)`.
- **Replication and GC:** `connectPeer(...)`, `peerLinks()`, `onPeerLink()`, `diagnostics()`, `exportFacts()`, `exportFactsById(scope, ids)`, `factIds(scope)`, `mergeFacts(facts)`, `exportCasNodes(..., { subgraph })`, `retain` / `retainMany`, `syncFromStore()`, `collectGarbage()`.
- **Snapshots:** `exportMaterializedSnapshot()`, `importMaterializedSnapshot(bytes)`, `snapshotProvisional`, `rejectedSnapshots`, `settleProvisionalSnapshot()`. A snapshot is adopted as trusted state when it is local or verified by embedded admission evidence; otherwise it is provisional until replay confirms it. See the [CRDT contract](../../docs/CRDT_CONTRACT.md).
- **Content and signals:** `session.content` (chunked `chronolog-blob/v1` / `chronolog-enc-blob/v1` over `session.cas`: one `put(bytes | chunks, { visibility, mediaType, deduplicate, totalBytes })` returning a public or private reference and one `get(hashOrReference, { maxBytes, localOnly, stream })`, plus `has`, `discard`, resumable `stage`/`resumeUpload`, `retain`/`retention`, `pin` and cache pruning) and `session.signals` (the live lane, authorized by `$admission` first-match signal rules resolved per author).

## HTTP sync

`connectHttpSync(session, { baseUrl, fetch?, headers?, mode?, intervalMs?, pushDelayMs?, signal? })` uses a sync-v3 HTTP endpoint as a fact source. Public facts reconcile over `POST <baseUrl>/sync/control` and encrypted envelopes over `POST <baseUrl>/sync/mailbox` (private logs, readers only). In `mode: 'fallback'` (the default) the link synchronizes on new local facts and every `intervalMs` (default 15 s) only while the session has no peer link; `'always'` ignores peer links. `synchronize()` runs a round on demand. When the host answers 429 or 503, automatic rounds pause until its `Retry-After` (or an exponential delay from 1 s to 60 s), plus jitter, and then retry once; explicit `synchronize()` calls are never delayed, and their `HTTP_SYNC_FAILED:<status>` error carries `status` and `retryAfterMs`.

The wire format is binary CBOR (`application/vnd.chronolog.sync-v3+cbor`) with range-fingerprint reconciliation:

- **Continuation:** a reply that held back facts or ranges is marked `more`, and the client starts another pass from the root.
- **Rejection reporting:** replies carry `accepted`, `rejected` (fact ids with codes) and `casRejected` (CAS hashes with codes). Retryable refusals are re-sent with backoff (`maxRetries`, `retryDelayMs`); permanent ones are reported in the result.
- **Optimistic push:** facts authored since the last completed round ride in the first request beside the root summary, the server pushes a sole surplus fact it can name from the fingerprints, and every reply carries the server's root. One new fact on either side settles in one round trip.

`link.pendingDelivery` counts facts this session authored that the link has not yet delivered to its host. A fact is added when it is authored and removed when a completed round pushed it or the host refused it, so the count stays above zero while the host is unreachable. `link.onPendingDelivery(count => ...)` reports every change; use it to detect the first write the device could not deliver. Facts delivered only to peers count until a round completes.

Received bytes are verified by `mergeFacts`, and only accepted ids count as held. Facts the link delivers are tagged `HTTP_SYNC_SOURCE` and are not pushed back. `httpSyncFactId(scope, bytes)` gives the id a store must index a fact under. On the server, `createHttpSyncHandler({ store })` serves any `BlindSyncStore` (`listIds`, `getFacts`, `putFacts`, optional `getCasNodes` and `getMeta`).

## Browser tab owners

One dedicated Worker per tab owns keys, storage and reducer execution over shared multi-tab IndexedDB ([browser storage](../../docs/browser-storage.md)).

- **Page:** `connectTabWorkerOwner({ profileId, workerUrl, applicationId, onWorker?, pagehide?, signal?, ... })` spawns the Worker, transfers a direct `MessagePort`, joins network leader election, and returns `{ session, worker, services, ... }`. It never requests persistent storage. `onWorker(worker, { signal })` starts tab-side services (for example a WebRTC host) before boot. `pagehide: 'retire'` (the default) closes those services and retires the Worker when a non-persisted page goes away. `createTabWorkerIdentity(...)` asks the Worker for the device public key without opening a session.
- **Worker:** `serveTabWorkerOwner({ profileId, openSession, services?, load?, createIdentity?, ownerOptions? })`. `services` starts Worker-scope services before the session opens and merges their `context` into `openSession`. The handle exposes `wake()` (resync from the store and run `onWake`) and `close()`.

Owner RPC is generated from one internal table, `OWNER_FORWARDED_METHODS` (`owner-methods.ts`). It maps each forwarded method name to the attachment capability it requires and marks the methods that author operations directly. Both the owner dispatcher and the `WorkerApplicationSession` proxy are built from it. It covers `simulate`, the seal and key methods, `admitMember`, `removeMember`, `rotateEpoch`, `updateReducers`, `publishRelease`, `installPackage`, `mountLog`, the dotted `groups.*` and `admission.*` namespaces, `permissions`, `inspectOperation`, `exportFacts` and `mergeFacts`.

## Browser profile storage

A browser profile (the `profileId`, which is also the `openBrowserDevice` name) owns three IndexedDB databases, listed by `browserProfileDatabases(profileId)`: `chronolog-metadata:<profileId>` (device keys), `chronolog-data:<profileId>` (journal, envelopes, key-group keys, CAS and SQLite pages) and `chronolog-views:<profileId>` (persisted live-view snapshots).

- **Persistent storage:** nothing requests it at boot. `persistentStorageState()` resolves `'persisted' | 'best-effort' | 'unsupported'` and never prompts. `requestPersistentStorage()` resolves `true` (persisted), `false` (refused) or `null` (unsupported). Call it when it protects something real: on app install, or on the first write the device could not deliver (`link.onPendingDelivery`).
- **Live-view snapshots:** `createLiveView(session, derive, { persistKey, profileId })` stores each derived snapshot (up to 512 KiB of JSON) in the profile's `chronolog-views` database. The stored read starts when the view is created. Its snapshot is emitted with `stale: true` as soon as it resolves, unless a derivation has already landed. Pass `storage` (any `getItem`/`setItem` store, sync or async) instead of `profileId` to keep snapshots elsewhere. A synchronous store paints before `createLiveView` returns.
- **Wipe:** `wipeBrowserProfile(profileId, { viewStorage? })` deletes all three databases, with or without a session open. Open Chronolog connections close themselves and fail afterwards, so close sessions and live views first. It rejects `BROWSER_PROFILE_WIPE_BLOCKED` if a foreign connection keeps a database open. Pass `viewStorage` (the storage given to `createViewStore`) to also drop the profile's drafts and retained operation references.

## Blind hosts, mirrors and hosted runs

- **`replayBlindHostControl(...)`** replays only public control facts with zero decryption keys through the same control-plane derivation full replicas use. It returns control topics, the admission decision, `publicPartition` roots (identical to every full replica's `partitionRoots().public`), `mailboxVerifyKeys` per key group and epoch, `seenOpsRoot`, the normalized `admissionSchedule`, and the referenced public CAS set.
- **`createCasMirrorHandler({ store, isServableTree?, authorizeWrite?, ... })`** serves `/cas/:hash` (with `ETag`/`304`, `Range`/`206`, and `?subgraph=1` CBOR bundles), `/derivations/:drvHash`, `/audits/:pkgHash`, and `/trees/:treeHash/*path`. It exposes only the public CAS partition. Tree files render as web content only for trees that `isServableTree(hash, request)` allows; every other tree is served inert as a sandboxed `attachment` with `Content-Security-Policy: sandbox` and `no-store`. Attestations kept per subject are bounded (`maxAttestationsPerSubject`, default 64).
- **`runEphemeralHostedSession({ signer, wrapKey, pqWrapKey?, epochKeys?, ... }, work)`** hydrates a RAM-only session for the hosted identity, runs `work(session)`, exports only encrypted deltas, sealed private CAS nodes and an epoch-sealed snapshot. Given the identity's `wrapKey` (PKCS#8 X25519 pair, as `createWrapKeyPair()` returns) and optional X-Wing `pqWrapKey`, the session opens the identity's `$keys` lockboxes itself, flat boxes and Key-Tagged TreeKEM paths, in every group and epoch, so the host never pre-unwraps epoch keys; `epochKeys` is only for keys the caller already holds. In `finally` it zeroes its copies of the wrap secrets and every opened key (`session.wipeSecrets({ purgeStore: true })`, then the in-memory store).
- **`createWorkerdWasmPlugin(...)`** locates QuickJS-NG, `sqlite-cas.wasm` and other `.wasm` imports with Node package resolution and emits them beside the Worker bundle under content-hashed names.

## Native ownership

A native device directory has one owner process. `openExclusiveSqliteFence(path)` takes an OS-level exclusive SQLite lock (`OWNER_BUSY` if another process holds it); the OS releases it when the process dies, so there is no stale-lock recovery. `startNativeIpcServer({ socketPath, fence, onConnection })` requires the held fence before it creates or replaces a socket, and `connectNativeIpc(socketPath)` attaches other local processes.

## Retention

Peers send signed, batched retention receipts for facts they received. A replica signs receipts only for operations it holds locally, and ignores receipts from signers that are not members. `admission.opStatus(opId)` reports `synced` once retention evidence exists. An encrypted operation this device authored keeps a `local-pending` record (its signed plaintext, for rewrapping after a rotation) until another member retains it; the record is then dropped.

## Packaging

`pnpm package:session` builds the standalone tarball (`tools/package-peer-session.mjs`). The archive includes this README.
