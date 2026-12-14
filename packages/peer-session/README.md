# `@chronolog/peer-session`

Use `createLogIdentity`, `LogService` and `createLog` to create a page log.
Open it with `LogApplicationSession.open({ identity, host, genesis, store })`.
A new reader starts at an accepted domain checkpoint and folds the tail. Set
`checkpoints: { trust: 'none' }` to replay from genesis. A writer can work offline
and inspect an operation by its original ID after reconnecting.

Use `LogSession` for direct access to domains, program bindings, group keys and
authority.

Option bags refuse keys they do not know. `createLog`, `buildLogGenesis`, `LogSession`,
`LogApplicationSession.open`, `LogService`, `openLogServiceHost`, `connectLogService`,
`createLogServiceHandler`, the reducer hosts (`createNodeReducerHostAt`,
`createBrowserReducerHost`, `createWorkerReducerHost`) and each domain's options throw
`TypeError('OPTION_UNKNOWN:<key> (<where>)')` before doing any work. Nested bags are checked
at their own level: `finality` and its `signers`, `privacy` and its `content` and `disclosure`,
`ingressRateLimit`, `modules` and `derive`, `checkpoints`, `peers` and `peers.retry`, and
`presence`. The same holds for the devices (`openApplicationDevice`, `openBrowserDevice`),
`connectLogApplication`, `connectLogPeer`, `createSessionEffects`, `createBuiltinRuntime`, the
CAS mirror (`createCasMirrorHandler`, `createCasMirrorClient`, `createBytesStoreCasMirrorStore`),
`notaryPolicy` and `committeePolicy`, the device checkpoints and their `limits`, and
`LogSession.fork`, `LogSession.openBranch` and `app.branch`. A known key holding `undefined` is fine. Each entry's known keys are listed once
with `optionKeys<T>()` from `@chronolog/canonical`, which fails to compile when the list and the
type differ. `assertKnownOptions` applies the same check to your own bags.

## Application reads and writes

Define named commands and queries with `defineApplication`, `defineCommand` and
`defineQuery`. Pass the definition and a local session or a connected worker client
to `bindApplicationSession(session, definition)`. Its commands return operations.
Its named queries return the value and the revision of the same captured read.
Use `createApplicationBackend` for bound methods or `createScopedApplicationTools`
for a restricted command and query list with per-caller operation IDs.

```ts
const view = await session.readView()
try {
  render(view.topic('orders'))
} finally {
  view.release()
}
```

A read view is the device's current fold. `view.revision.basis.state` is
`provisional` while writes made here or by peers wait for the service. Apps never
wait for finality. Ask for it only where a decision needs it: `op.finalized()`,
`LogSession.whenFinal`, `queryFinal` and `factStatus`.

`createLiveView(session, derive, { persistKey, profileId })` paints a saved IndexedDB
snapshot with `stale: true` while the first read is pending. Changes in evidence
trigger a fresh render even at an unchanged state root. Snapshots preserve bigints
and byte arrays. Use `createViewStore` for local drafts. Browser storage persistence
is opt-in through `requestPersistentStorage()`. `wipeBrowserProfile` deletes the
profile's metadata, data and view databases.

`forwardSessionEvents` reconciles verified captured events against a durable delivery
checkpoint. Use idempotent receivers because an interrupted delivery can repeat.
`createSessionEffects` releases an effect only once its sealed release record is in
its domain's final prefix.

## Entrypoints

| Subpath | Purpose |
| --- | --- |
| `/browser`, `/worker` | Browser storage, tab ownership, log RPC and worker services |
| `/log-service` | Host a log service, connect over HTTP or serve an application over a message port |
| `/signing` | ML-DSA-65 and the signed-record codec (`signRecord`, `verifyRecord`, `createSigningIdentity`, `importSigningIdentity`, `exportSigningIdentity`) for a host, CLI or tab that signs or verifies without a session |
| `/native` | Node devices, built-in SQLite storage, IPC, reducer workers and native protocol engines |
| `/kernel` | Sandboxes, derivations, CAS codecs, branch access and control reference collection |
| `/mirror` | CAS mirror handlers and clients, build caches and log service HTTP |
| `/webrtc`, `/webrtc-native` | Browser and Node transports |
| `/effects` | Bind the closed effects program and deliver verified releases |
| `/testing` | Create log session fixtures with `createLogSessionTest` |
| `/reducer-worker`, `/reducer-types`, `/reducer-env` | Worker entry, reducer types and ambient module declarations |
| `/workerd-plugin` | Worker bundling |
