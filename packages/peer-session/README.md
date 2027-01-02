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
`createBrowserReducerHost`, `createWorkerReducerHost`) and each topic's `settings` throw
`TypeError('OPTION_UNKNOWN:<key> (<where>)')` before doing any work. Nested bags are checked
at their own level: `finality` and its `signers`, `readers` and `limits` in `settings`,
`ingressRateLimit`, `modules` and `derive`, `checkpoints`, `peers` and `peers.retry`, and
`presence`. The same holds for
`connectLogApplication`, `connectLogPeer`, `createSessionEffects`, `createBuiltinRuntime`, the
CAS mirror (`createCasMirrorHandler`, `createCasMirrorClient`, `createBytesStoreCasMirrorStore`),
`notaryPolicy`, `sharedPolicy` and `committeePolicy`, and
`LogSession.fork`, `LogSession.openBranch` and `app.branch`. A known key holding `undefined` is fine. Each entry's known keys are listed once
with `optionKeys<T>()` from `@chronolog/canonical`, which fails to compile when the list and the
type differ. `assertKnownOptions` applies the same check to your own bags.

## A service on the network

A device signs its requests for the place where it reaches the service, and a service takes only those. So a host says
at which web origins it is reached:

```ts
const host = openLogServiceHost({ identity, store, origins: ['https://pages.example'] })
```

`origins` may be a function where there are many. Name only addresses that lead to this service.

**Who reads the rights.** The members, names and roles of a log are open to everybody if one of its domains is public.
If all are private, only its readers see them, and a new device joins before it can read anything:

```ts
import { LogEntrance } from '@chronolog/peer-session/entrance'

const joined = await new LogEntrance({ host, logId, identity }).join(how, seat)
if (joined.genesis !== null) app = await LogApplicationSession.open({ ...joined, identity, host, store })
```

More in [the authority model](../../docs/AUTHORITY_MODEL.md), chapter 11.

**A page can begin without a service.** `createLog` asks the service for its keys and its time. Without a connection, build the
log on the device with the answer of `host.info()` that you kept from the last time:

```ts
const { genesis, entries } = buildLogGenesis({ creator: identity, settings }, { voterId, issuerPublicKeyHex })
const app = await LogApplicationSession.open({ genesis, begins: entries, identity, host, store })
```

It works at once: bind programs, write, let people in. The device keeps `begins` until the service answers. Then it opens the log
there with all of it in one request, or, where that is over 2 MiB or the service refuses it so, with `begins`, and sends the rest
after. `app.session.publishTogether()` tries the one request at once and says how many entries went. 0: none did, and the next sync sends them. Nobody else can find the page before that. A page that the service had once and has lost is never begun
again this way (`status.hostMissing`). `app.addHost()` without an address gives it back.

**A page can be kept at more than one service.** Whoever governs it lists them, and the first is the one that everybody uses:

```ts
await app.addHost('https://second.example/log')
await app.hostStates()     // whether each has all of it, and what it lacks
```

The second one fetches the page by itself, if its process runs with `openLogServiceHost({ …, copies: {} })`. If the first one
refuses or stays silent, devices go on at the second. A new device finds it only if its invitation link names it: put `also` of
what `createInvite` answers into the link, and open the page with `hosts: { also }`. More in
[the architecture](../../docs/ARCHITECTURE.md).

## Application reads and writes

### First reads and writes

Choose the wait for the result the caller needs. These names are for a direct
`LogApplicationSession`. A connected application may expose only named queries
and commands. Use its declared readiness and revision APIs there.

| Need | Action |
| --- | --- |
| Paint a local view, including offline | Read a snapshot and release it after use. Show progress separately while syncing. |
| Push pending writes and pull once | `await app.sync()`. Checkpoint installation may still be running. |
| Read an existing log after joining or reopening online | `await app.caughtUp()` before querying or deciding a binding is missing. This includes sync, background checkpoint installation, follow-up pulls for readable domains, and folding all the device holds by then, also what a peer link brought. |
| Show the result of a command | Keep the returned operation. Inspect `await op.materialized()` for acceptance or rejection. Earlier facts arriving later may revise this result. |
| Act on a settled outcome | Check `await op.finalized()` before an irreversible external action. A rejected outcome can also be final. |

Catch-up does not grant access to an unreadable domain or ensure future
freshness. Check membership and keys before interpreting an empty view.
Avoid a second sync before `caughtUp()` or a polling loop after each write.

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

For shared applications, set `derive: { policy, attest: 'own' }` on
`LogApplicationSession.open`: the device claims what its submissions came to where others need it. A write goes out before its programs run, and whoever is online
and able runs it too. Claims follow at once when a device asks for them, else together once it is quiet ([DERIVATIONS.md](../../docs/DERIVATIONS.md#where-derivations-appear)). `sync()` does not send them earlier; `close()` does.
Readers can still execute unclaimed work without publishing a claim for each replay. Use `attest: 'all'` on a
session that should also publish results it executes for other devices. The
verification policy independently determines which results the device accepts.

A read view is the device's current fold. Ordinary views render it at once.
`view.evidenceForDomain(domain)` says what a domain's state rests on as of the read: how many
of its facts are final through the final cut, how many show provisionally on top and how many
were refused (`ordering`), whether this device folded them all or started from a trusted
checkpoint (`computation`), and how much of the history it holds (`availability`). It reports
the decisions `op.finalized()`, `LogSession.whenFinal`, `queryFinal` and `factStatus` make; use
those for decisions that require finality.

A page that needs only live views imports them from `@chronolog/peer-session/live-view`, a tenth of
`./browser`. `createLiveView(session, derive, { pictures: openPictures({ profileId, logId, account }) })` draws
from the device's last state while the first read is pending, with `stale: true`. A write made from
it takes `snapshot.picture.expects` along. A change of evidence
(`revision.evidence`: a fact turned final or refused, a cut moved) triggers a fresh render even
at an unchanged state root. Snapshots preserve bigints
and byte arrays. Use `createViewStore` for local drafts. Browser storage persistence
is opt-in through `requestPersistentStorage()`. `wipeBrowserProfile` deletes the
profile's data and view databases.

`createSessionEffects` releases an effect only once its sealed release record is in
its domain's final prefix. `readSessionEffects(session)` is its reading half for any
`LogSession`, a replica without a service included.

### Branches and previews

Use `app.branch({ topic })` for a local working copy of the domain that `topic` is in, by default the
root's. A local branch runs the domain's reducers against a copy of the fold and writes content to its own
CAS overlay. Branches use the same command names, assumptions and receipt
fields as the parent. An unnamed update defaults to `update`.

| Option | Storage and lifetime | Parent interaction |
| --- | --- | --- |
| Default | In memory until closed | Follows the parent and supports explicit publication |
| `scratchpad: true` | Disposable | Fixed base by default, publication refused |
| `persist: id` | Device journal and durable overlay | Fixed base by default, supports explicit publication |
| `shared: true` | Child log | Synchronizes with collaborators, supports explicit publication |

Scratchpads and saved branches allow local guest execution. Publishing still
requires permission on the parent. On a saved branch, `close()` keeps the
journal, `reset()` clears pending edits and returns to the parent base, and
`destroy()` deletes the save. Call `destroy()` while the handle is open.
Stores with conditional batches reject stale journal writes. Reopen after
`BRANCH_PERSIST_CONFLICT` to see the winning snapshot.

A branch is read and written as the log is (`LogPlace`): `query`, `readView`, `submit`, `simulate`,
`onChange` and `content`. Two things differ, because a branch has nobody else to wait for. Its `submit`
answers with the outcomes, where the log's answers with an operation whose outcome comes later. And its
views have no `readEvents` and `evidenceForDomain`: its writes are `branch.pending`, and none is final.
What `content.put` stores on a local branch of a public domain stays there until `publish`.

`simulate`, and a branch's `submit`, answer with the outcomes. Name the topics whose states you want
too: `simulate({ updates, states: ['tasks'] })`.

Use `branch.simulate(submission)` to try one command batch. For dependent
batches, a local preview keeps its own temporary head. Only accepted batches
advance it. Close it in a finally block on both direct and worker sessions.

```ts
if (branch.openPreview) {
  const preview = await branch.openPreview()
  try {
    for (const submission of submissions) {
      const result = await preview.submit(submission)
      if (!result.accepted) break
    }
  } finally {
    await preview.close()
  }
}
```

Publication submits the selected commands in order. A failure leaves
unacknowledged entries pending with stable operation IDs for retry. Inspect
each returned operation for materialization and finality. A selection limits
the commands submitted. Publication can copy other public overlay nodes
into the parent device's CAS too.

### Who may do what

`app.can(word, { at, who })` says what the log goes by: whether this device, or `who`, has `write`, `bind` or another word on the whole page or at the topic `at`. `await app.needOf(topic, command)` is the
word that a command needs besides `write`, or null. So a screen knows beforehand whether a button is of use:

```ts
const need = await app.needOf('crm', 'retire')
const usable = app.can('write', { at: 'crm' }) && (need === null || app.can(need, { at: 'crm' }))
```

What is refused for want of a right has it in `lacks` (`{ word, at }`), and its code is `AUTHORITY_ASK:<word>@<place>`. `rights({ at, who })` has all words of somebody at a place, `isMember(who)` whether they are
in, and `members()` everybody. Views and clients have the same. A client knows its own rights everywhere and everybody's on the page, and for others elsewhere `can` throws `RIGHTS_NOT_HERE`: ask
`await client.rights({ who, at })`. [Who may do what, in programs and apps](../../docs/RIGHTS_IN_PROGRAMS.md) has the whole of it.

### People and rows from another log

A page can take in whoever may write in a team's log, its programs can go by rows of another log, and its bindings can follow a release line. All three
begin with `app.setSource(name, …)`. [Going by another log](../../docs/SHOWN.md) has an example of each;
`examples/people-from-home.mjs` and `examples/row-from-another-log.mjs` are in this package.

### Refused writes

A write accepted in this device's fold can be refused later. For example, another
device's write that was authored earlier arrives and moves a topic the write assumed
(`ASSUMPTION_FAILED:<topic>`), or the signers or the service refuse the write. The
session follows each write it made until the write is final, and keeps that record
in the device store so it survives a reopen. A refused write is never lost unseen:

- `submit({ ..., onLateRefusal: 'rebase' })`: when the late refusal's code is one of
  `rebaseOn` (default `['ASSUMPTION_FAILED']`), the session signs the same updates
  again on the current state, as the same request. Each topic the write assumed is
  assumed again at its current last write. A rebase happens at once, with no wait for
  finality, and only while none of the write's attempts is accepted. What the first
  attempt was refused for can still fall away, by a late refusal or a withdrawal.
  Then both attempts would be right, so the log counts the request once: for 32 days
  from the write's date, or until the end that `once` names. A write that a device
  signs again after that is refused with `operation:over`, and reported.
  Each tab claims an attempt in the store before signing it. Use `rebase` only for a
  write that is right on any state its assumptions allow, such as append-only input.
  After `MAX_REBASES` attempts, the write is reported instead.
- Otherwise the refusal is recorded. `refusals()` lists it, after a reopen and in
  every tab, until `acknowledgeRefusal(operationId)`. `onRefusal(listener)` announces
  it once. Each record carries `updates`, `code` and `late`. A write refused at once
  in the fold is listed with `late: false` and is never rebased: the app saw that
  refusal itself. If a refused write turns accepted after all, its record is removed
  and the listener receives it with `withdrawn: true`. An accepted write is never
  listed.

`specs/tla/OwnWriteOutcomes.tla` models these rules.

An entry that was final can fall away in one case: a step of the log's signers named another orderer, who goes on
from before it. `givenUp()` lists those entries with what has become of each, until `acknowledgeGivenUp()`. Show
them, since people relied on them. If the device has held them for longer than the log's waiting time, it asks first:
`ordererToFollow()` has the question, `followOrderer()` is the yes. See "Going back" in
[SOVEREIGN_DOMAINS.md](../../docs/SOVEREIGN_DOMAINS.md).

## Passkeys

`@chronolog/peer-session/passkey` is one small file that imports nothing. It is for every place where a page or a window of
its own asks its person for a passkey:

```js
import { askPasskey, createPasskey, passkeysHere } from '@chronolog/peer-session/passkey'

button.onclick = async () => {
  try {
    const { secret } = await askPasskey({}, { secret: true })
    const sealed = await secret.lock(['recovery', logId], code)
    // later, with the same passkey
    const again = await secret.unlock(['recovery', logId], sealed)
  } catch (error) {
    if (error.code === 'unsupported') offerThePhone()
  }
}
```

- `askPasskey(request)` and `createPasskey(request)` take what a service wrote (WebAuthn's JSON) and return `answer` for it to check.
  Without a service, a request only names what counts. Call them in the click itself.
- With `{ secret: true }` they also return a `secret`. `derive(purpose)` gives 32 bytes, `lock` and `unlock` seal bytes. A
  purpose is a list of words, such as `['payment', ledgerId]`. Two purposes never get the same secret, and the passkey's own output
  is never shown.
- A refusal is a `PasskeyError` with one of four codes: `unsupported` (this browser or passkey can't do it, so offer another way),
  `declined`, `exists`, `failed`. `passkeysHere()` says beforehand what the browser claims to do.
- A passkey belongs to an origin. A window that holds it can hand a page of another origin what `derive` gives for that origin, and the page
  goes on with `passkeySecret(bytes)`.

## Cross-domain & cross-log communication

Multi-domain logs share one `authority` domain (instant revocation, one `LogId`, one session) while keeping independent state trees, privacy labels, and finality lanes. See [docs/CROSS_DOMAIN.md](../../docs/CROSS_DOMAIN.md) for the full contract.

- **Read-only cross-domain `query()`:** inside a reducer's `query(state, input, ctx)`, call `ctx.domain('ledger').query('ledger/invoices', id)` (governed by `flowRulePermitsRead`; never exposed inside `reduce()`).
- **Cross-domain SQLite joins:** query committed SQLite topics across domains in `mode: 'readonly'` (backed by an automatic `SqlJoinCache` per session):
  ```ts
  const { rows } = await app.sqlJoin(
    { ord: 'orders', bill: 'team/billing' },
    'SELECT ord.orders.id, bill.invoices.total FROM ord.orders JOIN bill.invoices ON ord.orders.id = bill.invoices.order_id',
  )
  ```
- **Verified sibling writes (`write(..., { refs })` & `fields: '*'`):** pass `refs` to `app.write()` or `app.submit()`; use `fields: '*'` to prove all scalar fields of an object row in one Merkle witness and read it back via `ctx.shownRow({ domain, prefix })`:
  ```ts
  await app.write('orders', 'fulfill', { orderId }, {
    refs: [{ domain: 'ledger', path: ['topic', 'ledger/payments', orderId], fields: '*', once: ['topic', 'orders'] }],
  })
  ```
- **Asynchronous outbox (`outbox` + `takesOutboxFrom`):** a reducer returns `outbox: [{ to: { domain, topic }, slot, payload, amount?, kind?, receiver?, ends? }]`. The receiver binds `config: { takesOutboxFrom: ['self:team/team/billing'] }`, handles `tx.intent === 'applyOutbox'` (whose `tx.payload.items` are cryptographically bound to each row's 64-byte `head` digest), and the session's automatic `outboxCourier` delivers and GC-acks rows (use `app.drainOutbox()` in tests/scripts and inspect `app.status.outbox`).
- **Zero-knowledge `shown` proofs (`proveBalanceRef` / `proveOutboxRef`):** prove a private `layout: 'balance16'` threshold or claim a private outbox message without revealing the account or row ID (sharing the exact same dual-blind `once` mark as open `applyOutbox`):
  ```ts
  const balRef = await app.proveBalanceRef({
    domain: 'vault', path: ['export', 'vault/balances', 'byAccount'], key: 'alice',
    least: 100_000n, purpose: 'tier-gold/v1',
  })
  await app.write('tier', 'qualify', { label: 'gold' }, { refs: [balRef!] })
  ```

## Entrypoints

The main entry also reads content lists and blobs (`contentListNodes`, `contentResourceHashes`, `openContentList`,
`readBlobDag`), so a page needs no `/kernel` for them. The content store of an open session is `await app.content.store()`.

| Subpath | Purpose |
| --- | --- |
| `/browser`, `/worker` | Browser storage, tab ownership, log RPC and worker services |
| `/rtc-connections` | What `/browser` loads by itself to serve WebRTC connections. A page that serves the package's files serves this one too |
| `/live-view` | Reactive views (`createLiveView`, `createTopicReader`) and stale picture snapshots (`LiveViewSnapshot`, `PagePictures`) |
| `/log-service` | Host a log service, connect over HTTP or serve an application over a message port |
| `/signing` | ML-DSA-65 and the signed-record codec (`signRecord`, `verifyRecord`, `createSigningIdentity`, `importSigningIdentity`, `exportSigningIdentity`) for a host, CLI or tab that signs or verifies without a session |
| `/canonical` | Canonical CBOR, SHA-256, `principalOf`, and byte/hex helpers without importing the full session |
| `/rules` | What a log's records and registers say (domain privacy, programs, sequence policy, subjects), for a program that reads them itself and opens no session |
| `/shown` | Cross-log shown-row and source-rule verification (`checkShown`, `takeShown`, `installTreeCheck`, `preloadTreeCheck`; see [docs/SHOWN.md](../../docs/SHOWN.md)) |
| `/home-identity` | Re-export of [`@chronolog/home-identity`](../home-identity/README.md) plus `rollBinding` / `RollClient` for the `chronolog/roll` domain program: faceted Home identity, keyless ZK pseudonyms, device delegation matrix, log-signed Membership Roll heads, revocation fan-out, and Sign in with Home |
| `/zk-seat` | Re-export of [`@chronolog/zk-seat`](../zk-seat/README.md): Plonky3 BLAKE3 STARK seat prover and verifier (`proveSeat`, `verifySeatProof`, `loadZkSeat`, `installZkSeatWasm`) |
| `/approval` | Page-side client (`openApproval`, `alsoApproved`, `APPROVAL_PROTOCOL`) for asking the separate-origin approval window to review and sign sensitive changes ([docs/APPROVALS.md](../../docs/APPROVALS.md)) |
| `/approval-window` | Standalone approval-window entrypoint (`serveApprovals`, `readAuthority`, `readMerge`, `checkedRows`, `visible`) |
| `/short-number` | Four-digit ZRTP-style short authentication string exchange (`NumberCommitment`, `NumberAnswer`, `NumberOpening`, `NumberError`) for out-of-band device verification |
| `/passkey` | Ask for or make a passkey, and derive, lock and unlock with it for a named purpose |
| `/entrance` | Join a log, or come back to it with helpers, before a page is open: `LogEntrance`, `RecoveryNumbers`, guardians (`createGuardians`, `openRecoveryShare`, `deriveRecoveryKeyring`). A session loads it when it needs it |
| `/proofs` | A run that somebody hands you: `verifyWasiProcessProof` with `wasiProcessOutput` and `wasiProcessFuel`, and `installProcessProofVerifier` for a Worker |
| `/committee` | A committee member's seat (`joinCommittee`, `createCommitteeEngine`) and the journal of what a key signed (`ProtocolStepJournal`) |
| `/native` | Node devices, built-in SQLite storage, IPC, reducer workers, native protocol engines and the committee engine (`loadCommitteeEngine`) |
| `/kernel` | Sandboxes, derivations, CAS codecs, branch access and control reference collection |
| `/mirror` | CAS mirror handlers and clients, build caches and log service HTTP |
| `/webrtc`, `/webrtc-native` | Browser and Node transports |
| `/link-stream` | A link to another member over a byte stream, such as TCP between two services |
| `/effects` | Bind the closed effects program and deliver verified releases |
| `/testing` | Create log session fixtures with `createLogSessionTest`; connect two sessions in one process with `memoryFrameLanePair` and a `PeerFactLink` on each end |
| `/reducer-worker`, `/reducer-types`, `/reducer-env` | Worker entry, reducer types and ambient module declarations |
| `/workerd-plugin` | Worker bundling |

### Packaged WebAssembly assets (tarball / npm)

When installed from the published `@chronolog/peer-session` package (`pnpm package:session`), the following prebuilt `.wasm` assets are exported for runtimes that inject compiled `WebAssembly.Module` instances (such as Cloudflare Workers) or load bytes without filesystem access:

| Subpath | Asset |
| --- | --- |
| `/sqlite-cas.wasm` | Deterministic SQLite + FTS5 + `sqlite-vec` CAS VFS runtime |
| `/mldsa65.wasm` | FIPS 204 ML-DSA-65 signing and verification module |
| `/rights.wasm` | Who may do what in a log (`installRights`) |
| `/state-tree.wasm`, `/tree-check.wasm` | `@chronolog/state-tree` prover/builder (`installStateTree`) and lightweight proof verifier (`installTreeCheck`) |
| `/engine.wasm` | Raft and Malachite WASI reactor bytes for `createCommitteeEngine` |
| `/wasm-native-checker-metered.wasm` | The pinned verifier of process proofs, for `installProcessProofVerifier` |
| `/zk-seat.wasm` | Plonky3 BLAKE3 STARK seat prover and verifier for `installZkSeatWasm` |
