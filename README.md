# Chronolog

Chronolog turns ordinary application logic into shared state that many devices can edit, offline and without a central server.

Every write is a signed operation in a log. Peers replicate the log and run the same deterministic code (a **reducer**) over the operations in the same order: signed author time first, operation ID second. Because every replica computes the same result from the same operations, plain sequential logic converges like a CRDT. A reducer can be a SQL transaction that checks a seat is free before claiming it, or code that checks a balance before spending it. You do not have to redesign your data as commutative types.

- **Peer-to-peer:** devices sign and store their writes locally, then sync directly over WebRTC or through an HTTP service. A service is an untrusted store and relay: the order comes from the authors' signatures, and private data stays encrypted.
- **Offline first:** a device applies its own writes at once. When an earlier operation arrives late, the replica rewinds to the preceding snapshot and replays only the affected suffix.
- **Fast cold reads:** a new reader starts from a signed checkpoint of the state and folds only the operations after it. Full replay from the start is opt-in.
- **Verifiable history:** the code, operations and state live in one content-addressed graph. Anyone with the operations (and the keys, for private data) can recompute a result and check it, and results can be shared between logs with that check (or a proof) attached.

**[Try it in your browser](https://www.gabrielpickard.com/chronolog/)** · [Write a two-peer reducer](https://www.gabrielpickard.com/chronolog/tutorial.html) · [Getting started](docs/GETTING_STARTED.md) · [Documentation index](docs/README.md)

## Quick start

Install the runtime with Node.js 24.5 or newer and run the counter example it ships with. It prints `Counter: 3`.

```sh
npm install @chronolog/peer-session
node node_modules/@chronolog/peer-session/examples/reducer.mjs
```

The same example, written out: create a log, bind a reducer to a topic, write to it and read the result.

```js
import { createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session'

// A reducer: (state, operation) -> state. It runs in a deterministic sandbox on every replica.
const counter = `export default {
  reduce(total, tx) { return { ok: true, state: total + tx.payload } },
  query(total) { return total },
}`

const host = new LogService()          // an in-memory service; in production, any untrusted host
const identity = createLogIdentity()   // this device's signing and encryption keys
const genesis = await createLog(host, {
  creator: identity,
})
const app = await LogApplicationSession.open({ host, genesis, identity, store: new MemoryBytesStore() })

// The reducer's code is itself content in the log, addressed by its hash.
const module = 'cas:sha256-' + await app.cas.put(new TextEncoder().encode(counter), [], 'public')
await app.bindTopic({ topic: 'counter', module, initialState: 0 })

const op = await app.submit({ updates: [{ topic: 'counter', input: 3 }] })
console.log((await op.materialized()).outcome)  // 'accepted'
console.log(await app.query('counter', null))   // 3
await app.close()
```

`op.materialized()` is the local result, which a late, earlier operation can still revise. `op.finalized()` resolves once the log's [finality](docs/FINALITY.md) signers have settled that part of history. Wait for it only before an irreversible external action.

Next steps:

- [Getting started](docs/GETTING_STARTED.md): the counter, the reservation demo, restarts and the admission trace.
- [Building on Chronolog](docs/EXTERNAL_DX.md): the `chronolog` CLI (`npx --package @chronolog/pack chronolog init my-app --template counter`), TypeScript reducer types, npm dependencies and multi-peer tests.
- [Session API](packages/peer-session/README.md): reads, writes, waits, named commands and queries.
- [Drafts](docs/DRAFTS.md): what somebody types, seen by the others before it is written.

## The reservation demo

In the [browser demo](https://www.gabrielpickard.com/chronolog/), Alice and Bob both book the last seat while offline, and each sees their own booking succeed. You then deliver each signed request to the other replica by hand. Both replicas end up agreeing on who holds the seat, even though each applied its own request first. Switch the SQL policy, and the rejected request puts Bob on the waitlist instead. Change the timestamps in a fresh run, and the winner changes. [How the experiment works](https://www.gabrielpickard.com/chronolog/article.html)

![The browser demo after both replicas exchanged operations: each lists the requests in its own arrival order, and both agree that Bob holds the seat](docs/images/reservations.png)

To run it from a checkout, use Node.js 24.5+ and pnpm 10.12.4: `pnpm install --frozen-lockfile`, then `pnpm demo`.

## How it works

![Alice and Bob each book the seat offline; after exchanging operations, both replicas sort by timestamp, Alice's replica rewinds and replays, and both agree that Bob holds the seat](docs/images/ordering-and-replay.svg)

**Signed operations, one order.** A log is a set of signed operations. Peers merge their sets by union and sort them by signed author time, then operation ID. Replicas with the same operations derive the same order, and therefore the same state. Authors choose their own timestamps, so a local success stays provisional until the log's [finality](docs/FINALITY.md) signers anchor that part of history. No trusted clock or server is required.

**Rollback and replay.** State is content-addressed and checkpointed incrementally. A late operation makes the replica rewind to the preceding snapshot and replay only the suffix. Replay costs more the further back an operation lands ([measured costs](docs/PERFORMANCE.md#ordered-sqlite-insertion)).

**Code in the log.** A log groups named **topics** into **domains**, and each topic is bound to a reducer whose code is stored in the log. Replicas therefore agree on which version of the rules applied to which operation. Reducers run in QuickJS-NG or as pure WebAssembly, with clocks, randomness and locale APIs removed, inputs frozen, and a deterministic fuel and stack limit, so a runaway reducer fails at the same point everywhere. Bindings can be upgraded at exact points in history ([log templates](docs/TEMPLATES.md)) or sealed permanently. A log can also pin its own [interpretation program](docs/INTERPRETATION.md) to choose how operations are sequenced.

**SQLite as a topic.** Stock SQLite (with FTS5 full-text and `sqlite-vec` vector search), compiled to WebAssembly over a Merkle-paged store, is just another reducer. "Now" is the operation's signed timestamp and random functions are disabled. A transaction can carry preconditions and postconditions, so it neither acts on stale data nor breaks an invariant; a losing transaction is rejected as it would be on a single server, only later:

```json
{
  "preconditions": [
    { "sql": "SELECT units >= ? AND units = ? FROM bins WHERE id = ?", "params": [2, 10, "source"], "code": "balance_changed" }
  ],
  "statements": [
    { "sql": "UPDATE bins SET units = units - ? WHERE id = ?", "params": [2, "source"] },
    { "sql": "UPDATE bins SET units = units + ? WHERE id = ?", "params": [2, "destination"] }
  ],
  "postconditions": [
    { "sql": "SELECT NOT EXISTS (SELECT 1 FROM bins WHERE units < 0)", "code": "negative_balance" }
  ]
}
```

Tables can carry row-level write policies, and rows can be sealed to selected readers.

**Permissions without a server.** Membership, powers and bindings are authority facts in the log, judged by one [authority model](docs/AUTHORITY_MODEL.md) at each operation's position in the order. A permission revoked at one point applies to everything after it, on every replica.

**Encryption and blind hosting.** Private data is encrypted per **key group**: removing a reader starts a new key that they never get. Public control state is committed separately, so a host without keys can still store, sync and check it. All signatures and key exchange are post-quantum: ML-DSA-65 and ML-KEM-768 ([details](docs/POST_QUANTUM_CRYPTOGRAPHY.md)).

**Checkpoints.** An owner or admin device publishes signed checkpoints of each domain as operations settle. A new reader checks the signature and the state root, then folds only the tail. Set `checkpoints: { trust: 'none' }` to replay from the start instead.

**Verifiable results.** Because execution is deterministic, any output can be checked by computing it again. [Derivations](docs/DERIVATIONS.md) (builds, published sites, snapshots) travel through untrusted mirrors, and what members claim of them in a log can be challenged. One log can [show](docs/SHOWN.md) another a row of its state, with a short proof that its signers signed it. Logs can also [fork](docs/FORKS.md) and mount snapshots of other logs.

**Consensus engines.** Rust raft-rs and Malachite (Tendermint-family BFT) cores order domains whose order a committee agrees on, beside domains in authored order in the same log ([consensus engines](docs/CONSENSUS_ENGINES.md)).

[Chronolog architecture](docs/ARCHITECTURE.md) is the full reference: formats, APIs, the [standard modules](docs/ARCHITECTURE.md#standard-modules) and [runtime portability](docs/ARCHITECTURE.md#runtime-architecture-and-portability). The [CRDT contract](docs/CRDT_CONTRACT.md) states the invariants every replica upholds.

## Runtimes

The runtime needs **Node.js 24.5 or newer** outside the browser and has no native C/C++ build dependencies.

- **Node.js:** durable storage on the built-in `node:sqlite`.
- **Browsers:** a dedicated Worker per tab owns keys, storage and reducer execution over shared IndexedDB ([browser storage](docs/browser-storage.md)).
- **Edge runtimes such as Cloudflare Workers:** the blind-host service and content mirror run without Node.

## Packages

Most applications need only `@chronolog/peer-session`. The other packages are its building blocks.

| Package | What it provides |
| --- | --- |
| [`@chronolog/peer-session`](packages/peer-session/README.md) | The session API (`LogApplicationSession`, `LogSession`, `LogService`), sync, key groups, admission, browser and Node devices, content mirrors |
| [`@chronolog/pack`](packages/pack/README.md) | The `chronolog` CLI, deterministic reducer bundling, a determinism linter, npm/JSR ingestion |
| [`@chronolog/materializer`](packages/materializer/README.md) | The kernel's sandboxes (QuickJS-NG, WebAssembly), fuel and stack limits, standard modules |
| [`@chronolog/ui`](packages/ui/README.md) | Apps written and proved in Lean, with Material UI and Radix UI, and a Guard beside the key ([what it is for](docs/PROVABLE_APPS.md)) |
| [`chronolog-db`](packages/sqlite-cas/README.md) | Merkle-paged SQLite with full-text and vector search |
| [`@chronolog/kernel`](packages/kernel/src/index.ts) | Signed entries, settlement clocks, fuel metering, Negentropy set reconciliation |
| [`@chronolog/prolly`](packages/prolly/src/index.ts) | Prolly trees with diffs and inclusion/absence proofs |
| [`@chronolog/state-tree`](packages/state-tree/README.md) | Binary Merkle state tree (`tree.wasm`), single-place proofs, seats, `shown` and authority trees (not on npm; exported via `@chronolog/peer-session/shown`) |
| [`@chronolog/home-identity`](packages/home-identity/README.md) | Faceted Home identity, keyless ZK pseudonyms, device delegation matrix, `MembershipRoll`, and Sign in with Home (exported via `@chronolog/peer-session/home-identity`) |
| [`@chronolog/zk-seat`](packages/zk-seat/README.md) | Plonky3 BLAKE3 STARK seat prover and verifier over `zk-seat.wasm` (exported via `@chronolog/peer-session/zk-seat`) |
| [`@chronolog/he`](packages/he/README.md) | Computing on encrypted data: sealed entries, threshold keys, a keyholder's duties ([how](docs/HOMOMORPHIC.md)) |
| [`@chronolog/relay`](packages/relay/README.md) | Hides the network address of whoever asks: Oblivious HTTP with ML-KEM-768, chains of relays, Tor |
| [`@chronolog/derivations`](packages/derivations/src/index.ts) | Derivation claims, challenges and clean-fork reconstruction |
| [`@chronolog/crypto`](packages/crypto/README.md) | ML-DSA-65 signatures, ML-KEM-768, envelope encryption |
| [`@chronolog/protocol`](packages/protocol/README.md) | ML-DSA-65 signing, canonical JSON, claims, effect identities |
| [`@chronolog/records`](packages/records/README.md) | Byte stores, the content-addressed store, framed channels |
| [`@chronolog/canonical`](packages/canonical/README.md) | Canonical CBOR and domain-separated hashing (not on npm) |
| [`@chronolog/transport-webrtc`](packages/transport-webrtc/README.md) | WebRTC data-channel and media transport (not on npm) |
| [`@chronolog/verify`](packages/verify/README.md) | Verification engines used by Chronolog's own tests (not on npm) |

`@chronolog/authority` is internal and unpublished.

## Built on Chronolog

- **[Chronolog OS](https://github.com/werg/chronolog-os):** a rewindable UNIX-like OS in the browser whose processes are reducers. Share a running computer, rewind it, or fork a waiting process.
- **[Tendriller](https://tendriller.dev/)** ([source](https://github.com/werg/tendriller)): hosts pages, connects people and agents, and lets you build your own apps. Every page runs on its own Chronolog log.

## Development

From a checkout, with Node.js 24.5+ and pnpm 10.12.4:

```sh
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test && pnpm build
pnpm exec tsx examples/walkthrough.ts   # end-to-end walkthrough
pnpm test:protocols                      # Rust Raft and Malachite cores and Stateright models
pnpm package:session                     # standalone @chronolog/peer-session tarball
```

The [verification guide](docs/VERIFICATION.md#verification-commands) covers native tool setup, `pnpm verify:all` and each check. Contributors and coding agents should read [AGENTS.md](AGENTS.md) first.

## License

Chronolog's own code is available under the [MIT license](LICENSE).
