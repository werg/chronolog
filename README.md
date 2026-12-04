# Chronolog

Chronolog is a **local-first, freely programmable, deterministic CRDT runtime** for JS/WebAssembly. It generalizes [Martin Kleppmann](https://martin.kleppmann.com/)'s [undo-do-redo over a timestamp-ordered operation log](https://martin.kleppmann.com/papers/move-op.pdf) to **arbitrary sequential computation**: operations are ordered by timestamp and state is a fold over that ordered sequence -- late arriving operations cause a roll-back to their time-stamp and re-application of all subsequent operations. In this way, any deterministic program converges, not just a purpose-built CRDT.

From a computational perspective, Chronolog is a bit like Ethereum in that it is programmable, distributed and holds data -- *but* it is consensus-agnostic and compatible with eventual consistency (certainly not a blockchain and no built-in double-spend protection).

You **can** run a real relational and transactional database on Chronolog! Any deterministic state transition function (a SQLite database with full transactions, a pure WebAssembly kernel, a shared git history) can be turned into a strongly eventually consistent, end-to-end encrypted, offline-capable replicated system.

- **Freely programmable and self-bootstrapping:** a log's very first operation contains its program. There is no separate configuration: the application code, who may join and what they may do, how encryption keys are handled and which other logs it depends on all live in the log itself, and change through signed operations like any other data. The log's own rules decide how and who may make those changes, **including how to change the rules**.
- **One Merkle-DAG content-addressed store (CAS):** code packages, directory trees, public and encrypted blobs, SQLite database pages, TreeKEM key trees, build derivations and attestations share one hash space, one-round-trip subgraph pulls and untrusted HTTP mirrors.
- **Deterministic execution across JS and WebAssembly:** reducers run in QuickJS-NG with scoped package resolution, per-package capability attenuation and one deterministic fuel budget, or as pure WebAssembly.
- **Pluggable history admission:** applications choose which history a replica accepts as closed, and on what evidence: open local-first growth, signed frontiers, quorums, challenges, Merkle anchors or pinned checkpoints.
- **Challengeable derivations:** larger computational results (like code builds or state checkpoints) can be signed, cached and shared. Dishonest contributors can be sanctioned. See [Derivations, claims, challenges and sanctions](docs/DERIVATIONS.md).

## Getting started

Use Chronolog as an npm library. With Node.js 22.15 or newer, install the runtime in a project and run the counter example it ships with:

```sh
npm install @chronolog/peer-session
node node_modules/@chronolog/peer-session/examples/reducer.mjs
```

Continue with [Getting started](docs/GETTING_STARTED.md).

## Transactional eventual consistency

**[Try it in your browser](https://werg.github.io/chronolog/)** · [Write a two-peer reducer](https://werg.github.io/chronolog/tutorial.html)

In the browser demo, Alice and Bob both book the last seat while offline, and each sees their own booking succeed. You then deliver each signed request to the other replica by hand. Both replicas end up agreeing on who holds the seat, even though each applied its own request first. Switch the SQL policy, and the request that was rejected puts Bob on the waitlist instead. Change the timestamps in a fresh run, and the winner changes. [How the experiment works](https://werg.github.io/chronolog/article.html)

![The browser demo after both replicas exchanged operations: each lists the requests in its own arrival order, and both agree that Bob holds the seat](docs/images/reservations.png)

To run it from a checkout, use Node.js 22.15+ and pnpm 10.12.4: `pnpm install --frozen-lockfile`, then `pnpm demo` serves the same page locally. `pnpm tsx examples/reservations.mjs --interactive` runs Alice and Bob as separate Node processes. Bob's process exits after his offline write, reopens his SQLite device, and then synchronizes with Alice over Iroh. A receipt inspector shows which signed transaction ended up holding the seat. [Restart and inspect a reservation](docs/GETTING_STARTED.md#restart-and-inspect-a-reservation)

## Design overview

Every replica runs the same deterministic program over the same set of signed operations, in the same order, and therefore computes the same state. Replicas reconcile their operation sets directly with one another, and the order is derived from the operations themselves (author timestamp, author key, operation id) rather than assigned by a server or by delivery. **If new, but backdated information comes in, every replica rolls back and re-applies history deterministically**.

Classic CRDTs make operations commute, which constrains applications to data types designed for it. With an agreed order, any deterministic transition converges, including ones that are not commutative: a reducer can check a balance before spending it, and a SQLite transaction can check that a seat is free before claiming it. Convergence comes from replay, not from a merge function.

The trade-off is that order is settled late. A replica applies its own operations immediately, and an operation that arrives later with an earlier timestamp causes it to rewind and replay the suffix. Local results are therefore provisional (unless you plug in consensus or finality systems). Content-addressed state makes the rewind cheap, and the replay is observable, so applications can surface changed outcomes instead of diverging.

![Alice and Bob each book the seat offline; after exchanging operations, both replicas sort by timestamp, Alice's replica rewinds and replays, and both agree that Bob holds the seat](docs/images/ordering-and-replay.svg)

Since execution is deterministic everywhere, the program itself is part of the log. Reducer code, permissions, membership, encryption keys and the rules for changing them are state, updated by signed operations and replayed like any other. An upgrade applies from an exact point in history on every replica, and a rule can be sealed permanently. A new replica needs only the genesis and the operations to reconstruct both the data and the rules.

Most of the functionality described below is therefore defined **on-log** (the equivalent of on-chain), not built into the runtime. Admission and membership, key-group management, seals policy, branch registration, build trust, mounts, publications, the SQL reducer and the data structures are standard modules that a log pins at genesis like any other code. Each log can use them as shipped, configure them, replace them with its own modules, or upgrade them later under whatever governance its own on-log rules allow. The runtime itself is a small fixed core: signature verification, the canonical order, deterministic sandboxes with fuel metering, the content-addressed store, envelope encryption and partition isolation, and enforcement of the hooks and seals that a log's rules declare.

```mermaid
flowchart TB
    ops(["Signed operations"])
    subgraph core ["Fixed runtime core"]
        kernel["Signature checks<br/>Canonical order<br/>Sandboxes and fuel<br/>Content-addressed store<br/>Envelope encryption<br/>Partition isolation<br/>Hook and seal enforcement"]
    end
    subgraph onlog ["On-log: pinned in each log, replaceable under its rules"]
        std["Standard modules<br/>admission, key groups,<br/>seals, branches,<br/>builders, mounts,<br/>publications, SQL,<br/>data structures"]
        app["Application reducers<br/>topics, SQL schemas,<br/>WASM modules"]
    end
    gov(["Governance operations<br/>under the log's own rules"])
    ops --> kernel
    kernel -- "executes" --> onlog
    gov -. "configure, replace, upgrade" .-> onlog
```

Because the rules travel with the log, the surrounding infrastructure can be untrusted. Application data is encrypted per key group, while control state stays public and is committed separately, so a host without decryption keys can still replay the control plane, decide which operations to accept and route, and compute the same public roots as every member. Mirrors serve content by hash, and deterministic outputs such as builds and snapshots can be recomputed by anyone. Transport is interchangeable: Iroh or WebRTC between peers, a relay, or plain HTTP.

Which operations count is a policy, not a fixed property. By default the set grows as peers reconnect, and a late operation can still change outcomes. Where that is unacceptable, as with payments, a log can close its history behind a signed frontier, a quorum, a challenge window or an external anchor such as a blockchain, while Chronolog still executes the operations deterministically. Logs can also fork, merge selected operations back, mount verified snapshots of one another and share verified results, so larger systems can be composed from many logs with independent rules.

---

## Core architecture

Unless a section says otherwise, the behavior it describes is the default of a standard on-log module, which a log may configure, replace or govern differently. [Chronolog architecture](docs/ARCHITECTURE.md) is the full reference: wire and storage formats, every control topic and API, the standard module table, usage examples and the package map.

### 1. A flat, timestamp-ordered operation set

A log is an **unordered set** of standalone signed operations. A root log is identified by the hash of its genesis; a branch extends that identity with a chain of signed branch origins. Ordinary operations carry no causal parent links.

Peers merge their sets by union. Replicas that share a genesis and admission inputs sort the operations they hold into the same total order:

```text
(author timestamp, author public key, operation id)
```

No peer, relay, host or validator assigns order. Replication is set reconciliation over Iroh, WebRTC, WebSocket or HTTP, with referenced content fetched on demand by hash.

Because every replica executes in the same order, transitions need not commute: a reducer may depend on what came before it. In the reservation example, SQLite checks that the seat is free inside the same transaction that claims it. See the [CRDT contract](docs/CRDT_CONTRACT.md).

### 2. Incremental rollback and replay over one content-addressed store

Convergence is a property of deterministic reduction, not of bespoke merge algorithms:

```text
State  = Map<TopicName, StateValue>
Kernel : (State, Operation) -> State
```

- **Offline authoring:** devices sign and persist operations before any network I/O and materialize them locally at once.
- **Late arrivals:** authors choose their own timestamps, so an operation can arrive late yet sort before work a device has already displayed. The replica rewinds to the preceding snapshot and replays only the suffix, and the application can inspect the new outcome. A local success is therefore provisional, and replay costs more the further back a late operation lands ([measured replay costs](docs/PERFORMANCE.md#ordered-sqlite-insertion)).
- **Incremental state roots:** a topic's hash is recomputed only when the topic changes. Topic hashes roll up into one root per partition (a public partition plus one per key group) and then into the log's state root. A blind host and every full replica therefore agree on the public partition, whatever else they can decrypt.
- **One object model:** code packages, directory trees, public and encrypted blobs, SQLite pages, key trees, build derivations and signed claims are all nodes of one Merkle DAG, addressed by hash.

### 3. Programmable kernel, sandboxed code

The code that interprets operations is itself content in the log, so replicas agree on which version of the rules applied to which operation. The sandbox ensures that code produces the same result everywhere.

State is a map of named **topics**. The `$reducers` control topic binds each topic to a hash-pinned ES module or package and, on private logs, to a key group.

- **Packages and capabilities:** reducers run in QuickJS-NG. Each package resolves its own dependencies, so two packages can use incompatible versions of one library, and each gets only the host modules (crypto, content store, SQLite, WASM) it declares.
- **A deterministic sandbox:** inputs are deep-frozen, and clocks, randomness and locale APIs are removed. A reducer can read other topics, check the author's permissions and reject an operation.
- **One fuel budget:** a limit fixed in the signed genesis meters JavaScript, nested queries, WASM and SQLite alike. Together with a deterministic stack limit, this makes a runaway reducer fail at the same point on every replica.
- **Pure WebAssembly:** each module is instrumented once with fuel metering, a call-depth limit, NaN canonicalization and a memory cap; non-deterministic features such as SIMD and threads are rejected. Modules run from JavaScript or directly as topic reducers.
- **Evolving or frozen rules:** reducers can be upgraded by administrators or attested governance at exact points in history, and an upgrade unwinds cleanly on replay. A log can also freeze its rules permanently at genesis. Many logs of one kind can share a [reducer template](docs/TEMPLATES.md).

### 4. Derivations, mirrors, mounts and packages

Deterministic execution has a useful side effect: any computed output can be checked by computing it again. Chronolog applies that to builds, published sites and snapshots, so expensive results can travel through untrusted infrastructure, and to other logs, so one log can depend on another without trusting whoever relays it.

- **Derivations:** any replica can run a pinned derivation (a build, a site publication or a snapshot) and cache its output. A log's `$builders` policy names builders and auditors, a signing threshold, a challenge quorum and sanctions. Replicas fetch signed claims from untrusted HTTP mirrors, check them against that policy and pull the output in one request.
- **Content mirror:** a small WinterCG handler for Cloudflare Workers, Deno, Bun or Node serves public content, derivation claims and published sites. It never exposes private data.
- **Mounts:** a log can pin a signed snapshot of another log (a package registry, a catalog, a team directory) and query it from its reducers.
- **Packages:** package registries are ordinary SQLite logs with full-text search. `@chronolog/pack` bundles TypeScript or JavaScript and npm/JSR dependencies deterministically with esbuild, lints for non-determinism and emits installable packages. See [packages and derivations](docs/PACKAGES_AND_DERIVATIONS.md).

### 5. Forks, branches and reviewed imports

A branch is a new log whose signed origin links it to an exact parent history and that history's replayed state. The branch author may replace application state, reducers, admission, keys and seals, and later parent operations run under the child's rules. Cherry-picks and merges are new operations signed in the destination that carry the original operation as verified provenance. They run under the destination's rules and never impersonate the original author. See [Branching and merging](docs/BRANCHING.md).

### 6. Verified cross-log sharing

[Observations](docs/SHARING.md) connect independently governed logs. A receiver verifies the computation behind every shared result, by strict replay or through a fixed proof-backed predicate, and what the source discloses stays separate from what the target permits. Shared evidence can later be retracted, together with the permissions and writes that depended on it. The first profiles are bounded and single-hop.

---

## SQLite as a replicated topic

Rollback-and-replay works for any deterministic reducer, so a relational database is just another topic. Here the agreed order matters most: applications use ordinary transactions with constraints rather than conflict-free data types, and the database rejects or adapts the losing transaction as it would on a single server, only later:

- **Merkle-paged SQLite:** stock SQLite with FTS5 full-text and `sqlite-vec` vector search, compiled to WebAssembly over a 4 KiB Merkle-paged store. A commit writes only dirty pages and yields a 32-byte root, so rewinding, even across schema changes, is a pointer swap.
- **Deterministic SQL:** random functions are disabled, and "now" is the operation's signed timestamp. SQL can read the current author, operation and time, check permissions and query other topics. Its work counts against the reducer's fuel budget.
- **Guarded optimistic concurrency:** a transaction can carry read-only preconditions and postconditions, and an operation can require that other operations were accepted or that a topic is unchanged. Any write can be dry-run first. A helper turns exactly the reads a write performed into signed preconditions, so unrelated UI reads cause no phantom conflicts. A transfer that must neither act on a stale balance nor overdraw:

```json
{
  "preconditions": [
    {
      "sql": "SELECT units >= ? AND units = ? FROM bins WHERE id = ?",
      "params": [2, 10, "source"],
      "code": "balance_changed"
    }
  ],
  "statements": [
    { "sql": "UPDATE bins SET units = units - ? WHERE id = ?", "params": [2, "source"] },
    { "sql": "UPDATE bins SET units = units + ? WHERE id = ?", "params": [2, "destination"] },
    { "sql": "INSERT INTO transfers (id, from_bin, to_bin, units, by_actor) VALUES (?, ?, ?, ?, actor())", "params": ["tx-42", "source", "destination", 2] }
  ],
  "postconditions": [
    { "sql": "SELECT NOT EXISTS (SELECT 1 FROM bins WHERE units < 0)", "code": "negative_balance" }
  ]
}
```

- **Row-level write policies:** tables can carry write policies, enforced by validated triggers that may consult the author, permissions and read-only subqueries. Rows can be sealed to selected recipients or to a private key group, and users can own the tables they create.

---

## Admission, seals, encryption and blind hosting

### Admission

Without a server to decide who may write, every replica must reach the same authorization decision independently. The decision is therefore made by code in the log, evaluated against the state at each operation's position in the order. A permission revoked at one point in history applies to everything that sorts after it, on every replica.

One state-defined control topic, `$admission`, holds membership, roles, invites, guardians, per-topic access and the history schedule. Its code decides, for every operation, whether the author may target this log and write the topics it touches. It fails closed, and topic reducers can only tighten its decision. It can also check cross-topic invariants after a write, and it decides which history to admit on what evidence. The admission module and its configuration are themselves log state, governed by the log's own rules. Presets cover host-attested membership with guardian recovery (the default), open public logs with blocking and vouching, and multisig governance without a host. Custom rules can be layered on any of them.

The **history schedule** is a list of time-scoped policies. Open admission is the default; other policies close history behind a signed frontier, a threshold or member quorum, an optimistic challenge window, a Merkle anchor or a pinned checkpoint. Admission never assigns order, and a missing checkpoint never blocks local authoring. Transport and admission are independent choices: a blockchain integration could supply agreement on an available, closed history while Chronolog executes it. The [admission trace](docs/GETTING_STARTED.md#compare-history-admission) delivers the same late reservation under open and signed-frontier admission and checks the expected state and history roots for each.

### Seals

`$seals` is a ratchet the kernel checks before every commit. It can pin a topic's reducer forever, or mark parts of a topic's state frozen or append-only: for example, the history schedule can be frozen while membership stays editable. Seals can never be removed or weakened. On private logs, seals over application data are themselves encrypted, so the host never sees them.

### Key groups

Without a server holding keys, encryption has to be managed by the members themselves, and a membership change has to decide who can read what comes next. Every key a log distributes belongs to a **key group** with its own policy and numbered epochs. Adding a reader hands them a lockbox; removing one rotates to a new epoch they cannot open.

- **Opaque to the host:** apart from the log's default key, groups have opaque ids, so a host learns neither their names nor which topics they protect.
- **Flat or tree distribution:** flat groups give each reader a lockbox; tree groups use Key-Tagged TreeKEM for O(log N) rotation ([sub-linear group rotation](docs/SUBLINEAR_GROUP_ROTATION.md)). Each rotation links back to the previous epoch's key, so a member needs only the current lockbox to derive older keys.
- **Member policies:** a group states its intended readers by person and role. Reconciling grants keys to missing members and rotates out the ones the policy dropped, and removing a reader rotates every group that reader could read.
- **Per-group policy:** a minimum cipher suite, padding, author hiding, rotation on removal and a per-epoch operation cap.
- **Private groups:** their existence and membership stay inside encrypted data. They protect individual rows, with constant-time adds and forward-secret removals.
- **Isolation:** the kernel lets an encrypted operation write only its own group's topics and read only the control topics plus its own group.

### Cryptography

- **Post-quantum throughout:** each device holds an ML-DSA-65 signing key and an ML-KEM-768 key. Every lockbox and live secure channel uses RFC 9180 HPKE with ML-KEM-768, and one strict ML-DSA-65 verifier checks every signature, including inside reducers and signals.
- **Envelopes:** each operation is encrypted with AES-256-GCM under a key derived from its group's epoch key, with the group bound into the authenticated data.
- **Metadata hiding:** payloads can be padded to power-of-two sizes, and an author can be hidden behind a mailbox tag that the host can still verify.
- **Reconnect rewrapping:** an offline peer re-encrypts its original signed bytes under the newest epoch, keeping its operation id, timestamp and signature.

See [Post-quantum cryptography](docs/POST_QUANTUM_CRYPTOGRAPHY.md) for the threat assessment, fixed schemes, verification, and deployment work.

### Blind hosting

On a private log, control topics change only through public operations, and application topics change only through encrypted ones. An untrusted server holding no decryption keys can therefore replay the control plane and derive exactly the same membership, key metadata, admission schedule, public roots and reachable public content as every full replica.

```mermaid
flowchart LR
    host["Blind host<br/>holds no keys"]
    alice["Member of group A"]
    bob["Member of groups A and B"]
    subgraph log ["One private log"]
        direction TB
        pub["Public partition<br/>control topics: code, admission, keys, seals"]
        ga["Key group A<br/>encrypted topics"]
        gb["Key group B<br/>encrypted topics"]
    end
    host --> pub
    alice --> pub & ga
    bob --> pub & ga & gb
```

Each partition has its own root, and every party holding a partition computes the same root for it: the host and both members agree on the public partition, and both members agree on group A.

### Snapshots, views and signals

- **Snapshots:** a replica can boot from a snapshot, but the snapshot stays a candidate until the original operations reproduce its state. Until then it cannot serve verified reads or grant permissions. See the [CRDT contract](docs/CRDT_CONTRACT.md).
- **Reactive views:** live views refresh when their topics or SQL tables change, event forwarding issues explicit retractions when a late operation rewinds history, and local view stores hold drafts.
- **Signals:** a signed, bounded, ephemeral live channel governed by the admission rules.

---

## Standard modules

Chronolog ships audited reducer modules that a log pins at genesis. They are defaults, not built-ins: once pinned they are ordinary on-log code that each log may configure, replace or upgrade under its own rules. They include the modules behind the control topics described above, SQL with row-level policies, guards, quotas, job queues, voting, schema migration and audit logs, and data structures including CRDT maps, sets and counters, collaborative text, a double-entry ledger, workflows and a file tree. See the [module table](docs/ARCHITECTURE.md#standard-modules).

## Runtime and portability

```text
Signed operations, in canonical order (timestamp, author, operation id)
        │
        ▼
  Kernel: admission checks, seals, per-key-group partitions and state roots
        ├──► JavaScript sandbox (QuickJS-NG, fuel-metered)
        │        └── host modules: SQL, SQLite, WebAssembly, crypto, content store, mounted logs
        └──► Pure WebAssembly sandbox
        │
        ▼
  Content-addressed store (code, files, blobs, encrypted blobs, key trees, builds, SQLite pages)
        ├──► Storage: memory, browser IndexedDB or Node's built-in SQLite
        ├──► Peer sync over Iroh, WebRTC or WebSocket
        ├──► HTTP sync
        └──► Untrusted HTTP content mirrors
```

The [architecture reference](docs/ARCHITECTURE.md#runtime-architecture-and-portability) has the same diagram with module and format names.

Chronolog requires **Node.js >= 22.15** outside the browser and has **no native C/C++ build dependencies**:

- **Node.js:** durable storage on the built-in `node:sqlite`, with one process owning each device directory.
- **Browsers:** each tab's dedicated Worker owns keys, storage and reducer execution over shared multi-tab IndexedDB; the page itself stays light ([browser storage](docs/browser-storage.md)).
- **Edge runtimes such as Cloudflare Workers:** the sandboxes accept pre-compiled WebAssembly modules, and the blind-host kernel and content mirror do not depend on Node.

Replicate with [Iroh](docs/IROH.md), WebRTC, WebSocket, or HTTP. The [session API](packages/peer-session/README.md) documents every entry point.

---

## Development

```sh
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm docs:check
pnpm package:session     # standalone @chronolog/peer-session tarball (zero native builds)
```

## Documentation

- [Getting started](docs/GETTING_STARTED.md): the counter, the reservation demo, restart and inspection, and the admission trace.
- [Chronolog architecture](docs/ARCHITECTURE.md): the full reference this README summarizes.
- [Chronolog CRDT contract](docs/CRDT_CONTRACT.md): formal invariants for ordering, partitioned state roots, reducers, SQLite-CAS, key groups, admission, seals and snapshot trust.
- [Derivations, claims, challenges and sanctions](docs/DERIVATIONS.md) and [packages and derivations](docs/PACKAGES_AND_DERIVATIONS.md).
- [Branching and merging](docs/BRANCHING.md), [verified cross-log sharing](docs/SHARING.md) and [log templates](docs/TEMPLATES.md).
- [Performance](docs/PERFORMANCE.md), [verification architecture](docs/VERIFICATION.md) and the [documentation index](docs/README.md).

[Tendriller](https://tendriller.dev), an application in development, is built on Chronolog. Chronolog's own code is available under the [MIT license](LICENSE).
