# Chronolog

Chronolog is a **local-first runtime for programmable interpretation and deterministic applications**. A log retains signed facts. A pinned program selects their execution sequence and derives an immutable context; one application executor produces a complete revision. A separate evidence policy determines when that revision may become authoritative.

The default interpretation orders facts by signed timestamp, author and operation ID. Late arrivals trigger deterministic rollback and replay, so ordinary sequential programs converge while devices work offline. Public logs can pin other interpretation programs, including a protocol-selected sequence. Native hosts integrate **raft-rs** for crash-fault agreement and **Malachite** for Tendermint-family Byzantine agreement with the same application executor, durable signing journals and portable certificates.

SQLite transactions, pure WebAssembly and JavaScript applications share this model. Code, original facts, database pages, encrypted data and continuation resources live in one content-addressed graph.

- **Pinned meaning:** interpretation programs, application commands, queries and their input schemas are executable content. SDK discovery reads those descriptions and routes the same named ABI that executes inside the sandbox.
- **Complete computation identity:** exact facts, dependencies, selected commands, immutable context, state, outcomes and effect intentions contribute to a revision. Additional acceptance evidence leaves that revision's identity unchanged.
- **One atomic application owner:** component topics, SQL updates, request receipts and effect intentions commit together. Simulations, historical reads, replay, candidate verification and native protocols use the production kernel.
- **Explicit trust:** local convergence, certified closure, Raft agreement and BFT agreement have distinct evidence requirements. Persisted certificates and ready local continuation state are checked before an atomic frontier adoption.
- **One content-addressed store:** code packages, directory trees, public and encrypted blobs, SQLite pages, key trees, build derivations and attestations share Merkle-DAG transport and untrusted mirrors.
- **Portable application execution:** QuickJS-NG and pure WebAssembly use deterministic resource limits. Private chronological logs preserve public control parity and isolation between key groups.

Start with [pinned interpretation and complete revisions](docs/INTERPRETATION.md) for a runnable custom program and the current capability boundaries.

## Getting started

Use Chronolog as an npm library. With Node.js 22.15 or newer, install the runtime in a project and run the counter example it ships with:

```sh
npm install @chronolog/peer-session
node node_modules/@chronolog/peer-session/examples/reducer.mjs
```

Continue with [Getting started](docs/GETTING_STARTED.md) or [Building on Chronolog (External DX)](docs/EXTERNAL_DX.md) for the `chronolog` CLI, TypeScript reducer types, npm package catalog (umbrella vs à la carte), and testing harness.

**Run a log with no server.** From a checkout, `pnpm peer` creates a public or private log, admits members, and syncs devices directly over Iroh. There is no hosted service to run: a device that stays online serves the log to the others, and peers can find each other from the log ID alone through the BitTorrent mainline DHT.

```sh
pnpm install --frozen-lockfile
pnpm peer init ./alice && pnpm peer init ./bob
pnpm peer create ./alice --member ./bob/member.json   # add --private for a private log
pnpm peer join ./bob ./alice/join.json
pnpm peer serve ./alice                                # prints a ticket; leave it running
pnpm peer sync ./bob <ticket>                          # in a second terminal
pnpm peer read ./bob
```

[Hostless logs](docs/HOSTLESS.md) covers admitting and removing members, key rotation, live follow, DHT discovery and the limits: the tool carries a built-in notes application, and a log is available only while some peer that holds it is online.

## Transactional eventual consistency

**[Try it in your browser](https://werg.github.io/chronolog/)** · [Write a two-peer reducer](https://werg.github.io/chronolog/tutorial.html)

In the browser demo, Alice and Bob both book the last seat while offline, and each sees their own booking succeed. You then deliver each signed request to the other replica by hand. Both replicas end up agreeing on who holds the seat, even though each applied its own request first. Switch the SQL policy, and the request that was rejected puts Bob on the waitlist instead. Change the timestamps in a fresh run, and the winner changes. [How the experiment works](https://werg.github.io/chronolog/article.html)

![The browser demo after both replicas exchanged operations: each lists the requests in its own arrival order, and both agree that Bob holds the seat](docs/images/reservations.png)

To run it from a checkout, use Node.js 22.15+ and pnpm 10.12.4: `pnpm install --frozen-lockfile`, then `pnpm demo` serves the same page locally. `pnpm tsx examples/reservations.mjs --interactive` runs Alice and Bob as separate Node processes. Bob's process exits after his offline write, reopens his SQLite device, and then synchronizes with Alice over Iroh. A receipt inspector shows which signed transaction ended up holding the seat. [Restart and inspect a reservation](docs/GETTING_STARTED.md#restart-and-inspect-a-reservation)

## Design overview

Chronolog separates computation from authority. An exact input cut commits to a set of original facts, named dependencies, a semantic baseline and explicit proposal data. Its pinned interpretation program returns a command sequence and immutable context. The application executor checks admission, runs those commands, and produces state, request outcomes and effect intentions. A revision identifies that complete computation; a decision statement additionally names the governing configuration, protocol position, predecessor and claims.

```mermaid
flowchart TD
    inputs["Exact facts and dependencies"] --> interpretation["Pinned interpretation"]
    interpretation --> execution["Shared application executor"]
    execution --> revision["Complete revision and continuation"]
    revision --> adoption["Atomic accepted frontier"]
    evidence["Verified agreement and execution evidence"] --> adoption
    durable["Durable signing and delivery journal"] --> evidence
```

The default chronological program derives order from signed facts. Every replica with the same admitted input cut computes the same result. A new backdated fact can change an earlier outcome, so a local success remains provisional until the selected policy closes that history. Content-addressed state and incremental checkpoints let a replica rewind and replay the affected suffix.

Classic CRDTs require specially designed commutative operations. A deterministic sequence also supports ordinary transactions: a reducer can check a balance before spending it, and SQLite can check that a seat is free before claiming it. The reservation demo illustrates this default interpretation.

![Alice and Bob each book the seat offline; after exchanging operations, both replicas sort by timestamp, Alice's replica rewinds and replays, and both agree that Bob holds the seat](docs/images/ordering-and-replay.svg)

Applications can instead pin a public interpretation that selects a proposal's command sequence or derives context from committed dependency values. The native Raft and BFT hosts prepare and independently verify those same application computations before signing execution claims. Their protocol journals retain locks, original signatures and ownership fences independently of rewindable application state. [Production protocol models](protocols/README.md) exercise the actual Rust adapters with Stateright; [verification](docs/VERIFICATION.md) describes the bounds and assumptions.

A log's signed genesis pins its initial code and rules. Application bindings, permissions, membership, key groups, seals, branches, build trust, mounts and publications can evolve through signed operations under the log's governance. Seals can make selected rules permanent. The default chronological interpreter also has a native incremental index tied to its exact source identity; custom interpreters execute in the deterministic sandbox.

The surrounding infrastructure can be untrusted. Private application data is encrypted per key group, while public control state is committed separately. A blind host can replay the public control plane without application decryption keys. Mirrors serve content by hash, and deterministic outputs can be recomputed by a receiver. Iroh, WebRTC, WebSocket and HTTP carry the same facts and referenced content.

Logs can fork, import reviewed operations, mount verified snapshots and exchange verified observations. Independent logs provide independent mutable owners; component topics within a log share one atomic application boundary.

---

## Core architecture

Chronolog combines two layers in one repository: the deterministic log runtime (`TopicKernel`, `ApplicationSession`, `$*` control topics, QuickJS-NG + `sqlite-cas.wasm`, Key-Tagged TreeKEM, and `BlindHostControl`) and the modular v3 engine packages (`@chronolog/prolly`, `@chronolog/datalog`, `@chronolog/kernel`, `@chronolog/derivations`, and `LogService`/`LogSession`):

- **`@chronolog/prolly`:** history-independent, content-defined Merkle search trees supporting O(Δ) diffs and selective-disclosure inclusion/absence proofs (`hash-keyed` for zero-plaintext-leakage revocations/capabilities, `order-keyed` for ranges).
- **`@chronolog/datalog` & [Datalog Specification](docs/DATALOG_SPEC.md):** one Biscuit-style stratifiable Datalog authority evaluated with bit-identical parity across the Reference Interpreter, live incremental Semi-Naive + DRed authority views, and the general Rust pure-WASM stratified Datalog engine (`authority-jet.wasm`).
- **`@chronolog/kernel`:** height-stratified settlement clocks with monotonic takeover fences, atomic in-fold `upgrade` commands, deterministic fuel (`UsageVector`, `CostSchedule`, `SovereignFuelMeter`), content-intrinsic Negentropy set reconciliation, and scoped `(logId, label)` CAS handles.
- **`@chronolog/derivations`:** first-class single-signed ML-DSA-65 `SignedFact` claims, challenges, sanctions, built-in session effect pipelines (`app.effects()` / `app.live()`), and disclosure-scoped **clean-fork reconstruction** (`reconstructCleanForkDb`) that rebuilds only permitted live SQLite-CAS tables and FTS indexes with zero leaked deleted bytes or freeblocks.

Run the end-to-end walkthrough with `pnpm exec tsx examples/walkthrough.mjs` and read [Core Architecture](docs/ARCHITECTURE.md#core-architecture).

### Execution model overview

Unless a section says otherwise, the behavior it describes is the default of a standard on-log module, which a log may configure, replace or govern differently. [Chronolog architecture](docs/ARCHITECTURE.md) is the full reference: wire and storage formats, every control topic and API, the standard module table, usage examples and the package map.

### 1. Signed facts and a pinned interpretation

A log is an **unordered set** of standalone signed operations. A root log is identified by the hash of its genesis; a fork extends that identity with a chain of signed fork origins. Ordinary operations carry no causal parent links.

Peers merge their sets by union. Under the default chronological interpretation, replicas that share a genesis and admission inputs derive this total order:

```text
(author timestamp, author public key, operation id)
```

This default does not require an ordering service. A different pinned interpretation can select an explicit proposed sequence; consensus acceptance then requires the corresponding agreement and execution evidence. Replication remains set reconciliation over Iroh, WebRTC, WebSocket or HTTP, with referenced content fetched on demand by hash.

Because every replica executes in the same order, transitions need not commute: a reducer may depend on what came before it. In the reservation example, SQLite checks that the seat is free inside the same transaction that claims it. See the [CRDT contract](docs/CRDT_CONTRACT.md).

### 2. Incremental rollback and replay over one content-addressed store

For an exact interpretation input and plan, convergence follows from deterministic execution:

```text
State  = Map<TopicName, StateValue>
Kernel : (State, Operation) -> State
```

- **Offline authoring:** devices sign and persist operations before any network I/O and materialize them locally at once.
- **Late arrivals under chronological interpretation:** authors choose their own timestamps, so an operation can arrive late yet sort before work a device has already displayed. The replica rewinds to the preceding snapshot and replays only the suffix, and the application can inspect the new outcome. A local success is therefore provisional, and replay costs more the further back a late operation lands ([measured replay costs](docs/PERFORMANCE.md#ordered-sqlite-insertion)).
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

- **Derivations:** any replica can run a pinned derivation (a build, a site publication or a snapshot) and cache its output. A log's `$builders` policy names builders and auditors, a signing threshold, a challenge quorum and sanctions. Replicas fetch signed claims from untrusted HTTP mirrors, check their provenance against that policy and pull the output in one request. Independently reproducing the computation establishes whether the output is correct.
- **Content mirror:** a small WinterCG handler for Cloudflare Workers, Deno, Bun or Node serves public content, derivation claims and published sites. It never exposes private data.
- **Mounts:** a log can pin a signed snapshot of another log (a package registry, a catalog, a team directory) and query it from its reducers.
- **Packages:** package registries are ordinary SQLite logs with full-text search. `@chronolog/pack` bundles TypeScript or JavaScript and npm/JSR dependencies deterministically with esbuild, lints for non-determinism and emits installable packages. See [packages and derivations](docs/PACKAGES_AND_DERIVATIONS.md).

### 5. Forks and reviewed imports

A fork is a new log whose signed origin links it to an exact parent history and that history's replayed state. The fork author may replace application state, reducers, admission, keys and seals, and later parent operations run under the child's rules. Cherry-picks and merges are new operations signed in the destination that carry the original operation as verified provenance. They run under the destination's rules and never impersonate the original author. See [Forking and merging](docs/FORKS.md).

### 6. Verified cross-log sharing

[Observations](docs/SHARING.md) connect independently governed logs. A receiver verifies the computation behind every shared result, by strict replay or through a fixed proof-backed predicate, and what the source discloses stays separate from what the target permits. Shared evidence can later be retracted, together with the permissions and writes that depended on it. The first profiles are bounded and single-hop.

---

## SQLite as a replicated topic

Rollback-and-replay works for any deterministic reducer, so a relational database is just another topic. Here the agreed order matters most: applications use ordinary transactions with constraints rather than conflict-free data types, and the database rejects or adapts the losing transaction as it would on a single server, only later:

- **Merkle-paged SQLite:** stock SQLite with FTS5 full-text and `sqlite-vec` vector search, compiled to WebAssembly over a 4 KiB Merkle-paged store. A commit writes only dirty pages and yields an explicit `cas:sha256-…` resource reference. Rewinding, even across schema changes, restores the referenced root.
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
- **Reactive views:** live views refresh when their topics or SQL tables change, event forwarding preserves logical request/slot/generation identity across signed attempts and issues explicit retractions when reinterpretation removes an intention, and local view stores hold drafts.
- **Signals:** a signed, bounded, ephemeral live channel governed by the admission rules.

---

## Standard modules

Chronolog ships pinned standard reducer modules that a log pins at genesis. They are defaults, not built-ins: once pinned they are ordinary on-log code that each log may configure, replace or upgrade under its own rules. They include the modules behind the control topics described above, SQL with row-level policies, guards, quotas, job queues, voting, schema migration and audit logs, and data structures including CRDT maps, sets and counters, collaborative text, a double-entry ledger, workflows and a file tree. See the [module table](docs/ARCHITECTURE.md#standard-modules).

## Runtime and portability

| Layer | Implementations and responsibility |
| --- | --- |
| Interpretation and application | Exact pinned chronological index or metered custom interpretation; shared QuickJS-NG, SQLite and pure WebAssembly executor. |
| Application storage | Memory, browser IndexedDB, or Node SQLite behind one content-addressed graph. |
| Native agreement | Rust raft-rs and Malachite processes; bounded IPC, authenticated transport, durable safety journals and verified revision adoption. |
| Replication | Iroh, WebRTC, WebSocket, HTTP and untrusted content mirrors. |

The [architecture reference](docs/ARCHITECTURE.md#runtime-architecture-and-portability) documents module and format names. Native agreement hosts require their separately built, hash-pinned Rust engine binaries. The application runtime remains available independently in Node, browsers and edge environments.

The application runtime requires **Node.js >= 22.15** outside the browser and has **no native C/C++ build dependencies**:

- **Node.js:** durable storage on the built-in `node:sqlite`, with one process owning each device directory.
- **Browsers:** each tab's dedicated Worker owns keys, storage and reducer execution over shared multi-tab IndexedDB; the page itself stays light ([browser storage](docs/browser-storage.md)).
- **Edge runtimes such as Cloudflare Workers:** the sandboxes accept pre-compiled WebAssembly modules, and the blind-host kernel and content mirror do not depend on Node.

Replicate with [Iroh](docs/IROH.md), WebRTC, WebSocket, or HTTP. Devices can also sync with no server at all: see [Hostless logs](docs/HOSTLESS.md). The [session API](packages/peer-session/README.md) documents every entry point.

---

## Development

Start with `pnpm verify:changes` to identify coverage required for the current diff. The [verification guide](docs/VERIFICATION.md#verification-commands) covers native tool setup, `pnpm verify:all` and the individual checks.

```sh
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm docs:check
pnpm test:protocols      # real native Raft and BFT process integration
pnpm test:verify-determinism --require-browser
pnpm package:session     # standalone @chronolog/peer-session tarball (zero native builds)
```

## Documentation

- [Getting started](docs/GETTING_STARTED.md): the counter, the reservation demo, restart and inspection, and the admission trace.
- [Hostless logs](docs/HOSTLESS.md): running a public or private log between your own devices over Iroh with no hosted service, including admission and removal, live follow and DHT discovery.
- [Chronolog architecture](docs/ARCHITECTURE.md): the full reference this README summarizes, including [Core Architecture](docs/ARCHITECTURE.md#core-architecture).
- [Datalog formal specification](docs/DATALOG_SPEC.md): normative value universe, Biscuit-style syntax, stratification, prolly-tree proof keys and evaluator parity law for `@chronolog/datalog`.
- [Post-quantum cryptography](docs/POST_QUANTUM_CRYPTOGRAPHY.md): ML-DSA-65, pure ML-KEM-768, and Key-Tagged TreeKEM.
- [Pinned interpretation and complete revisions](docs/INTERPRETATION.md): executable composition, named commands, identity, evidence and capability boundaries.
- [Interpretation and state contract](docs/CRDT_CONTRACT.md): exact inputs, partitioned state roots, reducers, SQLite-CAS, key groups, admission, seals and snapshot verification.
- [Derivations, claims, challenges and sanctions](docs/DERIVATIONS.md) and [packages and derivations](docs/PACKAGES_AND_DERIVATIONS.md).
- [Forking and merging](docs/FORKS.md), [verified cross-log sharing](docs/SHARING.md) and [log templates](docs/TEMPLATES.md).
- [Performance](docs/PERFORMANCE.md), [verification architecture](docs/VERIFICATION.md) and the [documentation index](docs/README.md).

## Ecosystem

- **[Tendriller](https://tendriller.dev):** an application in development built on Chronolog.
- **Linux-on-Chronolog (`chronolog-os`):** a standalone companion project built purely as an external consumer of `@chronolog/*` that runs unmodified upstream Linux 6.6 + Alpine 3.21 (`riscv64`) deterministically over Chronolog's Prolly VFS and 64 KiB `MerklePageFile` CAS — enabling sub-second live machine forking and time-travel rewind (`CRVSNP05`), stock OpenSSH/SFTP/`ssh -L`, Zero-Docker `linux/riscv64` OCI layers, 257-byte browser-to-browser lockstep window sharing, and a zero-secret host boundary.

Chronolog's own code is available under the [MIT license](LICENSE).
