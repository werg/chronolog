# Chronolog Documentation

## Start here

- [Getting started](GETTING_STARTED.md): install the runtime, run a counter reducer, then the offline seat-reservation demo with two peers, a restart and the admission trace.
- [Building on Chronolog (External DX)](EXTERNAL_DX.md): package catalog (umbrella vs à la carte), `chronolog` CLI, TypeScript reducer types, bringing in npm packages, and testing multi-peer convergence.
- [Pinned interpretation and complete revisions](INTERPRETATION.md): executable composition, named commands, stable effects and protocol acceptance.
- [Chronolog architecture](ARCHITECTURE.md): the full reference behind the main README, with usage examples and the package map.
- [A programmable CRDT from a set of signed operations](https://werg.github.io/chronolog/article.html): a worked SQL example, its ordering guarantees and its replay costs.

## Guides

- [Lifecycle of a write](authored-operation-set.md): what happens to a write on a page log, from authoring to a final outcome, with reactive views and checkpoints.
- [Approvals](APPROVALS.md): what a log changes only when its owner agrees with a passkey, in a window that no page can reach.
- [Log templates](TEMPLATES.md): creating many page logs from one set of programs, and upgrading or freezing their bindings later.
- [Forking](FORKS.md): local and settled forks of a page log, persistent child logs, and what a fork inherits.
- [Going by another log](SHOWN.md): how a write shows rows of another log's state with whose word they are, what a domain keeps of a log it goes by, and rows that count once.
- [Verified observations on page logs](PAGE_OBSERVATIONS.md): sharing a page's result with another page or an outsider, checked by replay of the exact signed facts or by a zero-knowledge proof over them, with the source log's signed consent and no trusted notary.
- [Verified sharing through pinned execution](VERIFIED_SHARING.md): the common execution and evidence architecture behind observations: a source computation is verified by its exact interpretation, programs and requests, by replay or by proof.
- [Peer-to-peer page logs](PAGE_PEERS.md): linking a page log's members directly over WebRTC to carry facts, signed signals and presence, with the service as an untrusted store and fallback relay.
- [Order and finality without a trusted clock](FINALITY.md): authored order, votes of the log's own signers (admins, a committee or an optional notary), bounded backdating and the final cut.
- [Browser storage](browser-storage.md): how a browser profile keeps its data in IndexedDB, shared safely across tabs.
- [Parallel folds](PARALLEL_FOLDS.md): how a domain fold runs independent facts at once with serial results, derived applies, and OS runs executed once.
- [Batch programs](BATCH_PROGRAMS.md): a WebAssembly module that keeps its own state tree and decides a whole batch of facts at once, such as a ledger.
- [Reducer worker](KERNEL_WORKER.md): running reducers off the session thread so a long call doesn't stall sync, storage or queries.

## Reference

- [CRDT contract](CRDT_CONTRACT.md): the formal invariants every replica must uphold, covering ordering, state roots, encryption partitions, reducers, SQLite, key groups, admission, seals and snapshot verification.
- [Datalog formal specification](DATALOG_SPEC.md): normative semantics, canonical CBOR encoding, Biscuit-style syntax, prolly-tree proof keys and multi-evaluator parity contract for `@chronolog/datalog`.
- [Derivations, claims, challenges and sanctions](DERIVATIONS.md): how builds, published sites, snapshots and checkpoints can be recomputed by anyone, and how a wrong result is challenged.
- [Packages and the content store](PACKAGES_AND_DERIVATIONS.md): the content-addressed storage formats, reducer packages and their dependencies, cross-log mounts, content mirrors and the package registry.
- [Lazy replicas](LAZY_REPLICAS.md): a replica pays only for what its user observes or acts on: demand leases, verification policy, cost counters and the audit of eager work.
- [Post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md): the signature and encryption schemes, the threat assessment and the remaining deployment work.
- [The signed entry](ENTRY_FORMAT.md): the one signed form planned for 0.4.0, its hashes, id, seal and vectors. No log uses it yet.
- [Post-quantum signing at scale](PQC_AT_SCALE.md): measured ML-DSA-65 costs, what a page signs, and what keeps signing cheap for pages of tens of members.
- [Performance](PERFORMANCE.md): the sync protocol, the cost of replay, and the benchmark harness. Its measurements predate the post-quantum cutover.
- [Verification architecture](VERIFICATION.md): how Chronolog and its applications are checked, from model checking and property tests to machine-checked proofs.

## Design proposals and work in progress

These describe intended changes. Parts may not be implemented yet; each document states its own status.

- [What one log can believe about another](PROVEN_LOGS.md) (design): one state root per domain, evidence that it is agreed and valid, and one way for pages, reducers, ledgers and Namlu to use another log's answer. It would replace most cross-log mechanisms.
- [Attacks on it, and what reviews found](PROVEN_LOGS_REVIEW.md): each attack with what remains, each mistake with what changed, and the test that keeps it out.
- [Between a log and Namlu's Postgres](LOGS_AND_POSTGRES.md) (design): values, entries and permissions of a private log shown to a database one at a time, hiding who, freshness, using something once without a name, and what a log can take from Postgres.
- [One state tree for every domain](STATE_TREE.md) (design): maps and lists in one binary tree as the state root of ledgers and pages, what it does to checkpoints and large values, and what a page author notices.
- [Sovereign updates](SOVEREIGN_UPDATES.md) (design): Chronolog-as-Git `dev → staging → production` release channel logs, quorum & observation `ExportedViewCut`, selective Prolly inclusion & range proofs, default-`auto` cross-log `track` auto-updating, shared durable public/private `ChannelFollowerPool`, P2P cut gossip/CAS serving, and on-log `wasi-proc-v3` upgrade derivations.
- [WASI process proofs](WASI_PROCESS_PROOFS.md) (in progress): RISC Zero receipts that one `wasi-proc-v3` command run produced its output, with a reference interpreter guest and an ahead-of-time translated jet.
- [Lazy process memory](LAZY_MEMORY.md) (design): how a resumed process can fetch only the memory pages it touches; residency checks, Asyncify, JSPI and recorded working sets compared, with a recommendation.
- [Consensus engines](CONSENSUS_ENGINES.md) (in progress): the Raft and Malachite cores, their drivers, durable step journal and lazily loaded WASI reactor, which certify batches for `settled-sequence` domains.

## Package guides

- [`@chronolog/prolly`](../packages/prolly/src/index.ts): history-independent prolly trees, O(Δ) diffs and `hash-keyed` / `order-keyed` inclusion and absence proofs.
- [`@chronolog/datalog`](../packages/datalog/src/index.ts): Biscuit-style stratifiable Datalog authority, SQL/DBSP + DRed incremental evaluator, and prolly-tree commitment proofs.
- [`@chronolog/kernel`](../packages/kernel/src/index.ts): ML-DSA-65 signed entries, domain folds with atomic `upgrade`, sovereign fuel/gas and intrinsic Negentropy.
- [`@chronolog/derivations`](../packages/derivations/src/index.ts): ML-DSA-65 signed derivation claims, challenges, sanctions and disclosure-scoped clean-fork SQLite-CAS reconstruction.
- [`@chronolog/peer-session`](../packages/peer-session/README.md): the session API (`LogApplicationSession`, `LogSession`, `LogService`), key groups, admission, HTTP sync, browser tab owners, zero-key hosting and content mirrors.
- [`@chronolog/materializer`](../packages/materializer/README.md): the kernel, the JavaScript and WebAssembly sandboxes, fuel and stack limits, derivations and the standard modules.
- [`chronolog-db`](../packages/sqlite-cas/README.md): Merkle-paged SQLite with full-text and vector search, and its deterministic profile.
- [`@chronolog/authority`](../packages/authority/README.md) (internal, not published): signed records, application descriptions, admission evidence and host attestations. A host that only signs or verifies loads `@chronolog/peer-session/signing`.
- [`@chronolog/crypto`](../packages/crypto/README.md): signatures, key encapsulation, envelope encryption and secret sharing.
- [`@chronolog/protocol`](../packages/protocol/README.md): ML-DSA-65 signing, canonical JSON, claims and effect identities.
- [`@chronolog/canonical`](../packages/canonical/README.md): canonical CBOR and domain-separated hashing.
- [`@chronolog/records`](../packages/records/README.md): byte stores, the content-addressed store and framed channels.
- [`@chronolog/transport-webrtc`](../packages/transport-webrtc/README.md): WebRTC data-channel and media transport.
- [`@chronolog/pack`](../packages/pack/README.md): deterministic reducer packing, the determinism linter, npm/JSR ingestion and the registry client.
- [`@chronolog/verify`](../packages/verify/README.md): the shared verification engines used by Chronolog's own test suite.

## Maintainers

- [Playground release and package verification](PLAYGROUND_RELEASE.md): publishing the browser playground and the npm packages.
