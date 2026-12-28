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
- [Apps with proofs](PROVABLE_APPS.md): an app in Lean that a log takes only with its proof, and a page where a command goes out only if its owner's words stood where somebody acted.
- [Log templates](TEMPLATES.md): creating many page logs from one set of programs, and upgrading or freezing their bindings later.
- [Forking](FORKS.md): local and settled forks of a page log, persistent child logs, and what a fork inherits.
- [Going by another log](SHOWN.md): people from a team's log, a payment that counts elsewhere, and a page that follows a release line, with an example of each; then the exact form.
- [Private states](PRIVATE_STATE.md): a topic that holds only commitments and still changes by its rules: hidden balances, and transfers that nobody can follow.
- [Hidden programs](HIDDEN_CODE.md): a log keeps its program to itself and still shows that it is bound, since when it is the same, and what it can reach.
- [Peer-to-peer page logs](PAGE_PEERS.md): linking a page log's members directly over WebRTC to carry facts, signed signals and presence, with the service as an untrusted store and fallback relay.
- [Order and finality without a trusted clock](FINALITY.md): authored order, votes of the log's own signers (admins, a committee or an optional notary), bounded backdating and the final cut.
- [Browser storage](browser-storage.md): how a browser profile keeps its data in IndexedDB, shared safely across tabs.
- [Parallel folds](PARALLEL_FOLDS.md): how a domain fold runs independent facts at once with serial results, derived applies, and OS runs executed once.
- [The topic tree](TOPIC_TREE.md): rights that flow down names, topics that bring their own reducer in their own branch, and where this goes.
- [Live topics](LIVE_TOPICS.md): a topic's reducer runs tick by tick on unsigned inputs over direct links, with one signed command for each stretch.
- [Batch programs](BATCH_PROGRAMS.md): a WebAssembly module that keeps its own state tree and decides a whole batch of facts at once, such as a ledger.
- [Reducer worker](KERNEL_WORKER.md): running reducers off the session thread so a long call doesn't stall sync, storage or queries.

## Authority, domains and identity

- [One authority model](AUTHORITY_MODEL.md): principals, capabilities, roles, grants, dominance, handles and the one module that says who may do what (`can`, `capsOf`, `holdersOf`), including authority-gated cross-log `source` assertions.
- [Sovereign domains](SOVEREIGN_DOMAINS.md): per-domain ordering, finality, privacy and jetted evaluation declared in the log's authority domain.
- [Cross-domain and cross-log communication](CROSS_DOMAIN.md): shared-genesis multi-domain logs vs. separate logs, read-only cross-domain `query()`, state-tree `exports`, sibling `shown`, `outbox` auto-delivery, and ZK `shown` proofs.
- [Independent owners](OWNER_SPACES.md): how logs separate authenticated application owners and how domains partition topics, privacy labels and finality lanes inside one log.
- [What comes next in a topic](WHAT_COMES_NEXT.md): the signer voting rules for per-topic histories (`topic-histories.ts`, `place-histories.ts`, `place-voter.ts`), their models and tests.

## WASI processes, threads and continuations

- [Deterministic WASI processes](WASI_PROCESSES.md): running WASI Preview 1 programs (`wasi-proc-v3`) deterministically inside reducers and standalone derivations, resident jobs, checkpoints and clocks.
- [Threads](THREADS.md): deterministic `wasm32-wasip1-threads` execution across one-shot runs, long-running jobs, dynamically loaded libraries and proofs.
- [Dynamic linking in WASI processes](WASI_DYNAMIC_LINKING.md): `dlopen`, `dlsym`, `dlclose`, `dylink.0` side modules (`.so`) and `dl_param_counts` for interpreters like CPython.
- [Chronolog Wasm execution rules (`chronolog-wasm-rules/v3`)](WASM_RULES.md): normative admission, fixed-width 128-bit SIMD, fuel accounting, call-depth cap, NaN canonicalization and proof-journal binding.
- [Faster programs](FASTER_PROGRAMS.md): how Chronolog compiles and runs Wasm faster across workers, registers, loops and noted checkpoints.
- [Faster starts](FASTER_STARTS.md) (proposal): where the time goes while a large program starts, and four changes: save memory less often, keep emitted modules, move runtime work off the running thread, copy bytes once.
- [Pausing, metering and page checks in one pass](OWN_PAUSING.md): the single-pass compiler (`wasm-pausing.ts`) for pausable programs, side libraries and `fork`.
- [HTTP in the process tree](PROC_HTTP.md): how programs reach the world outside through the device of the account that runs them (`/dev/http`, `chronolog_proc.await_http`).
- [Programs whose calls nest deeply](WASM_DEEP_CALLS.md): build-time `compileDeepCalls` transformation for compilers and proof checkers needing deeper stacks than `WASM_MAX_CALL_DEPTH`.
- [Load once, start from there (`WASM_IMAGES`)](WASM_IMAGES.md): self-imaging Wasm modules (`guests/self-image`) that pre-load libraries once as ordinary `wasi-cas-v1` derivations.
- [Verified finite computation prefixes](CONTINUATION_CHAINS.md): `ContinuationChain` bounded replay and independent verification over `DerivationTable`.
- [Portable Wasm continuation experiments](WASM_CONTINUATIONS.md): experimental automatic suspension inside guest control flow and Linux userspace boundaries.
- [Shared work accounting for continuation experiments](WASM_SHARED_WORK.md): separating hard transition caps from soft pause allowances in multi-instance Wasm machines.
- [Reentrant native scheduling work](NATIVE_INTERRUPT_WORK.md): interrupt-safe accounting across kernel → user → kernel continuation boundaries.

## Proofs and verification

- [Proofs by design](PROOFS_BY_DESIGN.md): state shapes that make BLAKE3 and zero-knowledge proofs cheap — seats, cohorts, audiences, anonymous passes and lost-device recovery.
- [Verification architecture](VERIFICATION.md): how Chronolog and its applications are checked, from model checking and property tests to machine-checked proofs.

## Reference

- [CRDT contract](CRDT_CONTRACT.md): the formal invariants every replica must uphold, covering ordering, state roots, encryption partitions, reducers, SQLite, key groups, admission, seals and snapshot verification.
- [The rule language](DATALOG_SPEC.md): what a program of `@chronolog/datalog` can say, which are refused, and how the engine keeps it up.
- [Derived tables](DERIVED_TABLES.md): a design with a prototype, tables that a topic derives by rules for reducers to look things up in.
- [Derivations, claims, challenges and sanctions](DERIVATIONS.md): how builds, published sites, snapshots and checkpoints can be recomputed by anyone, and how a wrong result is challenged.
- [Packages and the content store](PACKAGES_AND_DERIVATIONS.md): the content-addressed storage formats, reducer packages and their dependencies, cross-log mounts, content mirrors and the package registry.
- [Lazy replicas](LAZY_REPLICAS.md): a replica pays only for what its user observes or acts on: demand leases, verification policy, cost counters and the audit of eager work.
- [Post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md): the signature and encryption schemes, the threat assessment and the remaining deployment work.
- [The signed entry](ENTRY_FORMAT.md): the one signed form of everything in a log, its hashes, id, seal and vectors.
- [Post-quantum signing at scale](PQC_AT_SCALE.md): measured ML-DSA-65 costs, what a page signs, and what keeps signing cheap for pages of tens of members.
- [Performance](PERFORMANCE.md): the sync protocol, the cost of replay, and the benchmark harness. Its measurements predate the post-quantum cutover.

## Design proposals and work in progress

These describe intended changes. Parts may not be implemented yet; each document states its own status.

- [What one log can believe about another](PROVEN_LOGS.md) (partly built): the reasons behind the state tree and [going by another log](SHOWN.md), and what is still open, such as evidence that a state follows by the log's rules.
- [Attacks on it, and what reviews found](PROVEN_LOGS_REVIEW.md): each attack with what remains, each mistake with what changed, and the test that keeps it out.
- [Between a log and Namlu's Postgres](LOGS_AND_POSTGRES.md) (design): values, entries and permissions of a private log shown to a database one at a time, hiding who, freshness, using something once without a name, and what a log can take from Postgres.
- [One state tree for every domain](STATE_TREE.md): maps and lists in one binary tree as the state root of ledgers and pages, what it does to checkpoints and large values, and what a page author notices.
- [Releases on a log](SOVEREIGN_UPDATES.md): a project's source, builds, checks and releases on a log of its own, which others are shown a release of.
- [WASI process proofs](WASI_PROCESS_PROOFS.md): what a run is as a statement, certificates, hidden runs, and how a device takes a proof for a derivation.
- [One statement about a run](RUN_STATEMENT.md) (begun): what there is to say about a run, one name for it, and by what one goes.
- [Proofs of WebAssembly as WebAssembly](WASM_NATIVE_PROOFS.md): Chronolog's proof system: instructions proved as they are, and what a reviewer needs. It has had no outside review yet.
- [Wasm-native proofs of runs with files and several programs](WASM_NATIVE_PROCESSES.md): the reference's own system as a trusted module in the same proof, and how started and forked programs will get theirs.
- [Wasm-native proofs: what comes next](WASM_NATIVE_NEXT.md): the plan for provable programs in the sandbox, long runs, large libraries and one version of the passes.
- [Lazy process memory](LAZY_MEMORY.md) (design): how a resumed process can fetch only the memory pages it touches; residency checks, Asyncify, JSPI and recorded working sets compared, with a recommendation.
- [Consensus engines](CONSENSUS_ENGINES.md) (in progress): the Raft and Malachite cores, their drivers, durable step journal and lazily loaded WASI reactor, which certify batches for `settled-sequence` domains.

## Package guides

- [`@chronolog/prolly`](../packages/prolly/src/index.ts): history-independent prolly trees, O(Δ) diffs and `hash-keyed` / `order-keyed` inclusion and absence proofs.
- [`@chronolog/state-tree`](../packages/state-tree/README.md): binary Merkle state tree (`tree.wasm` / `tree-check.wasm`), seat and right proofs, cross-log `shown` verification and `StateParts`.
- [`@chronolog/home-identity`](../packages/home-identity/README.md): Design S faceted identity, keyless ZK pseudonyms, device delegation matrix, `MembershipRoll` and Sign in with Home.
- [`@chronolog/zk-seat`](../packages/zk-seat/README.md): Plonky3 BLAKE3 STARK seat prover and verifier (`zk-seat.wasm`).
- [`@chronolog/datalog`](../packages/datalog/src/index.ts): a rule language for derived tables, and its incremental engine.
- [`@chronolog/kernel`](../packages/kernel/src/index.ts): ML-DSA-65 signed entries, domain folds with atomic `upgrade`, sovereign fuel/gas and intrinsic Negentropy.
- [`@chronolog/derivations`](../packages/derivations/src/index.ts): derivation claims, challenges, sanctions and disclosure-scoped clean-fork SQLite-CAS reconstruction.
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
