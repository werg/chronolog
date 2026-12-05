# Consensus cores and durable host adapters

Chronolog uses established consensus implementations for protocol transitions. Application interpretation and execution remain in the common TypeScript/QuickJS runtime. A consensus acknowledgment supplies no execution claim.

| Component | Pinned dependency | Responsibility |
| --- | --- | --- |
| `src/raft.rs` | TiKV `raft` 0.7.0 | Fixed-epoch elections, replication, log matching, commitment and certified snapshot transfer through `RawNode`. |
| `src/bft.rs` | Informal Systems Malachite core driver and state machine 0.5.0 | Tendermint votes, rounds, locks, valid values and decisions through the complete `Driver`. |
| `src/bft_wire.rs` | This crate | Bounded concrete context, exact message/value types and durable transcript encoding. |
| `src/bin/chronolog-{raft,bft}.rs` | This crate | Native JSONL processes with explicit persistence, authentication and checkpoint callbacks. |
| `tests/*_stateright.rs` | Stateright 0.31.0 | Finite exploration of those same production adapters. |

`Cargo.lock` pins the dependency graph. The repository's [rust-toolchain.toml](../rust-toolchain.toml) pins the compiler and required components. [protocol-cargo.mjs](../tools/protocol-cargo.mjs) reads that one compiler pin and explicitly invokes rustup; a system Cargo installation cannot silently select another compiler. Native runtime configuration additionally binds the actual engine artifact hash. A compiler pin alone does not assert identical binaries across operating systems or build environments.

This crate forbids unsafe code in its own modules. It does not claim that every dependency is free of unsafe code.

## Shared interpretation and authority boundary

The semantic formats are defined in [interpretation.ts](../packages/protocol/src/interpretation.ts): exact `InterpretationInput`, ordered `ExecutionPlan`, computation `TopicRevision`, and claim-specific `DecisionStatement`. The portable verifier checks ML-DSA-65 signatures against reader-owned trust anchors, with separate agreement, interpretation and execution coverage.

[ProtocolInterpretationHost](../packages/materializer/src/protocol-interpretation-host.ts) supplies one publication, replay, attestation and adoption pipeline to [NativeRaftReplica](../packages/materializer/src/native-raft.ts) and [NativeBftReplica](../packages/materializer/src/native-bft.ts). Both invoke the real `PreparedInterpretation`/TopicKernel path. The native processes contain no application executor, signing keys, network or filesystem.

Raft entries and BFT values bind the exact published proposal, revision and predecessor. BFT values additionally carry the canonical protocol-value commitment. A committed Raft entry emits an execution request. A BFT proposal calls the receiver-owned common executor before voting; an unavailable proposal suspends without consuming the event. BFT execution evidence is persisted with the actual non-nil precommit intent, before either transport or portable evidence is signed.

The fixed BFT profile requires distinct equal-weight validators and `n = 3f + 1`. Both adapters reject in-place membership changes. A different epoch requires the explicit authenticated handoff protocol.

[ProtocolSafetyJournal](../packages/materializer/src/protocol-host.ts) and [ProtocolRuntimeJournal](../packages/materializer/src/protocol-runtime-journal.ts) atomically persist safety state and exact unsigned intents, enforce owner fences, and retain immutable signed obligations. Accepted positions may retire active slots into archives under a monotonic signing fence. Loading an application checkpoint cannot restore an older signing slot. Missing safety storage is an identity recovery failure and is never replaced with an empty journal.

The Rust persistence traits enforce the same order. `MemoryRaftJournal` and `MemoryBftJournal` are simulation stores; production adapters provide atomic strict durability and exclusive identity fencing. Previously authorized immutable messages may be delivered repeatedly, with the same identity.

## Build and verification

Run from the repository root:

```sh
node tools/protocol-cargo.mjs build --locked --manifest-path protocols/Cargo.toml --bins
node tools/protocol-cargo.mjs test --locked --manifest-path protocols/Cargo.toml
node tools/protocol-cargo.mjs fmt --manifest-path protocols/Cargo.toml -- --check
node tools/protocol-cargo.mjs clippy --locked --manifest-path protocols/Cargo.toml --all-targets -- -D warnings
pnpm test:protocols
```

The final command also runs the TypeScript integration gate with the rebuilt native artifacts. Start the resulting binaries at `protocols/target/debug/chronolog-raft` and `protocols/target/debug/chronolog-bft`.

## Native wire and strict persistence

Each input is a JSON object on one line, bounded to 16 MiB. Requests carry `{id, method, params}`; responses carry the same `id` and either `result` or `error`. A parent serializes requests and handles callbacks before submitting another request.

A durability callback has this shape:

```json
{"id":5,"persist":{"format":"chronolog-raft-persistence/v1","expectedRevision":7,"next":{"revision":8}}}
```

The actual `next` contains the complete durable record. BFT uses `chronolog-bft-persistence/v1`. The parent compares both journal revision and ownership fence, atomically commits the state and exact dependent intents with strict durability, then replies:

```json
{"id":5,"persisted":{"revision":8,"ok":true}}
```

No dependent result appears before this acknowledgment. A lost, false or mismatched acknowledgment requires recovery. Restart may rediscover a commit whose acknowledgment was lost; publication repeats the existing intent identity.

Serialized validity flags are never accepted as evidence. Callbacks return process-local verification results; recovery rechecks the original bytes.

## Raft execution, compaction and catch-up

Initialize one fixed-epoch instance per process:

```json
{"id":1,"method":"recover","params":{"node":1,"members":[1,2,3],"durable":{"revision":0,"hard_state":[],"snapshot":[],"entries":[],"applied":0,"outbound_sequence":0,"outbox":[]}}}
```

An empty record is appropriate only for a new protocol identity. A restart supplies its existing committed record.

| Method | Parameters | Behavior |
| --- | --- | --- |
| `campaign` | Empty object | Starts an election. |
| `tick` | `electionTimeoutTicks` in `[10,20)` | Applies explicit bounded election jitter. |
| `receive` | `bytes`, `authenticatedSender` | Checks sender, recipient and fixed membership before a native transition. |
| `propose` | `value`, at most 1 MiB | Proposes an exact input. |
| `persist` | Empty object | Persists both Ready phases; returns `outbound`, `execute` and nullable `executeSnapshot`. Repeats outstanding application execution requests safely. |
| `executed` | `index` | Durably advances execution without skipping an earlier application entry. |
| `acknowledge` | `sequence` | Retires a delivered outbound record without reusing its sequence. |
| `checkpoint` | `index`, `anchor` bytes | Verifies a portable accepted checkpoint, atomically retains it and the log suffix, then compacts old entries. |
| `snapshotExecuted` | `index` | Accepts a durably received checkpoint through the common runtime before advancing native application progress. |
| `state` | Empty object | Returns durable state, readiness, leadership, term and committed index. |

`RaftHost::persist_ready` implements both phases of the upstream Ready/LightReady contract. Entries, hard state, snapshot and outbound intents are durable before dependent effects are returned. The custom `CheckpointStorage` serves only explicit certified snapshots. It does not use MemStorage's synthesized snapshot at the committed index, because Chronolog executes applications asynchronously.

Checkpoint anchor bytes contain the canonical `chronolog-protocol-checkpoint/v1` value and full portable certificate. The native anchor budget is 1 MiB. Before receiving a snapshot, the process invokes `validateCheckpoint:{index,term,anchor}`; the parent replies through `validatedCheckpoint`. Missing or unsupported inputs leave the event unconsumed.

After snapshot bytes are durable, `executeSnapshot` requests application installation while `durable.applied` remains unchanged. `snapshotExecuted` invokes `acceptCheckpoint` and requires an `acceptedCheckpoint` result. Only successful atomic application adoption permits the separate strict applied-watermark commit. Other consensus mutations remain blocked during this interval.

Recovery revalidates the portable checkpoint and repeats idempotent application acceptance. If a prior process persisted the snapshot but not its accepted watermark, recovery finishes that transaction before constructing RawNode: upstream Raft assumes a stored snapshot's base is applied. Snapshot metadata cannot change the fixed committee. New application entries continue from the retained suffix after acceptance.

The host binds the signed transport envelope to the configured sender, recipient, epoch and engine. The IPC bridge is a trusted host endpoint, not an independent network authentication service.

## BFT recovery, compaction and certified checkpoints

BFT uses an exact canonical value `{id,proposal,revision,predecessor}`, where the parent recomputes `id`. Proposals and votes carry explicit height, round and sender. The authentication callback receives the original signed envelope and exact body, and must verify their equality and committee identity. Self-delivery crosses this same signed receive boundary.

The normal native methods are `recover`, `start`, `propose`, `receive`, `timeout`, `advance` and `state`. Success returns `ready` or `applied` with state and stable effect sequence numbers. Missing bytes, unsupported profiles, invalid input and deferred traffic have distinct nonfatal result discriminants. Persistence and integrity failures require recovery.

The active-height transcript records consumed events and their exact deterministic effects. Recovery replays it through the complete upstream driver and requires an exact effects match, reconstructing locks, valid values, decisions and timers together. Original proposal values are revalidated and original signed envelopes reauthenticated. Stale or unscheduled timers are rejected.

After an accepted decision, `advance` compacts the completed transcript into an anchor containing the original signed proposal and exactly `2f + 1` distinct matching precommits. Recovery verifies that proof before starting the next height. Journal revisions and effect sequences remain globally monotonic; the shared host retains outstanding signing and delivery obligations independently.

State transfer adds three methods:

| Method | Parameters | Behavior |
| --- | --- | --- |
| `checkpoint` | Empty object | Exports the current or most recently completed original quorum anchor. |
| `install` | `anchor`, `checkpoint` bytes | Verifies original quorum messages and portable application evidence, persists the next-height safety state using local counters, then accepts the application checkpoint before exposing effects. |
| `resumeCheckpoint` | Empty object | Retries application acceptance after a durable installation was suspended. |

The retained anchor has a mandatory nullable `checkpoint` field. Local compaction uses null; an imported anchor retains the complete portable bytes. Recovery repeats `validateCheckpoint` and `acceptCheckpoint` over those bytes. The parent verifies the portable checkpoint before ordinary value validation, allowing a qualified same-epoch jump across absent intermediate local heights.

Original proof messages may name another committee recipient only under the explicit `authenticate.scope = "checkpoint"` callback. Ordinary receive authentication requires the exact local recipient. Import never copies a foreign node's journal counter, effect sequence or local signing state. It cannot rewind the active height or contradict an already decided value. No next-height effects leave the installation path before both strict native persistence and accepted application installation succeed.

## Resource bounds and retry behavior

BFT retains at most 4,096 consumed events and 65,536 effects for the unresolved height, within a 12 MiB durable transcript. Completed-height compaction prevents those limits from becoming lifetime counters. Repeated semantic proposals or votes authenticate again but consume no extra transcript capacity; conflicting messages in the same slot reject as equivocation.

Authenticated traffic beyond the current round plus 16 returns `deferred` without consuming the event. The sender retains retry responsibility. Near-round quorum evidence still drives the actual upstream catch-up transition. Parent ingress similarly bounds unconsumed transport hints and returns deferred rather than falsely acknowledging consumption. Retiring old transport hints does not remove a native lock, validated value or signed obligation.

An indefinitely unresolved height can still exhaust its configured bound. Such a result is explicit backpressure or unsupported capacity; this implementation does not claim indefinite partition liveness. Checkpoint evidence must fit the native 1 MiB anchor capacity, even when a larger committee could otherwise satisfy the abstract verifier.

## Verification scope

The bounded Stateright configurations exercise:

| Model | Scope | Observed state space | Properties |
| --- | --- | --- | --- |
| Raft | Three replicas, one proposal, one crash, one duplicate, six scheduled events after election and proposal | 1,241 unique states, reported depth 7 | Committed prefixes agree; publication has its exact durable intent. |
| Malachite | One full driver with four validators, up to five distinct vote deliveries and recovery, including a conflicting signed-vote alternative | 37,460 unique states, reported depth 7 | Only a validated candidate is decided; recovery preserves locks and decisions; a genuine decision is reachable. |

Additional Rust tests exercise actual elections and replication, leader replacement, deterministic timer input, rejected execution gaps, duplicate traffic, persistence failure, exact callback acknowledgments, actual four-process BFT agreement, and more than 4,096 cumulative events across over 800 completed heights. A 4,200-message far-future flood leaves transcript capacity unchanged while ordinary agreement and quorum-driven catch-up remain usable.

Checkpoint tests drive a genuinely lagging Raft follower through native MsgSnapshot after eight compacted application entries, then execute a further entry. They cover committee corruption, blocked application progress before acceptance, lost persistence acknowledgments, BFT foreign-recipient quorum proofs, unavailable private bytes, suspended installation and cold recovery from original evidence.

Rust authentication fixtures represent verified sender identities; they do not prove cryptography. Separate TypeScript integration tests use actual ML-DSA-65 signatures, physical SQLite durability, both native engines, published candidate replay and portable certificate adoption through the common executor. The TypeScript safety journal also has bounded TLA+ and mutation tests.

These are finite safety checks and concrete integration tests. They are not an unbounded liveness proof, a complete Byzantine-network exploration, a side-channel audit or cross-platform engine qualification. Automatic validator-fleet provisioning and browser/WASI engine artifacts remain separate work.

## Primary specifications

- [Raft extended paper](https://raft.github.io/raft.pdf).
- [TiKV raft-rs](https://github.com/tikv/raft-rs) and [RawNode durability contract](https://tikv.github.io/doc/raft/raw_node/struct.RawNode.html).
- [CometBFT consensus specification](https://github.com/cometbft/cometbft/blob/main/spec/consensus/consensus.md).
- [Malachite core driver](https://docs.rs/informalsystems-malachitebft-core-driver/0.5.0/).
- [Stateright](https://github.com/stateright/stateright).
