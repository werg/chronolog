# Consensus engine cores

This crate holds the Raft and Malachite cores that produce batches for the `settled-sequence` lane.
Malachite's precommits become a `bft-qc` certificate; Raft's commits are signed by each node and
become a `crash-quorum` certificate ([sovereign domains §3](../docs/SOVEREIGN_DOMAINS.md#3-finality-verifiers)).
`joinCommittee` connects them to a `LogSession`. [Consensus engines](../docs/CONSENSUS_ENGINES.md)
describes their role, the drivers, the journal and lazy loading. This page covers the crate.

| Component | Pinned dependency or interface | Responsibility |
| --- | --- | --- |
| `src/raft.rs` | TiKV `raft` 0.7.0 | Elections, replication, log matching, commitment and snapshot transfer through `RawNode`. No ReadIndex: read-index traffic is refused. |
| `src/bft.rs`, `src/bft_wire.rs` | Malachite core driver and state machine 0.5.0 | Tendermint votes, rounds, locks, valid values and decisions through the complete upstream driver, with exact bounded JSON records. |
| `src/step/` | `chronolog-consensus-step/v1` | One synchronous state machine for both profiles, with explicit host effects and exact acknowledgments. |
| `abi/` | `wasm32-wasip1` reactor | The step machine's only transport: `packages/materializer/wasm/engine.wasm`. |
| `tests/` | Stateright 0.31.0 | Finite exploration of the production cores and of the persistence and acknowledgment machine, plus step ABI tests. |

`Cargo.lock` pins the dependency graph. The repository's [rust-toolchain.toml](../rust-toolchain.toml)
pins the compiler and components, and [protocol-cargo.mjs](../tools/protocol-cargo.mjs) reads that
pin and invokes rustup explicitly. The engine manifest binds the reactor's hash. A compiler pin
alone does not make builds reproducible across platforms. The crate forbids unsafe code in its own
modules; it makes no such claim for its dependencies.

## Explicit effects

A step accepts a command or a completion. It returns a result or one explicit effect:

| Effect | Host obligation before completion |
| --- | --- |
| `persist` | Compare the ownership fence and expected journal revision, then strictly commit the exact state and dependent intent delta. |
| `authenticate` | Verify the signed original message and its exact sender, body and configuration binding. |
| `validate` | Validate the proposed value against the domain's rules and input availability. |
| `validateCheckpoint` | Authenticate the proposed checkpoint and its source and configuration. |
| `acceptCheckpoint` | Accept its verified evidence before application progress is acknowledged. |

Every effect has a number. Its completion must match the pending request, effect and result kind.
The machine cannot pass a persistence barrier on a stale or fabricated acknowledgment, and any error
fences the instance until a fresh one recovers from the journal. Missing bytes and an unsupported
capability suspend work. An event is never silently consumed as a rejection.

[ProtocolStepController](../packages/materializer/src/protocol-step-controller.ts) handles these
asynchronous effects without saving a WebAssembly stack.
[ProtocolStepJournal](../packages/materializer/src/protocol-step-journal.ts) is the fenced durable
journal: state and unsigned signing and delivery intents are committed before signatures or
dependent outputs are exposed. A lost acknowledgment requires recovery from durable state, and a
retried delivery keeps the same signed identity. An empty journal is valid only for a new protocol
identity. Missing or stale safety storage is never treated as an empty log. In-memory stores are for
simulation and give no crash durability.

## Bounds

Wire messages are bounded to 16 MiB and artifact qualification to 128 MiB. The WASI adapter checks
every linear-memory access against a 256 MiB maximum. Proposals, checkpoints and unresolved BFT
transcripts have their own checked limits. During an indefinite partition, an unresolved height can
return backpressure or unsupported capacity. These limits belong to the deployed capability; the
crate claims no unlimited liveness.

Raft and BFT keep their real upstream state across persistence and recovery. BFT recovery replays
the retained current-height events through Malachite, reauthenticates the original messages and
checks deterministic effects. Completed-height compaction keeps a certified anchor and monotonic
output identities. Raft snapshot handling keeps the applied-watermark barrier until the
checkpoint's evidence is accepted. Membership and epoch are fixed per instance; an epoch handoff
constructs another instance. Foreign metadata cannot replace local identity fences or rewind
signing state.

## Build and verification

Run from the repository root:

```sh
node tools/protocol-cargo.mjs test --locked --manifest-path protocols/Cargo.toml
node tools/protocol-cargo.mjs fmt --manifest-path protocols/Cargo.toml --all -- --check
node tools/protocol-cargo.mjs clippy --locked --manifest-path protocols/Cargo.toml --all-targets -- -D warnings
node tools/build-protocol-wasm.mjs
```

`pnpm test:protocols` runs the first command. The last one rebuilds `engine.wasm`, both manifests
and `protocol-artifacts.generated.ts`; commit them with the source that produced them.

| Test file | Checked scope | Boundary |
| --- | --- | --- |
| `raft_stateright.rs` | Real raft-rs transitions under finite delivery, duplication and crash schedules (1,241 unique states through depth 7) | A finite state space, not every network execution. |
| `bft_stateright.rs` | Real Malachite votes, locks, validation, decisions and recovery under finite schedules (37,460 states through depth 7), plus equivocation, withholding, invalid signatures and unavailable candidates | It does not replace cryptographic verification or establish Byzantine liveness. |
| `step_stateright.rs` | The actual `StepMachine` for both profiles: committed input, strict persistence, crash and stale acknowledgment, with an unsafe ACK-before-disk mutation that must be refuted | The host durability assumption and the finite schedule stay explicit. |
| `bft_committee_scale.rs` | Transcript budgets for large committees that run many rounds in one height | Selected committee sizes. |
| `bft_wire.rs` | The Malachite profile through the step ABI: exact records, persistence barriers, lost acknowledgments, four cores agreeing under duplicate delivery and cold replay, checkpoint install | Authentication is a fixture; real ML-DSA envelopes are checked in `@chronolog/verify`. |
| `raft_checkpoints.rs` | raft-rs state transfer after certified compaction | The host boundary only. |
| `step_abi.rs` | Both profiles through the step ABI: prepared effects, stale acknowledgments, commits, Malachite decisions, and the refused read-index paths | Single-node and fixture scenarios. |

These models check the stated bounded properties. They are not a proof that every Rust path is
correct, and they claim no unbounded liveness, complete Byzantine-network exploration or freedom
from side channels.

## Primary specifications

- [Raft extended paper](https://raft.github.io/raft.pdf).
- [TiKV raft-rs](https://github.com/tikv/raft-rs) and [RawNode durability contract](https://tikv.github.io/doc/raft/raw_node/struct.RawNode.html).
- [CometBFT consensus specification](https://github.com/cometbft/cometbft/blob/main/spec/consensus/consensus.md).
- [Malachite core driver](https://docs.rs/informalsystems-malachitebft-core-driver/0.5.0/).
- [Stateright](https://github.com/stateright/stateright).
