# Consensus engines for ApplicationSession

Chronolog's optional consensus driver closes an input boundary in the existing application session. The session's pinned admission program verifies that evidence, and its ordinary production executor computes application state. Neither a native process nor a WASI module supplies a second application executor.

| Component | Pinned dependency or interface | Responsibility |
| --- | --- | --- |
| `src/raft.rs` | TiKV `raft` 0.7.0 | Elections, replication, log matching, commitment, ReadIndex and snapshot transfer through `RawNode`. |
| `src/bft.rs` | Malachite core driver and state machine 0.5.0 | Tendermint votes, rounds, locks, valid values and decisions through the complete upstream driver. |
| `src/step/` | `chronolog-consensus-step/v1` | One synchronous production state machine with explicit host effects and exact acknowledgments. |
| `src/bin/chronolog-{raft,bft}.rs` and `abi/` | Native JSONL and WASI reactor | Two transports for the same step machine. |
| `tests/*_stateright.rs` | Stateright 0.31.0 | Finite exploration of production cores and the actual persistence/acknowledgment machine. |

`Cargo.lock` pins the dependency graph. The repository's [rust-toolchain.toml](../rust-toolchain.toml) pins the compiler and components. [protocol-cargo.mjs](../tools/protocol-cargo.mjs) reads that one pin and invokes rustup explicitly. An on-log engine manifest also binds the allowed native/WASI artifact hashes. A compiler pin alone does not establish reproducible binaries across platforms. The crate forbids unsafe code in its own modules, without claiming that all dependencies do so.

## One session and one authority contract

The public workflow is described in [CONSENSUS_ENGINES.md](../docs/CONSENSUS_ENGINES.md) and [PARTITION_CONSENSUS.md](../docs/PARTITION_CONSENSUS.md):

1. Create a log with an explicit initial consensus contract. Its pinned verifier, committee/configuration, scope and selected engine manifest are authenticated by genesis.
2. Open the normal application session. Attach `attachConsensusDriver(session, options)` with an explicitly loaded engine, signing identity and strictly durable fenced store.
3. Author commands through the same session API. A driver proposes exact input-settlement deltas, validates them through `session.admission`, and supplies ordinary settlement evidence when the engine reaches a decision.
4. Read the resulting final application view through the same session. A settlement certificate proves the selected input boundary; the local executor still needs the required authenticated originals and program dependencies.

Public settlement entries name original operation identities. Whole-log private settlement can name opaque encrypted-envelope receipts, so an input committee need not decrypt application data. A participant may vote on available opaque inputs while its local private application view remains pending. A complete private read requires every selected representation to resolve to an authenticated original or a deterministically invalid non-operation; possessing ciphertext alone does not prove complete computation.

Epoch changes are themselves governed settlement statements. The old authority decides the transition and the successor supplies readiness under its pinned contract. The driver resolves an engine only from the accepted successor configuration; a local callback cannot rewrite that configuration. Retiring a driver never authorizes fresh signatures under its old contract.

The removed stand-alone revision-adoption and certificate facade is not an alternate workflow. `PreparedInterpretation` remains useful for opt-in replay, continuation and witness production. Publishing a candidate makes authenticated bytes available and does not install an application frontier or grant settlement authority.

## Stable and fresh reads

`session.settledReadView()` captures the verified input frontier with the exact final read view. It reports `membership` when the selected interpretation can revise older outcomes. Prefix-stable application meaning additionally requires immutable genesis `executionEnvironment: 'on-log'`, the exact chronological interpretation, complete certified inputs, and whole-log scope for private state.

The on-log environment permanently denies external observation, key-exposure and mount-query reads throughout execution, including nested and caught calls. External interpreter views and proposal context are excluded. An owner with no external evidence today still has only membership stability unless this immutable restriction was selected.

A fresh quorum read is an explicit driver operation. `beginRead()` issues a new challenge; `readView(requirement)` completes only after a Raft ReadIndex barrier or a BFT ordered read barrier, application progress through that barrier, and a qualified prefix-stable captured session view. A stale local leader or a cached old certificate cannot satisfy a new challenge. The caller releases the returned capture when finished. Ordinary local reads do not perform this network coordination.

## Explicit effects and strict durability

The native and WASI engines implement the same [ProtocolStepEngine](../packages/materializer/src/protocol-engine.ts). A step accepts a command or a completion and returns either a result or one explicit effect:

| Effect | Host obligation before completion |
| --- | --- |
| `persist` | Compare the ownership fence and expected journal revision; strictly commit the exact state and dependent intent delta. |
| `authenticate` | Verify the signed original message and its exact sender/body/configuration binding. |
| `validate` | Validate the proposed input settlement through the session's current on-log contract and input-availability rules. |
| `validateCheckpoint` | Authenticate the proposed settlement checkpoint and its source/configuration relationship. |
| `acceptCheckpoint` | Supply its verified evidence through the same session admission path before application progress is acknowledged. |

Every effect has an explicit identifier. Its completion must match the pending request, effect and result kind. The machine cannot resume through a persistence barrier on a stale or fabricated acknowledgment. Missing bytes and unsupported capability suspend work; an event is not silently consumed as an application rejection.

[ProtocolStepController](../packages/materializer/src/protocol-step-controller.ts) handles these asynchronous effects without saving a native/WASM stack. [ProtocolStepJournal](../packages/materializer/src/protocol-step-journal.ts) supplies one fenced durable journal for the session driver. State and unsigned signing/delivery intentions are committed before signatures or dependent outputs are exposed. A lost acknowledgment requires recovery from durable state. Retried delivery keeps the same signed identity; an application cache restore cannot roll back the protocol's signing obligations.

An empty journal is appropriate only for a newly created protocol identity. Missing or stale safety storage is not treated as an empty application log. Callers must provide the storage durability promised by their selected profile; in-memory stores are useful for simulation and do not provide crash durability.

## Optional artifacts and bounds

`createNativeProtocolEngine` loads and hashes an explicitly supplied absolute binary path, qualifies it against the engine manifest, and rechecks the artifact when opening an instance. `createWasiProtocolEngine` owns and verifies the supplied bytes, validates the allowed imports and bounded reactor ABI, and compiles only when explicitly requested. Passive imports of the ordinary session do not load a native process or WASM consensus artifact.

Wire messages are bounded to 16 MiB; artifact qualification is bounded to 128 MiB. The WASI adapter checks linear-memory accesses and a 256 MiB maximum memory boundary. Individual core proposals, checkpoints and unresolved BFT transcripts have their own checked limits. A bounded unresolved height can eventually return backpressure or unsupported capacity during an indefinite partition. These limits are part of the deployed capability, not a claim of unlimited liveness.

Raft and BFT preserve their real upstream state across persistence and recovery. BFT recovery replays retained current-height events through Malachite, reauthenticates original messages and checks deterministic effects. Completed-height compaction preserves a certified anchor and monotonic output identities. Raft snapshot handling preserves the applied-watermark barrier until the corresponding common session evidence has been accepted. Foreign metadata cannot replace local identity fences or rewind signing state.

## Build and verification

Run from the repository root:

```sh
node tools/protocol-cargo.mjs build --locked --manifest-path protocols/Cargo.toml --bins
node tools/protocol-cargo.mjs test --locked --manifest-path protocols/Cargo.toml
node tools/protocol-cargo.mjs fmt --manifest-path protocols/Cargo.toml -- --check
node tools/protocol-cargo.mjs clippy --locked --manifest-path protocols/Cargo.toml --all-targets -- -D warnings
pnpm test:protocols
```

The protocol gate and optional artifact build also qualify the native/WASI adapters. Current results must identify the tested source and actual artifact hashes; historical native results do not qualify a rebuilt WASI module.

| Assurance target | Checked scope | Boundary |
| --- | --- | --- |
| Raft Stateright | Real raft-rs transitions under finite delivery, duplication and crash schedules | A selected finite state space, not every possible network execution. |
| Malachite Stateright | Real driver votes, locks, validation, decisions and recovery under finite schedules | It does not replace cryptographic verification or establish arbitrary Byzantine liveness. |
| Step-machine Stateright | Actual `StepMachine`, committed application input, strict persistence, crash and stale acknowledgment; unsafe ACK-before-disk mutation | The host durability assumption and tested finite schedule remain explicit. |
| Session integration | Actual signed messages, input settlement, application execution, epoch change, recovery and quorum read barriers | Each runtime/platform and storage adapter needs its own artifact qualification. |
| Cross-host verification | Identical canonical result/artifact hashes for selected property/TLA workloads and production application execution | Determinism for those exercised workloads, not a universal equivalence theorem. |

Selected TLA+ and Lean contracts document abstract safety obligations such as coherent fenced publication and private projection. They are not a proof that every TypeScript/Rust path refines those definitions. The obsolete separate protocol-journal and retirement models were removed with their implementation. There is no claim of unbounded end-to-end liveness, complete Byzantine-network exploration, side-channel freedom or automatic validator-fleet provisioning.

## Primary specifications

- [Raft extended paper](https://raft.github.io/raft.pdf).
- [TiKV raft-rs](https://github.com/tikv/raft-rs) and [RawNode durability contract](https://tikv.github.io/doc/raft/raw_node/struct.RawNode.html).
- [CometBFT consensus specification](https://github.com/cometbft/cometbft/blob/main/spec/consensus/consensus.md).
- [Malachite core driver](https://docs.rs/informalsystems-malachitebft-core-driver/0.5.0/).
- [Stateright](https://github.com/stateright/stateright).
