# Input settlement and stable execution

Chronolog has one application execution path. `ApplicationSession` authenticates original facts,
feeds the log's on-log admission rule, and executes the eligible history through `TopicKernel`.
Consensus is an optional provider of input-settlement evidence. It does not execute another copy
of the application, replace original signatures, or certify an application state root.

An ordinary log has no consensus contract. Its chronological input index, suffix folding, local
queries and eventual replication continue without a consensus engine or signing journal.

## The on-log contract

The optional authenticated genesis field `$admission.consensus` contains:

```ts
interface ConsensusContract {
  format: 'chronolog-consensus-contract/v1'
  epoch: number
  partition: 'public' | 'log'
  verifier: { module: string; export: string }
  config: JsonValue
}
```

The module is an exact public CAS reference. Its pure query receives configuration, the proposed
statement, proof, phase, previous frontier and receipt delta in the existing sandbox. A standard
quorum module checks distinct ML-DSA-65 signatures. A custom contract can choose a different
verification rule. The generic settlement type contains no Raft or BFT protocol enumeration.
Those profiles belong to the optional driver configuration.

The initial contract is fixed by genesis. A successor contract takes effect only through a
verified predecessor settlement. Editing the current `$admission` topic or supplying a static
host object cannot replace the verifier for an already certified epoch. The standard
`$admission.admit()` consumes the verified settlement at its existing admission boundary;
ordinary authorization and reducer acceptance still run afterward. Existing replay checkpoints
remain computation/retention evidence, with their own explicitly scoped admission rules. They
are not silently promoted into an opaque-input settlement or a stable effect release.

Implementation: [contract](../packages/authority/src/settlement.ts),
[common evaluator](../packages/materializer/src/settlement-admission.ts),
[session API](../packages/peer-session/src/session-settlement.ts),
[standard verifier](../packages/peer-session/src/settlement-program.ts).

## Receipt selection and authored time

Every settlement binds the log, exact contract identity, epoch, monotonically increasing height,
predecessor, inclusive `throughMs`, public CAS receipt delta, optional successor contract and
verifier-owned context. A delta names only newly received public operation IDs or opaque encrypted
envelope digests. It never contains a cumulative copy of application history.

For successive boundaries T0 and T1, the first interval containing an operation's signed author
time decides its eligibility. Receipt inclusion and author time have different jobs:

- A selected original received by that interval is eligible. Its ordinary authorization and
  execution can still reject it.
- An omitted original in the closed interval stays excluded when it arrives later.
- A future-dated envelope received early remains a candidate for its own later interval.
- Equal timestamp boundaries are allowed for read challenges and governance barriers. They close
  no additional authored-time interval and cannot reopen an earlier one.

A rewrapped envelope can establish timely inclusion only if an authenticated representation of
that same original was selected in the applicable prefix. Selected representations remain
recoverable through raw facts or authenticated packs. Local rewrapping cannot discard the only
selected representation, and public compaction cannot discard selected originals needed by this
settlement path.

The evaluator keeps parent-plus-delta certificates and an incremental receipt index. Normal
advancement processes the new delta. Captured coverage bounds its lookups by the captured height,
so a later receipt cannot change an older view. It detects valid conflicting siblings and stops
advancing; a durably pinned session does not rewind across the conflict. This exposes equivocation,
not a promise that a faulty single authority can never show disconnected clients conflicting cuts.

## Availability and private execution

A certificate is evidence of membership, not evidence that the replica has the bytes. A settled
read remains pending until the selected originals are available and the actual final kernel has
completed their computation. Whole-log private computation additionally requires authenticated
opening of the selected encrypted inputs. Possessing opaque bytes while missing an epoch key is
insufficient: acquiring that key later must not change a result already labeled stable.

Blind committees validate and order opaque envelopes without application keys. Authorized readers
open the selected originals and execute them through the same kernel. A blind host can know the
settlement chain without claiming a completed private application read. Partial private group
holders continue to use explicitly local/scoped computation; a whole-log stable capture currently
requires the complete selected private cut. Per-group stable reads require an explicit qualified
scope, rather than an implicit global state claim.

The current delta format is bounded to 65,536 inputs and 8 MiB canonical bytes. This is a declared
capacity, not an unbounded paged receipt journal. Committee configuration/signing messages have
explicit 2 MiB canonical limits; verifier fuel and memory still apply independently. Large data
and long application histories stay in ordinary fact/CAS storage rather than protocol proposals.

## Stable meaning requires a closed execution environment

Settled membership alone cannot make arbitrary retrospective interpretation irreversible. Nor
can an empty observation cache prove that future evidence will never change an earlier command.

The immutable genesis option `executionEnvironment: 'on-log'` closes external execution inputs.
Attempts to use observations, key-exposure inputs or external mount evaluation reject
permanently, including attempts caught inside user code or reached through a nested authorization
query. Host-provided interpreter views, proposal context and observation values cannot enter this
mode. The ordinary dependency-capable mode remains available for applications that need it.

`session.settledReadView()` captures the verified admission frontier, included operation IDs,
exact topic bindings and final kernel view together. It distinguishes:

| Stability | Meaning |
| --- | --- |
| `membership` | The selected input set is certified; future interpretation dependencies may still affect its meaning. |
| `prefix` | Exact chronological interpretation, immutable on-log execution environment and complete covered inputs provide a closed execution prefix. |

A captured query uses the retained kernel computation. It does not rebuild the log from genesis
on every read. The capture is a process-local verified capability; copying its fields does not
produce another verified capture. Release it when finished.

## Epoch rollover and fresh reads

A transition statement contains the complete next contract. The old contract verifies the commit;
the next contract verifies a separate readiness proof over that same statement. Both are required
before activation. Readiness does not independently install the new committee. A backdated
ordinary control command cannot rewrite the accepted epoch chain.

The optional [Rust drivers](CONSENSUS_ENGINES.md) stage successor readiness and durably close old
signing before publishing the terminal commit share. Restart recovery finishes the exact pending
share/delivery rather than reopening old signing. New epochs can select a different committee,
profile or pinned engine. Application computation and input selection continue through the session.

Local reads remain explicit and available without quorum. An attached driver supplies fresh reads:
Raft uses ReadIndex plus an applied settlement watermark; BFT orders an invocation-bound read
challenge. Both return the session's captured prefix view only after the actual barrier has been
satisfied. Losing quorum leaves the fresh read pending and does not change local read semantics.

## Shared-authority transactions and effects

[ApplicationSpace](OWNER_SPACES.md) hosts independent ordinary sessions. Its optional shared
transaction domain signs one joint settlement intent and atomically publishes ordinary admission
evidence for every participating owner. A fenced multi-owner read captures those exact session
frontiers. Independent committees need a separate distributed commit protocol before claiming
this guarantee.

An irreversible effect requires an accepted release command from an exact sealed on-log release
program within a qualified prefix capture. Delivery uses the existing stable effect identity and
one durable supervisor. A cooperating destination commits its business mutation and deduplication
receipt atomically after independently obtaining the source release. An arbitrary HTTP endpoint
still needs an explicit idempotency/reconciliation contract; source consensus cannot make an
uncooperative destination perform one business effect.

## Verification scope

Actual session tests cover late omitted facts, early future receipts, missing originals, epoch
readiness, joint owner publication, lost acknowledgments and captured-view retention. Driver tests
exercise real Rust cores, persistence barriers, partitions, restart, fresh reads and epoch changes.
Browser qualification uses the same reactor through IndexedDB in a real browser restart.

[Verification](VERIFICATION.md) records the exact model and proof boundaries. Replay witnesses
establish computation for a selected input cut; they do not prove freshness or general succinct
computation. Topic-level independent consensus domains and externally certified dependency vectors
remain a separate execution-isolation extension described in [partition boundaries](PARTITION_CONSENSUS.md).
