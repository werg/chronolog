# Pinned interpretation and complete revisions

Chronolog separates three questions: which exact facts and dependencies are inputs, what a pinned
program computes from them, and what evidence a receiver requires before adopting that computation.
The application executor is shared by ordinary replay, simulations, historical reads, prepared
candidates, checkpoint continuation and the native consensus hosts.

## Run a composed program

From a checkout:

```sh
pnpm install --frozen-lockfile
pnpm tsx examples/interpretation.mjs
```

The [complete executable example](../examples/interpretation.mjs) pins two modules into genesis.
Its interpretation module composes the standard chronological program and adds an immutable context:

```js
import { chronological } from 'chronolog/interpretation';
export const withFactCount = {
  derive(input) {
    const plan = chronological.derive(input);
    return {
      commands: plan.commands,
      context: { ...plan.context, factCount: input.facts.length },
    };
  },
};
```

Select it when creating the log:

```js
const created = await createLogGenesis({
  creator,
  privateLog: false,
  imports: {
    'app/interpretation': interpretationSource,
    'app/counter': applicationSource,
  },
  interpretation: { module: 'app/interpretation', export: 'withFactCount' },
  topics: { counter: { module: 'app/counter', initialState: 0 } },
});
```

An application query reads `ctx.views.factCount` from the exact derived plan. The example uses
`defineReducer` to declare its `add` command and `total` query, then calls
`session.command('counter.add', { delta: 2 })` and `session.query('counter.total', {})`.
Their schemas execute inside the pinned program and in the SDK. There is no host-side command
handler or query projection with independent application meaning.

## Interpreter modes: fast-path incremental and full-cut derivation

Every pinned interpreter declares one of three algebraic modes on `InterpretationBinding` (defaulting to `'derive'`, or `'order-key'` with `primary: 'authorTimestampMs'` for the standard `chronological` program):

| Mode | Exported hook | Execution & scaling | Prefix stability (`on-log`) |
| --- | --- | --- | --- |
| `'order-key'` | `orderKey(fact, ctx)` → canonical sort-key tuple or `null` (omit) | Pure per-fact key cached O(1) by `opId` into `SortedInputIndex`; incremental binary insertion, suffix-only rewinds, checkpoint folding. | `'prefix'` when `primary: 'authorTimestampMs'` (first tuple element equals `fact.authorTimestampMs` decimal); `'membership'` otherwise (e.g., Lamport/priority ordering). |
| `'append-only'` | `orderBatch(facts, ctx)` (optional; built-in `settlementOrder` uses canonical chronological order within each settled batch) | Height-monotonic SMR execution: each accepted settlement height strictly appends after earlier heights with zero rewinds of settled heights, O(1) incremental per batch, and checkpoint folding. | `'prefix'` (every settled height is an immutable prefix regardless of later timestamps). |
| `'derive'` | `derive(input, ctx)` → `{ commands, context, requirements? }` | General full-cut retrospective program evaluated over the complete visible input cut. | `'membership'` (new inputs can retroactively revise earlier ordering or context). |

The supplied programs in `chronolog/interpretation` are `chronological` (`order-key` with `primary: 'authorTimestampMs'`), `settlementOrder` (`append-only` SMR), `authorityChronological` (`derive`), and `proposalOrder` (`derive`).

## The interpretation contract

`derive(input, ctx)` receives canonical, immutable input:

| Field | Meaning |
| --- | --- |
| `input.facts` | Original facts in canonical ID order: signed fields, ID, decimal timestamp, canonical logical `requestKey`, semantic `intent`, visibility and updates. Discovery order is absent. |
| `input.views` | Explicit named dependency values whose commitments enter the input cut. |
| `input.observations` | Independently verified observation values and the current source's domain-indexed authenticated knowledge. Plain host views do not acquire this provenance. |
| `input.proposalContext` | Explicit proposal data, such as a requested command sequence. |
| `ctx.config` | The interpretation binding's pinned configuration. |

It returns `{ commands, context, requirements? }`. Each command is an available fact ID and may appear
once. Selection may omit facts; omitted originals remain part of the retained cut when needed for
future interpretation. `context` becomes immutable `ctx.views` during application execution and
queries. `requirements`, when present, is a sorted, unique list of missing original fact IDs.
The kernel reports these as `history/<id>` dependencies and refuses to certify a frontier until
they arrive. It still installs the interpreter's conservative provisional context, so a missing
revocation cannot leave previously materialized rights active. Invalid results fail before an
authoritative state is installed.

The supplied programs are `chronological`, `authorityChronological` and `proposalOrder` in
`chronolog/interpretation`. Chronological order sorts timestamp, author and fact ID; `proposalOrder` validates the exact sequence in
`proposalContext.commands`. A proposal sequence supplies an input, not its own authority: the
selected program, command admission and evidence policy still apply.

`authorityChronological` composes chronological selection with the shared authority model inside
the metered sandbox. It binds the first public fact for every logical request before interpreting
controller endorsements. An earlier ordinary command, even a rejected one, can therefore prevent
a conflicting authority command from taking that request identity. Its immutable authority view
comes from the complete selected public cut. Private application facts do not alter public authority.
The `$authority` component exposes that context through named queries; it does not keep a second
materialized authority snapshot. `createLogGenesis({ authority })` pins this exact closed composition,
its policy, the command/query component and its admission wrapper.

A committed dependency value establishes exactly which bytes were used. Authorization additionally
requires an authenticated authority relationship. Use the supported observation verifier for
observation references, or have a pinned program verify its declared signed authority inputs.
Never treat an arbitrary host-supplied JSON value as a verified permission merely because it has a hash.

A context change may change every command's meaning. Chronolog reexecutes when that context changes;
a physical cache or fold does not silently substitute the previous context. Programs promising
retrospective behavior retain the original inputs required by that promise.

## Identity and acceptance

| Object | Identity commits |
| --- | --- |
| `InterpretationInput` | Definition, exact fact set, dependency commitments, semantic baseline and proposal context. |
| `ExecutionPlan` | Input identity, execution definition, selected sequence, semantic base, context and limits. |
| `TopicRevision` | Input and plan, complete state, outcomes, effect intentions and visibility. |
| `DecisionStatement` | Revision plus governing configuration, profile, epoch, position, predecessor and explicit claims. |

The same computation keeps its revision ID when more evidence arrives. An acceptance relation has
its own identity, so accepting that computation at a different protocol position does not change
the computation. Missing data, unsupported execution and deterministic application rejection have
different results. If a program imports declared SQLite but the host lacks the pinned driver, replay
stops with an unsupported-runtime result; it cannot certify that command as rejected. This interruption
survives nested queries, application catch blocks and worker transport. An import that the definition
does not authorize remains a deterministic program rejection.

One log currently supplies one atomic application owner, `application`. Named reducer topics are
components within it. A transaction can inspect immutable `tx.request`, `tx.requestKey`, `tx.intent`,
`tx.updates`, its zero-based `tx.updateIndex`, and the
working state of earlier component updates. Rejection discards all application writes and new intentions. A
successful conflict-recording alternative is accepted with `conflictRecorded: true`.

A logical request has a signed log/owner, immutable public or encrypted-group scope, author and command ID. Receipts preserve its canonical key across branch partition projections. Equivalent retries do not duplicate
effects; conflicting semantic input under the same key is rejected. Effect IDs use that logical
request, a deterministic slot and an explicit generation. A fresh generation is an explicit new
intention. A command can call `ctx.effectId(slot, generation = 0)` to store the same identity in
application state and emit an event with `{ topic, slot, generation, payload }`. Unspecified event
slots are `update/${tx.updateIndex}/event/${localOrdinal}`, where the ordinal indexes that component
update's returned event array. Explicit semantic slots are shared across the atomic request and
must be unique. For a retained feed, declare that same slot on the emitted event and store
`ctx.effectId(slot)` as its row key. Top-level queries have no current command identity.

The runtime never silently creates a new signed request after a later authority change.

## Prepared candidates and protocol engines

`prepareInterpretationProposal` authenticates original facts and evaluates the production kernel in
an isolated CAS overlay. Published proposals retain a bounded private dependency DAG, including
code, observation references, original history and branch seeds. Receiving code validates the
published closure and recomputes the plan and execution. Mere local possession of an unlinked CAS
object cannot repair an incomplete publication.

A complete candidate can export a bounded private continuation, be extended with additional original
facts, or produce execution/query witnesses. Publication makes authenticated bytes available and
retains them; it does not install an application frontier or grant consensus authority. A receiver
reconstructs the candidate through the same production executor. The application's existing session
admits settled input through its pinned on-log contract and materializes its ordinary final view.

The native and WASI hosts run the same Rust step machines. An optional driver obtains its
configuration from the session’s on-log contract and submits ordinary input-settlement evidence.
The session retains its single admission and application executor. Durable signing and transport
journals are independent of rewindable application state. See [the protocol integration and model scope](../protocols/README.md) and
[verification](VERIFICATION.md#production-consensus-cores-and-stateright).

## Supported boundaries

- Private custom interpreters use explicit public and group inputs, closed CAS views and per-domain
  contexts. Every group preserves the independently computed public subsequence, including nested
  public control queries. See [scoped interpretation and owner spaces](OWNER_SPACES.md).
- Independent logs can share a host and physical storage through `ApplicationSpace`, while
  disjoint committees inside one log can settle individual topic or encrypted key-group partitions
  (`{ kind: 'topics', topics }` or `{ kind: 'group', group }`) with kernel-enforced isolation. See
  [partition consensus and independent owners](PARTITION_CONSENSUS.md).
- General `mode: 'derive'` continuation conservatively retains original facts. It does not claim
  that arbitrary retrospective programs can discard their inputs. Programs needing incremental
  O(1) append, checkpoint folding, or prefix-stable effects use `mode: 'order-key'` or
  `mode: 'append-only'`.
- Protocol integration does not make `ApplicationSession` automatically deploy a validator
  committee. The on-log contract supplies authenticated configuration; a participating host
  supplies durable safety storage, the pinned engine artifact, delivery and timer scheduling.
- Portable certificate verification states its fault-model assumptions. A certificate for ordering
  alone is insufficient to adopt computed application state.

The [state contract](CRDT_CONTRACT.md) gives the full runtime, partition, storage and recovery rules.
