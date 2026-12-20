# Pinned interpretation and complete revisions

Chronolog separates three questions: which exact facts and dependencies are inputs, what a pinned
program computes from them, and what evidence a receiver requires before adopting that computation.
The application executor is shared by ordinary replay, simulations, historical reads, prepared
candidates and checkpoint continuation.

## Run a composed program

From a checkout:

```sh
pnpm install --frozen-lockfile
pnpm tsx examples/interpretation.mjs
```

The [complete executable example](../examples/interpretation.mjs) binds a `defineReducer` program
on a page log and reads a total and the commands that produced it from the same immutable view.
Its `add` command and `total` query schemas execute inside the pinned program and in the SDK.
There is no host-side command handler or query projection with independent application meaning.

## Ordering

A domain folds its facts in canonical `(authorTime, factId)` order through `DomainFoldEngine` (`packages/kernel/src/domain-fold.ts`): a late earlier fact replays the affected suffix, and arrival order and physical caches never change the result. A program has no ordering mode or selection hook of its own; reducer topics bind to pinned programs through the authority.

## Dependencies and authority

A committed dependency value establishes exactly which bytes were used. Authorization additionally
requires an authenticated authority relationship. Use the supported observation verifier for
observation references, or have a pinned program verify its declared signed authority inputs.
Never treat an arbitrary host-supplied JSON value as a verified permission merely because it has a hash.

## Identity and acceptance

A command's identity is its logical request (`commandRequestKey`: log, owner topic, public or
encrypted-group partition, author and command ID), so equivalent retries keep one identity. Effect
IDs (`applicationEffectId`) derive from that request, a slot and a generation. Pinned engine and
journal manifests are named by `interpretationCommitment`. More evidence for the same facts does not
change what was computed. Missing data, unsupported execution and deterministic application rejection have
different results. If a program imports declared SQLite but the host lacks the pinned driver, replay
stops with an unsupported-runtime result; it cannot certify that command as rejected. This interruption
survives nested queries, application catch blocks and worker transport. An import that the definition
does not authorize remains a deterministic program rejection.

One log currently supplies one atomic application owner, `application`. Named reducer topics are
components within it. A transaction can inspect immutable `tx.request`, `tx.requestKey`, `tx.intent`,
`tx.updates`, its zero-based `tx.updateIndex`, and the
working state of earlier component updates. Rejection discards all application writes and new intentions. A
successful alternative conflict handler (`onConflict`) produces an accepted result.

A logical request has a signed log/owner, immutable public or encrypted-group scope, author and command ID. Receipts preserve its canonical key across fork partition projections. Equivalent retries do not duplicate
effects; conflicting semantic input under the same key is rejected. Effect IDs use that logical
request, a deterministic slot and an explicit generation. A fresh generation is an explicit new
intention. A command can call `ctx.effectId(slot, generation = 0)` to store the same identity in
application state and emit an event with `{ topic, slot, generation, payload }`. Unspecified event
slots are `update/${tx.updateIndex}/event/${localOrdinal}`, where the ordinal indexes that component
update's returned event array. Explicit semantic slots are shared across the atomic request and
must be unique. For a retained feed, declare that same slot on the emitted event and store
`ctx.effectId(slot)` as its row key. Top-level queries have no current command identity.

The runtime never silently creates a new signed request after a later authority change.

## Consensus engines

The Raft and Malachite cores are kept as future producers for a domain on the `settled-sequence`
lane. They order batches and never execute the application: every replica folds an accepted batch
through the same executor as any other domain, and accepts it only through the domain's verifier.
Their signing journals are independent of rewindable application state. See
[consensus engines](CONSENSUS_ENGINES.md) and
[verification](VERIFICATION.md#production-consensus-cores-and-stateright).

## Supported boundaries

- Independent logs are independent owners. Inside one page log, each domain writes and reads only
  its own topics, under its own content label and finality policy. See
  [sovereign domains](SOVEREIGN_DOMAINS.md).
- Nothing deploys a committee automatically. A member device supplies durable safety storage, the
  pinned engine artifact, delivery and timer scheduling.
- Portable certificate verification states its fault-model assumptions. A certificate for ordering
  alone is insufficient to adopt computed application state.

The [state contract](CRDT_CONTRACT.md) gives the full runtime, partition, storage and recovery rules.
