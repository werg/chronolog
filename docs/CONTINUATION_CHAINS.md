# Verified finite computation prefixes

`ContinuationChain` extends an already accepted computation checkpoint through
the existing `DerivationTable`. Each step executes a pinned descriptor. A caller
can ask for a finite frontier even when the guest is an endless service. No new
operation is authored to make a pure successor exist, and a received claim never
becomes a predecessor until this replica independently executes it.

The chain accepts descriptors that implement its output ABI. The fixtures exercise
a pinned QuickJS host through the derivation table and public CAS. Native Linux's compiler, complete state
inventory, kernel boundary discipline and received-state admission remain
separate qualification requirements. The [experimental Linux step
profile](DERIVATIONS.md) takes one state reference and returns
`{ derivationRef, resultRef }`. A chain adapter must also bind the definition,
predecessor, sequence and status.

## Exact input and time cuts

A `chronolog-continuation-definition/v1` binds the log, topic, process incarnation,
descriptor, interpreted revision, sorted named immutable input roots, a work
frontier interval and a logical clock. Its CAS node links those resources. Its
identity changes when any of them changes. The caller obtains the revision and
inputs from the application's authenticated interpretation; this helper does not
authenticate a list of observations or infer that it is complete.

Step `n` receives the interval `[(n - 1) * quantumWork, n * quantumWork]`, the
predecessor root, state root, complete captured input cut and the logical time at
the interval's start:

```text
epochNanoseconds + (n - 1) * quantumWork * nanosecondsPerWorkUnit
```

These are decimal integers with a checked 128-bit limit. The interpretation of
work units is part of the pinned descriptor. Its hard execution budget still
applies. `maxTransitions` only limits how much a host computes during a view
request; it cannot change the guest's quantum, time or admitted observations.
Neither wall time nor input arrival order enters the request. The API does not
automatically deliver external clock observations, packets or timers. Their
contents, ordering and consumption belong in the explicit cut and guest state.

An earlier newly discovered fact produces another interpreted revision. It
cannot splice into an existing chain. A new process incarnation also changes
the definition even if it starts with identical bytes. To reuse state across
such a change, the application must explicitly authorize the appropriate seed
under its normal interpretation and checkpoint rules.

## An accepted seed, followed by verified steps

`putContinuationDefinition` and `putContinuationSeed` store canonical public
metadata. They require the directly referenced public nodes to exist; private
nodes are not promoted to public content. Storage is not an authority decision.
`ContinuationChain.open` checks the definition against the table's log ID when
one is configured, then requires an `acceptSeed(seed, definition)` callback.
That callback consults the application's existing accepted checkpoint or genesis
policy. A downloaded candidate or a builder signature alone is not sufficient.

The seed can be at sequence 800,000. Opening it does not replay the preceding
799,999 steps. This preserves Chronolog's default checkpoint-and-tail policy.
An application choosing independent genesis replay supplies that stricter seed
policy explicitly. The helper does not add another acceptance journal or trust
policy that competes with the log.

For every next step, `DerivationTable.verifyRequest` resolves and independently
executes only the requested answer. On a `claims-only` replica this method
returns `undefined`, even for a qualifying claim. Both advancing and verifying
a candidate leave the frontier unchanged. On executing replicas, targeted
verification matters when a table contains many
unrelated provisional claims: a one-step view cannot accidentally verify all of
them. A dishonest claim is replaced by the executed result and the normal
overturn callback fires. The continuation wrapper then checks the exact
definition, predecessor and sequence before storing a step record.

The descriptor's output is:

```ts
{
  format: 'chronolog-continuation-output/v1',
  definition,       // exact definition CAS reference
  predecessor,      // exact accepted seed or verified prior step reference
  sequence,         // predecessor.sequence + 1
  stateRef,         // complete successor state, under the descriptor's ABI
  status,           // 'runnable' | 'waiting' | 'terminated'
  intentionsRef,    // null or buffered intentions; never delivery authority
}
```

The stored `chronolog-continuation-step/v1` additionally links the actual output
and read-set roots and records the derivation hash. `continuationRequest`
constructs the exact request for both a reducer invocation and a background
verifier. The descriptor must validate its own guest state and resource bounds;
this generic wrapper validates the chain metadata, not arbitrary Wasm memory.

## Finite views and recovery

```ts
const chain = await ContinuationChain.open({
  cas, table, definition, seedRef,
  acceptSeed, // application-provided existing checkpoint/seed authority
})

const view = await chain.advance({ target: 120, maxTransitions: 8, signal })
// view.pending is true if the machine remains runnable below step 120.
// view.ref always names an accepted seed or independently verified prefix.

// A fresh verifier starts at its accepted checkpoint, then checks a received tail.
await chain.verifyCandidate(receivedHeadRef, 32, signal)
```

Each call permits at most 256 transitions. A view of a waiting or terminated
machine returns immediately even when its requested frontier is later. It does
not spin until a nonexistent future step. A waiting machine needs the input or
admission change specified by its application before it becomes runnable under
a new accepted definition/seed.

Received metadata is limited to 32 KiB and a fixed schema. Canonical encoding,
exact links, sequence adjacency and the full definition must match. A received
tail is adopted atomically after every intermediate result matches independent
execution. A forged interior, missing node, resource failure, cancellation or
different incarnation leaves the caller's prior accepted frontier intact.
Computed but unadopted CAS objects are harmless cached computations.

`advance` commits each independently verified step locally; if a later step
fails, its already verified prefix remains usable. `verifyCandidate` commits
the entire requested tail together. Concurrent mutation requests on one chain
instance fail with `CONTINUATION_BUSY`. Independent replicas can compute the same
prefix without coordination and obtain the same roots.

Missing dependencies and host failures interrupt evaluation. They are not
terminal guest states or successful yields. The caller can hydrate the missing
public content and retry the unchanged predecessor. The existing session and CAS
fetch policies remain responsible for network access and retention.

## Supervision and application adoption

`advanceContinuationRound(chains, { cursor, maxTransitions, signal })` advances
at most one step per runnable chain in a round, retaining a round-robin cursor.
The round is bounded to 1,024 discovered chains and 256 transitions. An execution
host can repeatedly call it without receiving another log operation. A host
reconstructs those obligations from accepted application definitions and seeds
after restart. This helper supplies fair bounded rounds, not a durable registry,
background daemon or permission to create application state outside the page log's domain fold.

A finite-prefix view and its intention references carry no external effect
authority. Application adoption still checks its revision, predecessor and
incarnation in the normal reducer transaction. Effect release and delivery still
use the existing settled intention/receipt pipeline. A superseded worker can
finish pure computation; its old definition cannot authorize adoption into the
new revision. A CAS cache and its process-local derivation table are disposable;
hosts should rotate them at accepted checkpoints to bound long-lived cache size.

## Executable evidence

The unit and generated tests exercise the real QuickJS/CAS/derivation path:

- Different verifier batch schedules produce identical complete prefix roots.
- An authorized high checkpoint executes only its requested tail.
- A claimed forged output is independently replaced before becoming a predecessor.
- Fresh CAS and sandbox instances reproduce received chains without producer caches.
- Forged intermediate state, changed input revisions and process incarnations,
  malformed metadata, missing roots, cancellation and competing callers preserve
  the last accepted frontier.
- Waiting/terminated states stop, and bounded rounds advance competing endless
  computations fairly without authoring facts.

The shared cross-host determinism workload also opens an authorized seed at
sequence 900,000, evaluates three bounded steps, and independently adopts the
same tail through fresh CAS and sandbox instances. It compares all resulting
roots across two Node processes and the required Chromium CI lane. Local runs
report explicitly when Chromium is unavailable.

`ContinuationPrefixes.tla` checks a bounded conditional-tail abstraction with
checkpoint seeds, changed cuts, crash recovery and release. Mutations that skip
an interior check, adopt an unchecked candidate or release a received candidate
must be refuted. This model assumes deterministic execution and authorized seeds;
it is not a proof of a Linux adapter or the application's checkpoint policy.

```sh
pnpm exec vitest run \
  packages/materializer/src/continuation-chain.test.ts \
  packages/verify/src/continuation-chain.property.test.ts \
  packages/verify/src/tla-specs.test.ts
```

See [derivations](DERIVATIONS.md), the [interpretation contract](CRDT_CONTRACT.md)
and [portable Wasm continuation qualification](WASM_CONTINUATIONS.md).
