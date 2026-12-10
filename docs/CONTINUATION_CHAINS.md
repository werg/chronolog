# Verified finite computation prefixes

`ContinuationChain` extends an already accepted computation checkpoint through
the existing `DerivationTable`. Each step executes a pinned descriptor. A caller
can ask for a finite frontier even when the guest is an endless service. No new
operation is authored to make a pure successor exist, and a received claim never
becomes a predecessor until this replica independently executes it.

The chain accepts descriptors that implement its output ABI. The fixtures exercise
a pinned QuickJS host and a locally installed finite Wasm program through the
same derivation table and public CAS. Native Linux's compiler, complete state
inventory, kernel boundary discipline and received-state admission remain
separate qualification requirements. The [experimental Linux step
profile](DERIVATIONS.md) takes one state reference and returns
`{ derivationRef, resultRef }`. A chain adapter must also bind the definition,
predecessor, sequence and status.

## Pinned Wasm adapters

`wasm-continuation-v1` is an opt-in reducer execution profile. A binding must
grant the exact descriptor in `config.derive.descriptors`. The device must also
install a trusted implementation for that descriptor when it creates its table
or opens its application. No executable implementation comes from the log.

```ts
const fn = await putContinuationDescriptor(cas, {
  format: CONTINUATION_DESCRIPTOR_FORMAT,
  profile: CONTINUATION_PROFILE,
  program,                    // exact public program CAS reference
  maxMemoryBytes: 64 * 65536,
  maxFuel: 1000000,
})
const continuationRunners = { [fn]: runPinnedProgram }
const app = await LogApplicationSession.open({
  genesis, host, identity, store, cas,
  derive: { policy: { mode: 'execute' }, continuationRunners },
})
const table = new DerivationTable({
  cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' },
  continuationRunners, logId: genesis.logId,
})
```

For a lower-level `LogSession`, use `modules.derive.continuationRunners`.
The five-field descriptor has canonical JSON bytes and a single CAS link to
its public program. `readContinuationDescriptor` checks both. The application
captures local registrations and policy before its first asynchronous import.
Each table captures its own grants, registrations and policy. Wildcards are
invalid. These registrations cannot replace the machine or WASI runners, and
the general builder evaluator does not dispatch this profile.

The adapter signature is `async (cas, descriptor, inputs) => output`. Local code
is trusted to implement the exact pinned program, authenticate each seed against
the application's accepted checkpoint, admit only qualified state, and enforce
the descriptor's memory and fuel limits. It must use only explicit public
inputs, never ambient time, I/O or process state. Its execution is deterministic
and may be repeated. The core cannot enforce these obligations on arbitrary
JavaScript. Register only an audited implementation with immutable program and
authority pins. A descriptor or a signature alone never qualifies a guest
image, authorizes a seed, or grants delivery of external effects.

Only a null context is accepted. Before calling the adapter the table reads the
canonical public definition and predecessor, checks their exact links and
binding to the requested descriptor and log, then reconstructs the entire
`continuationRequest(definition, predecessor)`. Its inputs include the
authenticated cut, incarnation, state, sequence, work and logical time. The
adapter sees the reconstructed request inputs and returns the seven-field
`ContinuationOutput` below. Its binding and public result roots must match.
The recorded read set is `{ context: null }`.

The table stores each executed step with the same canonical bytes and links as
`ContinuationChain`, even when a reducer invoked the table directly. After the
write succeeds, the host can read `table.known(request)?.continuationStepRef`
and pass that reference as the next frontier's `ref`. This reference is local
answer metadata. The guest output and the execution claim remain unchanged.
Only predecessors in that table's local set
of executed steps, or explicitly admitted seeds, can advance. Rotating the
table discards this set along with its answer cache. Resume from an accepted
seed and verify the bounded remaining tail with the new table. A supplied
step root without that local execution cannot start a new chain.

### Resuming a signed command after a checkpoint

A page-log checkpoint can fall between two signed commands. A fresh reader
starts with the settled topic state, but its table has never executed the
predecessor that the next command names. If the application retains short
continuation tails, opt in to rebuilding those missing steps locally.

```ts
const app = await LogApplicationSession.open({
  genesis, host, identity, store, cas,
  derive: {
    policy: { mode: 'execute' }, continuationRunners,
    maxContinuationReplaySteps: 8,
  },
})
```

The same option is available on `DerivationTable` and under `modules.derive`
on `LogSession`. It defaults to zero. A positive limit allows up to 255
missing predecessors per request, leaving room for the requested step in
the 256-transition budget. The reader follows the predecessor links back
to a seed or a step this table already executed. It checks the definition,
sequence, runnable status and tail length before any guest runs. The adapter
must authenticate the seed as usual. The reader then executes each missing
step in order, checking its full CAS reference before using it. Only the
requested step enters the new fact's answer and attestation flow.

Overlapping requests for the same step on one table share the in-flight
execution. A host fault interrupts every waiter. A later retry reuses any
independently verified prefix and resumes at the first missing edge. Distinct
tables still verify independently.

An overlong tail interrupts the fold with `CONTINUATION_TAIL_LIMIT`. A
zero limit keeps the usual `CONTINUATION_PREDECESSOR_UNVERIFIED` refusal.
An application with longer runs should provide a closer authorized execution
seed. This recovery never asks for earlier signed facts, changes which log
checkpoints are trusted, or treats checkpoint contents as guest execution.

### Execution policy

Signed claims carry `wasm-continuation-v1` and identify the output of a run.
In both `execute` and `trust` mode this profile always executes locally.
Missing adapters and `claims-only` sessions interrupt at the fact with
`CONTINUATION_RUNNER_UNAVAILABLE` or `CONTINUATION_EXECUTION_REQUIRED`.
Missing content and host faults also interrupt the fold. The existing
private-domain refusal applies. This rule governs execution through the table.
Application checkpoint admission still follows the log's configured trust
policy. Use an independently admitted execution seed when resuming guest
memory from any such checkpoint.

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
background daemon or permission to create application state outside `TopicKernel`.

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
- Two signed application commands execute a finite Wasm program with the same
  inputs, results and claim roots as independent chain execution. A fresh reader
  in trust mode executes both steps. A reader starting from a checkpoint between
  them rebuilds the missing edge on boot and reopen. Generated tails test
  bounded recovery, reuse of an executed prefix and forged interior records.
  Missing consent, claims-only mode,
  private bindings and ungranted descriptors cannot dispatch it.

The shared cross-host determinism workload also opens an authorized seed at
sequence 900,000, evaluates three bounded steps, and independently adopts the
same tail through fresh CAS and sandbox instances. It compares all resulting
roots and those of the pinned finite Wasm adapter across two Node processes
and the required Chromium CI lane. Local runs
report explicitly when Chromium is unavailable.

`ContinuationPrefixes.tla` checks a bounded conditional-tail abstraction with
checkpoint seeds, changed cuts, crash recovery and release. Mutations that skip
an interior check, adopt an unchecked candidate or release a received candidate
must be refuted. This model assumes deterministic execution and authorized seeds;
it is not a proof of a Linux adapter or the application's checkpoint policy.

`ContinuationConsent.tla` checks the independent execution requirement across
received claims and table rotation. Its negative tests remove installation,
public scope, execution policy, or prior execution checks individually.

```sh
pnpm exec vitest run \
  packages/materializer/src/continuation-chain.test.ts \
  packages/materializer/src/continuation-descriptor.test.ts \
  packages/peer-session/src/continuation-application.test.ts \
  packages/verify/src/continuation-consent.property.test.ts \
  packages/verify/src/continuation-consent-model.test.ts \
  packages/verify/src/continuation-chain.property.test.ts \
  packages/verify/src/continuation-chain-model.test.ts
```

See [derivations](DERIVATIONS.md), the [interpretation contract](CRDT_CONTRACT.md)
and [portable Wasm continuation qualification](WASM_CONTINUATIONS.md).
