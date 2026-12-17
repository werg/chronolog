# Lazy replicas

A replica pays for what its user looks at or acts on, and for nothing else. This page states the
rule, the one demand model Chronolog uses to follow it, and an audit of where Chronolog still does
work nobody asked for. Paths are under `packages/` unless given in full.

Status: the bounded models, cost counters, attestation state, explicit verify and the
lazy-against-eager harness have landed. Leases and verification policy are the agreed design; the
plan at the end says what lands in which order.

## The rule

A replica does four kinds of work. Each has its own trigger.

1. **Fold signed facts.** It checks every fact's signature, the author's authority and the
   attestations it carries, and records the fact. This is cheap and always happens.
2. **Materialize a derived value** (a topic's state, a process checkpoint, a query result) only
   when something observes it. It starts from a checkpoint and uses claims and proofs rather than
   recomputing.
3. **Execute a derivation** (a WASI process step, a machine run, a build) only in these cases:
   - its result is needed and no acceptable claim or proof exists;
   - the local user acts on that state;
   - the verification policy selects it: `always`, a sampled audit, or the user pressing Verify.
4. **Fetch content** (memory pages, tree nodes, program bytes) only when a reader reaches for it.
   It fetches the smallest unit the data structure has, asks for each node once, and reads ahead
   only within a fixed bound.

A lazy replica that later executes everything reaches exactly the state an eager one reaches: the
same state roots, outcomes and receipts (Tier 1 determinism). A replica that trusts a claim and one
that executes the step agree whenever the claim is honest. A dishonest claim is caught by any
replica whose policy runs the step. A proof lets a replica skip execution without trusting anyone,
so proofs make laziness safe, not optional.

## The demand model

### Interest

An application states what it needs with **leases** on targets. A target is a domain, a topic, or
one derivation of a topic.

```ts
const lease = session.demand.observe({ topic: 'procs' })   // a window is open
lease.act()                                                  // the user is interacting
await session.demand.verify({ topic: 'procs' })              // the user pressed Verify
lease.release()                                              // the window closed
```

- `observe`: keep the target's value current and render it. Checkpoint first, claims before
  execution, content faulted in as the renderer reads it.
- `act`: the user is about to write to the target. Its unclaimed steps run now instead of waiting
  for a late claim (`await lease.act()` resolves once they have), and new ones run as they fold.
  A step of another topic that the domain's fold stops at runs too, as for a write here, since
  the fold cannot reach the target past it. Program and state prefetch for it is allowed, within
  the read-ahead bound (machine images: `LogBuiltinHints`). `lease.observe()` steps back to
  observing.
- `verify` is a one-off action, not a lease. It re-executes the claimed answers the target rests
  on, reports any overturn as evidence, and folds again if one was wrong.

`session.demand.held()` lists the leases held; `app.demand` is the same object. Today `observe`
records interest; folding a domain only on observation comes later (plan step 8).

Leases are local and ephemeral. They never reach the log and never change what any replica folds
for a fact, only when it does the work.

Duties add implicit interest. An owner or admin device that publishes checkpoints observes the
domains it publishes. A device releasing effects acts on the effect topics. A device's own write
acts on the topics the write touches, for its preflight.

Reads made without a lease still work. `topic()`, `query()` and `readView()` observe what they
read, for as long as the session is open. Every existing call site therefore keeps its behaviour,
and leases only add the ability to say "not any more".

### What the session derives from interest

| Work | When |
|---|---|
| Fold signed facts: signatures, authority, settlement, claim index | Always, for every readable domain |
| Fold a domain with its reducers | The domain has a lease or a duty. Otherwise the domain is marked stale and folded on first observation, from its fold snapshot or checkpoint plus the tail |
| Fetch a topic's program | On the first fold that runs it, never at binding time |
| Answer a derivation in a fold | In order: an answer already known, a proof that binds, an eligible claim. Failing those, execute it if it is this device's fact, its topic has an `act` lease, or the grace for a late claim passed. Otherwise leave it pending |
| Re-execute a claimed answer | When the verification policy selects it, or on an explicit `verify`. Runs in the background after the fold and never delays what the user sees |
| Release a result | Nothing pending, and the release's policy met (below) |
| Fetch content | When a reader faults on a node, with the node's siblings read ahead up to the bound. A whole tree only for readers that read whole trees (a program, a package once a file in it is read), within `CONTENT_TREE_FETCH_LIMITS`. Nodes a reader reads alone (a run's package roots and library indexes) come together in one request, without what they link |
| Prefetch (builtins, machine images, programs) | Only for targets with an `act` lease or a recent local run |

### Verification policy

```ts
type VerificationPolicy = 'never' | 'always' | { readonly sample: number; readonly seed?: string }
// modules.derive.verify: VerificationPolicy | {
//   readonly default?: VerificationPolicy
//   readonly domains?: Readonly<Record<string, VerificationPolicy>>
//   readonly topics?: Readonly<Record<string, VerificationPolicy>>
// }
```

- The most specific setting wins: topic, then domain, then default.
- `{ sample: n }` re-executes about one claimed answer in `n`. The pick depends on the seed
  (default: this replica's key) and the derivation, so different replicas audit different answers
  and one replica audits the same ones after a reopen.
- A page or domain may also set a floor on the log, which a local setting can only tighten. The
  order is `never` < `sample: n` < `sample: m` (for m < n) < `always`. This floor is a later step
  (see the plan below).
- A `{ mode: 'execute' }` derive policy is the eager reference. It never takes claims, so the
  verification policy has nothing to select.

Releases have their own policy, because some cannot be taken back:

- **Irreversible releases** (`queryFinal`, an effect, an HTTP answer used for one) default to
  `always`: every claimed answer they rest on is executed here first, or replaced by a proof. An
  application may opt a release out (`never`); it then rests on claims, and the release says so.
- **Published checkpoints** follow the domain's policy. Their readers already trust the publisher's
  fold, and a later checkpoint can supersede one.
- **Display never waits on verification.** What the user sees is the fold, whatever its basis, with
  its attestation state. Verification runs beside it, and an overturned claim folds again and
  notifies. This is local execution, not a wait for finality.

`DerivedCommands.tla` checks both release kinds: an irreversible release under `always` rests only
on executed answers, and with the opt-out only on a claim whose window closed unchallenged; a
checkpoint under `always` rests only on executed answers.

### Attestation state and cost counters

Applications show how a value was obtained, and tests check budgets, through the session itself.

```ts
app.attestation('procs')          // { executed, claimed, proven, verified, overturned, pending, claimers }
app.attestation({ domain })       // the same for a domain, or the whole log with no target
app.attestation({ factId })       // one result's badge (below), or null
const mark = app.costs()          // counters since open
app.costs().since(mark)           // what happened since the mark
await app.demand.verify({ topic })   // run every claimed answer behind it: { verified, overturned, fuel }
await app.demand.verify({ factId })  // only the claimed answers that fact's fold used
await app.demand.checkProof({ topic }) // adopt each proof behind it again: { checked, failed }
app.derivationEvidence            // claims found contradicted: disputes, equivocations, overturns
```

A result's badge (`FactAttestation`) lists the derivation steps its fact's fold used, each with
its basis, claimers and (for a proof) the receipt, and sums them up in `basis`, the first that
applies of `overturned`, `pending`, `claimed`, `proven`, `verified`, `executed`. A fact behind the
step its domain's fold stops at is `pending` too. Badges are kept with the device's fold across a
reopen; verifying a fact kept that way folds its domain again first. A fact under the checkpoint
the replica started from is not held, so it has no badge (null): the checkpoint stands for it.

The page client (`connectLogApplication`, the page session of its Worker) offers the same calls,
each a round trip: `attestation`, `costs()`, `derivationEvidence()`, `previews`, and `demand`,
whose leases the owner holds for the client and releases when it detaches.

The counter names match the kit's lazy harness:

| Counter | What it counts |
|---|---|
| `fetches` | Content requests sent to the log or a peer |
| `nodes` | Content nodes received |
| `bytes` | Plain bytes of the nodes received |
| `checkpointBytes` | Bytes of checkpoint bundles received |
| `instantiations` | Guest program instances created (WASI, machine, continuation) |
| `executedSteps` | Derivations run here |
| `trustedSteps` | Derivations taken from an eligible claim |
| `provenSteps` | Derivations taken from a proof |
| `pendingSteps` | Times a fold left a step pending (no claim yet, nobody needs it: `deferUnclaimedMs`) |
| `verifiedSteps` / `overturnedSteps` | Claimed answers re-executed, and how many of those were wrong |
| `reducerCalls` / `foldedFacts` | Sandbox invocations and facts folded with reducers |
| `pastReads` / `pastReusedFacts` / `pastFoldedFacts` | Reads of a past moment (`readViewAt`, `branch({ at })`), the facts they took already folded, and those they folded again (also in `foldedFacts`) |
| `fuel` | Fuel the guest runs started here used (machines, WASI processes, verification runs), weighed by the default cost schedule |

A page shows "Signed, not replayed" from `claimed > verified` and names the `claimers`.

### Proofs

A process proof shows that the pinned engine ran the step and observed the recorded reads. A
replica that checks one knows the answer as surely as if it had run the step, without trusting the
prover. Proofs are therefore the strongest form of laziness, and the session takes them as
evidence like claims.

- **Carrier.** A fact part `proof` names a derivation and a proof certificate stored as content:
  `['wasi-process', derivationHash, certificateRef]`. The certificate node links the receipt,
  journal, output and read set. An attester may put `proof: certificateRef` in its claim's context
  instead, so one part carries both. Proofs need no decider standing: they are checked, not
  believed.
- **Index.** The claim index also indexes proofs per derivation. Log sessions pass them to each
  derivation table as `proofs`, which `#fromProofs` already adopts.
- **Order.** A trusting replica takes an eligible claim first: it is free. When the policy selects
  that answer for verification, a proof that binds satisfies it without running the step; only
  without one does the replica execute. An executing replica takes a binding proof before running
  anything, as now. An answer from a proof counts as verified for every release.
- **Cost bound.** A proof is checked only when its derivation is demanded or selected, at most a
  few per derivation (spam costs the spammer nothing else), and only the nodes the check reads are
  fetched. The verifier Wasm loads on the first check, from a loader the application supplies.
- **Binding.** Adoption checks each executable from its package node alone. Once DX20's statement
  carries the program limits (fuel, memory), adoption also checks them against the descriptor.

### Builds are derivations too

A compiled build is a deterministic derivation of its inputs: a side module's bytes, a job
program, a continuation program, with the compiler, profile and limits. Its output is
content-addressed and claimed like any other answer. A device that needs a build takes an eligible
claim, fetches the output and checks it (hash, profile, limits) instead of compiling it again.
It compiles only when no claim exists, or when its policy selects the build for verification.
Compiling CPython takes about seven minutes, so this matters more than any single fetch.

### Previews

A peer's window on the Desktop shows as a summary until the visitor opens it. The summary wants a
small picture of the window without folding its domain, running its program or fetching its
state. This fits the model as an observation, with no new machinery:

- The actor attaches a preview to a point it writes: a content reference to at most 16 KiB (a
  thumbnail), as an observation part of the fact, signed like the rest of it. A write for the
  fork family (`writeTarget: 'family'`) carries no assertion, so its preview goes in a companion
  fact for the log that names the write by its intent id. The two are signed in one batch and
  delivered together, and a reader lists the preview under the write when it holds a write of the
  same author, at the same author time, with that intent id and a command on the previewed topic.
- Folding the fact checks its signature, as for any fact; listing its previews checks the form
  and the size bound. Neither fetches anything.
- A visible summary reads the preview (`app.previews.read`), not the window's topic: one bounded
  node, fetched alone. A read is the observation itself, so it needs no lease: a summary scrolled
  away or hidden simply does not read, and nothing is fetched.
- A preview is never state. No reducer reads it, no derivation takes it as input, and it is in no
  state root, output or read set. Two replicas agree on everything whether or not they fetched it.
- Opening the window takes an `observe` (or `act`) lease on the topic itself, and the usual rules
  apply from there.

It is evidence of what the actor saw, not of what the state is: a stale or false preview misleads
only until the window opens, and the actor signed it.

The API:

```ts
// The author: a thumbnail of at most 16 KiB on a topic the write updates (the first by default)
await app.submit({ updates: [{ topic: 'windows', command: 'move', input }], preview: { bytes, mediaType: 'image/webp' } })

// A reader: listing costs nothing; read only while the summary is visible
const shown = app.previews.latest('windows', { author: peerHex })   // LogPreview | null
const bytes = shown && await app.previews.read(shown)               // one node, or null
```

- The part is an evidence assertion (`relation: 'preview'`, tuple `['v1', topic, ref, bytes,
  mediaType]`), so it is no part of what the write asks: a retry with another thumbnail is the
  same request. Signed-in guests may carry one.
- Public domains only: a private domain's thumbnail would show what its readers alone may see
  (`PREVIEW_PRIVATE_DOMAIN`).
- A reader ignores a malformed preview, one on a topic the fact does not write, and all but the
  first per topic; `read` returns null unless the node is a leaf of exactly the declared size.
- `LogSession.previews({ domain, topic, authorHex })` and `readPreview` are the session-level
  calls. Facts the log refused or withdrew show none.

### Content progress

A lazily loaded package or blob streams in when it is first read. A page can show how far it
is ("Downloading 12 MB of 40 MB"):

```ts
const stop = app.onContentProgress(({ ref, received, total, done }) => {
  // ref: 'cas:sha256-…', the blob or the tree a run reads whole (a package)
  // received: data bytes held so far; total: only when known; done: the read ended
})
```

- **What reports.** A whole read reports: `app.content.get(ref)` (and `LogSession.fetchContent`),
  and a tree that a fold fetches for a run that reads it whole, such as a WASI package. A read
  of single nodes, such as a range, a page or a claim node, reports nothing. So does a read of
  content this device already holds.
- **Bytes.** `received` counts the leaf nodes (the data) under `ref`, including the leaves held
  before the read, so a resumed read starts where the last one stopped. `total` is present only
  when the read knows it exactly, from a public blob reference's declared `bytes`. A package tree
  has no total: it is never estimated.
- **Timing.** A read reports at most every 100 ms (`CONTENT_PROGRESS_INTERVAL_MS`). The last report
  has `done: true`; a completed read with a total reports `received === total`.
- **Display only.** No fold, hash, claim or replay sees it, and it does not change what is fetched
  or when. The session tracks nothing while no listener is attached.
- **Page clients.** `connectLogApplication(port).onContentProgress` and `LogSession.onContentProgress`
  work the same. The owner sends a client's progress only while that client has a listener
  (`contentProgress.watch`).

## Verification

- **Bounded model.** `specs/tla/LazyReplicas.tla` folds one step on an eager and a lazy replica:
  claims that arrive late or never, honest or not, demand that grows, a grace period, an explicit
  verify, and each policy with a sampled pick or not. Checked properties:
  - a lazy replica never executes a step an eligible claim answers, except to verify it;
  - it verifies only what the policy selects;
  - it runs an unclaimed step only for a user acting on it or after the grace;
  - it fetches content only for an observer or an execution;
  - it never releases a pending step, and under `always` never releases a claimed one;
  - what it executes equals the eager replica's result.

  Seven mutations, one per guard, must each be refuted (`packages/verify/src/tla-specs.test.ts`).
  The model adds the demand transitions next to `DerivedCommands.tla`, which keeps the eligibility
  rules (deciders, read sets, bans). The two compose: eligibility decides whether a claim is
  acceptable, and this model decides when work happens.
- **Lazy against eager.** `compareLazyEager` (`peer-session/src/lazy-replica-harness.ts`) runs it on
  any fixture: it opens both replicas, checks the lazy one's costs against the budget, forces it
  (`verify()`), compares the digests (state root, each domain's fold state, every part outcome
  with its fuel, every derivation output) and does it again after both reopen.
  `lazy-replicas.test.ts` applies it to a WASI process log (no guest run, no program fetched) and to
  a log whose writer claimed a false answer (shown until forced, then overturned). The `lazy`
  mutation group names a witness for each guard. This is a required comparison variant
  ([verification guide](VERIFICATION.md#review-by-variant)). One log is folded by an eager replica
  (`execute`, observing everything) and by a lazy one (`trust`, no leases). The lazy replica's
  costs must stay within the declared background budget. When it is then forced (observe and act
  on everything, then verify always), it must reach the eager replica's state roots, outcomes,
  receipts and derivation outputs, and again after both reopen from their stores.

## Audit

Status:

- **fix now**: changed by this work;
- **DX14j**: fixed on `demo-flagship` as U1 to U4 (merged here), then generalized by the plan;
- **later**: designed here, needs a format or model change first;
- **kept**: eager on purpose, with its reason and bound.

U5 to U13 refer to the app-level audit in Chronolog OS (`docs/notes/lazy-everywhere-audit.md`).

### Execution

| Site | What happens | Status |
|---|---|---|
| `materializer/src/derivation-table.ts:406-419` | Under `trust`, a derivation with no claim yet runs at once (U4) | fixed (DX14j): another device's unclaimed step folds pending (`deferUnclaimedMs`, kernel reason `derivation-pending`) and resolves from a late claim, on the grace, or when this device writes, simulates or releases; step 2 adds the `act` lease |
| `materializer/src/derivation-table.ts:394-405` | A `wasm-continuation-v1` step runs under every policy except `claims-only`; continuation claims are provenance only (U10) | planned (step 5): needs `ContinuationConsent`/`ContinuationPrefixes` changes so a claimed step and its checkpoint can be taken, and the next step resumes from it |
| `peer-session/src/log-session-derivations.ts:195-206` `verifyForRelease` | `queryFinal` and `exportCheckpoint` re-execute every claimed answer of the domain (U3) | fixed (DX14j): `verify` policy per default, domain and topic, `always` before a final read and `never` before a checkpoint |
| `peer-session/src/log-session.ts:422-476` | Tables never receive `proofs`, so a log session cannot take a process proof instead of executing | planned (step 4): a `proof` part or claim context carries the certificate; the table's `#fromProofs` takes it |
| `materializer/src/wasi-process-proof.ts:723-726` | Adopting a proof reads each package's whole entry Wasm, though the binding check needs only the package node | fixed: `resolveExecutableIdentity` reads the package node, and a raw module's first chunk at most |
| `materializer/src/wasi-proc-v3.ts:1879-1892`, `wasi-process-runner.ts:205-215` | A run reads the whole program before looking up the compile cache, which is keyed by hash | kept: reading the program proves this log holds it. The compile cache is shared across logs, so a hit there must not skip the read. The bytes are local after the first run |
| `materializer/src/wasm-continuation-prototype.ts:329-335` | Every quantum copies and hashes the program again (24 MiB per CPython step) | kept for now: the copy and hash stop a caller from changing the bytes during a quantum. Step 5 removes the cost where it matters: a trusting replica takes claimed steps and runs no quantum |
| `materializer/src/wasi-proc-v3.ts:1894`, `zkDeriveOptions` in the OS | The zk verifier compiled before every run that may call `zk_verify`, and was read at open (U9) | fixed: loaded and compiled on a run's first `zk_verify` (the attempt starts again with it, so the answer and fuel match an eager run); `processProofs.loadVerifier` reads the bytes only then, or for a proof to adopt. The OS passes a loader instead of reading `sequence-verifier.wasm` at open |
| `simulate` then `submit` (OS `os-browser.mjs`, `notebook-kernel.mjs`) | The step ran twice (U9) | fixed: `app.simulate` without ids chooses an operation id and author time (returned on the simulation), and a `submit` of the same updates right after takes them, so its steps are the simulation's; not after anything was authored or held since, nor past 10 s or half the settlement slack |
| `peer-session/src/log-session.ts:3409-3478`, `log-session-sync.ts:191-199` | Every sync and every peer push refolds every readable domain with its reducers | later (materialize on demand): keep fact checks eager, mark unobserved domains stale |
| `peer-session/src/log-session.ts:2957-2967` `#refold` | Any authority change refolds every domain | later: mark stale, fold on observation |
| `peer-session/src/log-observations.ts:459-500` `PageFollower` | Boots a full session of the source log and folds all its public domains to read one outbox topic | later: observe only the outbox domain |
| `peer-session/src/replica-kernels.ts:174-193` (v2 `ApplicationSession`) | Observation evidence is re-verified by replay on every refresh | kept for the v2 session; page logs verify observations on first use |
| `peer-session/src/log-observations.ts:121-137` | The first `get(name)` re-verifies every stored packet | later: verify per packet on first use |
| QuickJS load at open (`materializer/src/quickjs-sandbox.ts:990`) | Loads the QuickJS Wasm when the sandbox is built | kept: a page has one domain and folds it at once; the load is shared |

### Content

| Site | What happens | Status |
|---|---|---|
| `peer-session/src/log-session-checkpoints.ts:74-137` `contentClosure` | A public checkpoint inlines up to 2 MiB of content its state names: process checkpoints, memory, programs (U1) | fixed (DX14j): public checkpoints carry references only |
| `peer-session/src/log-session.ts:1616-1660` `#fold`, `materializer/src/quantum.ts:351-411` | Resuming a process loads its whole memory image, node by node (U2) | fetches fixed (DX14j); page-level hydration follows [lazy memory](LAZY_MEMORY.md): Wasm that polls fuel unwinds at poll sites (option B) with recent dirty pages prefetched, Wasm that polls I/O restarts (option A), behind a measured gate |
| `materializer/src/derivation-table.ts` `#descriptor` | A trusting replica missing a step's descriptor faulted it in through the fold, which fetches all it links: the program too | fixed: a replica that may take claims fetches the descriptor node alone, and before it runs the step itself fetches what the descriptor names with all it links, in closure answers. A replica that executes everything fetches the descriptor with its program in one closure answer (DX14q: fetching it alone had cost an executing replica one request per level) |
| `peer-session/src/log-session-derivations.ts` `verifyForRelease` | Verifying a claimed answer outside a fold had no way to fetch the program or state the run reads; it worked only because the fold had fetched them already | fixed: verification faults content in as the fold does |
| Disproved claims | A replica that overturned a claim trusted it again after a reopen, until it verified again | fixed: the session keeps each disproof in its store (`dc/`) and never takes that claim again; a sibling tab takes it at its next `syncFromStore`, drops an answer it took from that claim and folds the domain again |
| `peer-session/src/log-session.ts:1170-1241` | Concurrent folds fetch the same nodes twice (U2) | fixed (DX14j): one in-flight map (`requestContent`); every request is counted, and an answer joined from another request is cut to the nodes asked for |
| `materializer/src/wasi-proc-v3-vfs.ts:117`, `vfs.ts:248,271,288` | Reading one file under `/pkg/<name>` fetches the whole package | later: mark per-file roots, so a miss fetches the file's tree |
| `peer-session/src/log-application.ts:931` `content.has` | Fetches the target's whole linked closure to answer yes or no | fixed: the root node alone answers |
| `peer-session/src/log-application.ts:925-930` `content.get` | Fetches the whole closure before reading | fixed for ranges (U14): `content.get(ref, { offset, length })` fetches only the nodes on the path to those bytes (`LogSession.readContentRange`). A whole read still fetches the closure in one batch, since it reads every node |
| `peer-session/src/log-builtin-hints.ts:217-233` `#scan` | Fetches every module the import map names, for every binding, observed or not (U5) | fixed: each module the walk reaches is fetched alone |
| `peer-session/src/log-builtin-hints.ts:217-221` | Prefetches the machine emulator for every machine binding under `trust` (U6) | fixed: only under `execute`. A trusting replica fetches images for its own recent runs, or when the service asks |
| `peer-session/src/log-builtin-hints.ts:142-160` `afterSync` | Treats `attest` as "runs machines" and prefetches images for others' tail commands (U7) | fixed: only `execute` fetches images for others' tail commands |
| Machine checkpoints (`materializer/src/machine-bridge.ts`) | Name no working set, so a lazy resume cannot prefetch the right pages (U8) | fixed: a run records the pages it touched and its claim names them as advice (`context.hotPages`); a run here prefetches them first, one request per tree level (option D in [lazy memory](LAZY_MEMORY.md#machines-recorded-working-sets)) |
| Shared feeds (U12) | A chat or agent feed that shares a topic with other traffic reads its whole history on every change | fixed: `finalCommands` bisects to its place, `history` has `tail` and a cursor, so a change costs only what is new |
| `peer-session/src/log-application.ts` `onChange` | `changedTopics` names every topic of a changed domain, not only those whose state changed | fixed: compare immutable values, bindings and last accepted writes per topic |
| `defaultSaveData` | Ignores `2g` and `slow-2g` (U11) | fixed |
| `peer-session/src/log-application.ts:3202-3215` `#startFromCheckpointsNow` | Downloads the checkpoint of every empty domain at boot | later: per domain on first observation |
| `peer-session/src/log-session.ts:911-945` `#applyNewBindings` | Fetches every bound program as soon as the binding is known | later: on the first fold that runs the topic |
| `peer-session/src/log-session.ts:1646-1658` fold read-ahead | Up to 24 sibling nodes, 512 KiB, 16 windows per fold | kept: bounded, and it saves round trips |
| `peer-session/src/content-fetch.ts:20` `CONTENT_TREE_FETCH_LIMITS` | Whole-tree fetch up to 1 GiB for readers that read whole trees | kept: a toolchain is read whole by its run; the bound is the largest toolchain |
| `peer-session/src/http-sync.ts:598-609` | The server adds a bounded subgraph to a CAS answer | kept: bounded by the answer's size limits |

### Materialization and notification

| Site | What happens | Status |
|---|---|---|
| `peer-session/src/log-application.ts:958-972` `onChange` | Computes the state root of every domain on every change, with or without listeners | fixed: `change.revision` is computed when a listener reads it |
| `peer-session/src/log-application.ts:1159` `readView` | Clones every topic of every domain | fixed: shared snapshot pages and copy on access |
| `peer-session/src/live-view.ts:104` | A live view re-derives on every change and cannot pause (U12) | fixed: `pause()`/`resume()` re-derive once on resume, `onChange(listener, { topics })`, and `history({ topics, tail: true })` with a cursor for only what is new (U12) |
| `peer-session/src/log-session-persistence.ts:79,92` | Reopen checks every fold snapshot and rebuilds every domain | later: restore the observed domains first |
| `peer-session/src/log-application.ts:3311` `#checkpointIfDue` | An admin device exports a checkpoint every 256 final facts per domain, verifying every claimed answer | duty, kept; its verification follows the policy (DX14j U3) |
| No counters or attestation API (U13) | Apps and tests instrument `WebAssembly` globally | fixed: `costs()`, `attestation()`, `verify()` (`peer-session/src/log-costs.ts`) |

## Plan

1. Done: counters, attestation state, explicit verify and the lazy-against-eager harness.
2. Done: leases (`session.demand`), an `act` lease resolving pending steps and keeping its
   domain's fold moving, machine prefetch for acted-on topics, on DX14j's per-topic `verify` and
   `deferUnclaimedMs`. `LazyReplicas.tla` now releases leases too. Done after it: previews
   (`app.previews`, below).
3. Done: disproved claims are stored, so an overturn survives a reopen.
4. The fix-now items above, each with a test and, for a guard, a mutation. Done: U5 to U7, U11,
   U12, U14, `content.has`, the lazy change revision and proof adoption from package nodes.
   U9 (the lazy zk verifier and simulation reuse) is done too.
5. Machine working sets (`hotPages`, option D in [lazy memory](LAZY_MEMORY.md)): done. Next, the Wasm
   options behind a measured gate: one notebook cell with and without, comparing run time, code
   size and nodes fetched.
6. Proofs carried by facts and given to the derivation tables.
7. Claimed continuation steps (`ContinuationConsent` and `ContinuationPrefixes` change, with
   mutations).
8. Later: builds as claimed derivations (DX14), domains folded on observation, an on-log
   verification floor.
