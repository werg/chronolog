# Independent owners, scoped interpretation and atomic publication

A Chronolog log is one authenticated application owner. Reducer topics are components of that
owner; one signed command can update them atomically through the existing `TopicKernel`. Distinct
logs have distinct genesis identities, authority, command identities, keys and replay state.
Encryption groups control visibility within a log, not ownership or transaction authority.

## Shared hosting

`ApplicationSpace` from `@chronolog/peer-session/space` manages several independent logs over one
physical store and device. `acquire(logId, options)` returns a lease containing the ordinary
`ApplicationSession` and an idempotent `release()`. Concurrent acquisitions of one owner share its
opening and session. Different owners retain independent work queues. Releasing the last lease
closes that owner; reacquiring waits for its close before opening it again. `space.close()` closes
all managed sessions without taking ownership of the supplied device.

The verified genesis determines the owner identity. An application alias is not an authority or
storage grant. Conflicting aliases or runtime options for an already hosted owner are rejected.
Existing CAS log grants apply even when private bodies are physically deduplicated: knowing a hash
or holding another owner's linked object never grants that owner's private bytes. Reusing the same
signed request handle in two logs gives two independent requests.

## Explicit private interpretation

A private custom interpreter runs once over public facts and once for each available encrypted
group over public facts plus that group's signed facts. All executions use the same pinned
interpreter and metered sandbox. The interpreter receives an explicit `{ logId, owner, partition }`
scope. Its selected public subsequence must equal the independently computed public sequence.
Private subsequences merge deterministically around these public anchors. A group cannot reorder,
remove or introduce public commands.

The ordinary `InterpretationEnvironment.views` and `proposalContext` are public dependencies.
`InterpretationEnvironment.partitions[group]` can supply that group's private `views` and
`proposalContext`. Each execution receives only its own declared view. Private partition inputs
enter the exact interpretation-input commitment, and the scoped semantic profile enters the
kernel definition. General custom programs still retain their original facts when continuation
requires them; no arbitrary retrospective pruning is assumed.

The interpreter's CAS is a fresh closed read view. Its roots are the pinned interpreter, reducer
configuration, explicit visible environment resources and visible fact resources. Public roots traverse public nodes only, even when a private group is running;
only that group's explicit environment and signed-fact roots can traverse private nodes. Traversal is
bounded by nodes and bytes. Missing unused references stay unavailable; an actual missing read
interrupts execution and cannot be caught into a deterministic rejection. Exceeding the host's
view budget reports an unsupported capability rather than an application rejection. Possessing
an unrelated object in a warm host cache cannot make it a hidden input.

Derived contexts are kept per partition. Application calls see their own context, and nested
public control queries receive the independently derived public context. Blind hosts compute only
public inputs. This preserves identical public control state and per-group state for replicas
holding the same visible facts. The shared interpreter module and public dependencies must be
publicly available; private data is supplied through explicit group inputs. Genesis-declared empty groups are evaluated
without requiring a first command, while a blind host evaluates only the public domain. The immutable
`executionEnvironment: 'on-log'` mode excludes host-provided environment inputs and external
observations; custom interpretation in that mode still does not imply prefix stability. A failure in a custom
program still prevents completing that log's application revision. Independent owners can keep
running on their separate queues.

## Atomic changes under one authority

Transactions are an optional capability of the same `ApplicationSpace` and its actual sessions:

```js
const space = new ApplicationSpace({ store, device, transactionDomain: 'shared-owner-authority' })
// Every participating genesis selects the standard quorum verifier with this configuration:
const consensus = {
  members: [device.identity.publicKey], threshold: 1,
  transactionDomain: space.transactionDomain,
}
// Acquire the participating normal sessions, author their operations, then settle the common cut.
const result = await space.commitSettlement({ request: 'transfer-17', owners: [leftId, rightId], throughMs })
const resultView = await space.readSettled([leftId, rightId])
if (resultView.kind === 'settled') {
  try { /* query resultView.capture.owners.get(leftId).view and the other retained views */ }
  finally { await resultView.capture.release() }
}
```

The explicitly selected on-log transaction domain requires one shared signer and rejects a
unilateral ordinary settlement proof. Each participating log verifies its own exact statement
inside the same signed joint intent. The intent binds domain, request, sorted owner list and every
participant statement. Existing session admission still determines eligibility, and the same
kernel executes the originals. No prepared-candidate acceptance store sits beside the sessions.

`commitSettlement` prepares each normal receipt delta, then stages all ordinary admission evidence,
per-owner frontier references and the immutable request receipt under one `AtomicStoreDomain`
fence. One strict `conditionalBatch` publishes them. A failed comparison exposes none of the
staged signature or evidence. Immutable CAS deltas may remain unreferenced after an aborted
attempt; they grant no authority. The signing output stays private until the publication succeeds.

The request receipt survives a lost acknowledgment. Retrying the same request and intent returns
the same decision, while changing its owner list or cutoff fails. A conflicting concurrent
publication returns `stale`; callbacks are not silently rerun. Missing inputs or a session behind
its durable domain head remain pending. A real store change feed lets ordinary sessions ingest
the committed evidence through their existing recovery path.

`readSettled` synchronizes each owner and captures its exact common settlement view. It checks all
captured frontiers against the atomically published owner heads, and retries if the publication
fence changes. Failed attempts release their retained views. A successful result owns leases for
its sessions until release, so closing the caller's prior lease does not invalidate the capture.
Independent local session queries retain their existing provisional semantics and do not claim a
multi-owner atomic snapshot.

The current capability supports 2–32 owners under one explicit single-signer transaction domain.
It requires atomic conditional storage and a change feed; ordinary shared hosting requires neither
extra capability. It does not commit across independent committees. A joint domain also does not
currently expose committee rollover through the transaction API: that would require successor
readiness for the joint intent and a qualified shared-authority handoff, rather than silently
reusing independent per-log decisions.

The lower-level `AtomicStoreDomain` is a strict fenced store primitive with isolated keyspace by
default. The application space explicitly selects shared keyspace to publish existing session
facts. Its callback may stage bytes and private computation only. Publishing messages or external
business effects before the atomic fence succeeds violates its contract. Backends must implement
actual atomic `conditionalBatch`; a sequence of ordinary writes is insufficient.

## Default-path cost

Owner hosting, atomic domains, private custom derivation, witnesses, effect delivery and consensus
are explicit capabilities. The scoped evaluator is loaded only for private custom interpretation.
The ordinary chronological materializer performs no domain-fence transaction, witness collection,
release-journal scan or quorum read. Correct query-cache separation can add legitimate local
cache misses after history-retention changes; it adds no replay to a retained captured query. Its invocation boundary contains a small context-selection
check needed for the shared executor; performance qualification compares public/private replay,
append, late-arrival and query work, including SQL. Benchmarks detect regressions and do not justify
workload-specific production shortcuts.

## Verification

`scoped-owner-interpretation.test.ts` checks private-fact permutation independence, blind-host parity,
private dependency visibility, ambient-CAS isolation and nested public-query context.
`atomic-owner-space.test.ts` uses actual sessions for joint settlement, unilateral-proof rejection,
request identity, lost acknowledgments and retained reads, alongside storage-fence race/crash tests. `application-space.test.ts` exercises two real private
sessions sharing a store and signer, independent request identities, private grants and cold reopen.
`AtomicOwnerDomains.tla` checks a bounded model of publication/crash/read interleavings, with mutation
tests that demonstrate the importance of both write and read fences. The Lean model proves the
corresponding abstract atomic-publication properties over arbitrary traces. These models are
selected abstractions; they are not a whole-stack refinement proof of a filesystem or VM.
