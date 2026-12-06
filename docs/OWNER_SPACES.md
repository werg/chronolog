# Independent owners and scoped interpretation

A Chronolog log is one authenticated application owner. Reducer topics are components of that
owner; one signed command can update them atomically through the existing `TopicKernel` unless
separated into disjoint partition-scoped consensus domains. Distinct logs have distinct genesis
identities, authority, command identities, keys and replay state.

Within one log, consensus can be scoped to `'public'`, `'log'`, an encrypted key group
(`{ kind: 'group', group }`), or a public topic subset (`{ kind: 'topics', topics }`), so an
application can keep collaborative topics open and eventually consistent while settling financial
or governance partitions under one or more disjoint committees without splitting into multiple logs.
See [partition consensus and independent owners](PARTITION_CONSENSUS.md).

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
kernel definition. General custom `mode: 'derive'` programs still retain their original facts when
continuation requires them; `mode: 'order-key'` and `mode: 'append-only'` programs use incremental
execution and checkpoint folding.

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
observations; general custom `derive` or non-timestamp-primary `order-key` programs in that mode
still report `stability: 'membership'` rather than prefix stability. A failure in a custom program
still prevents completing that log's application revision. Independent owners can keep running on
their separate queues.

## Default-path cost

Owner hosting, private custom derivation, partition-scoped consensus, witnesses and effect delivery
are explicit capabilities. The scoped evaluator is loaded only for private custom interpretation.
The ordinary chronological materializer performs no consensus witness collection, release-journal
scan or quorum read. Correct query-cache separation can add legitimate local cache misses after
history-retention changes; it adds no replay to a retained captured query. Performance qualification
compares public/private replay, append, late-arrival and query work, including SQL. Benchmarks
detect regressions and do not justify workload-specific production shortcuts.

## Verification

`scoped-owner-interpretation.test.ts` checks private-fact permutation independence, blind-host parity,
private dependency visibility, ambient-CAS isolation and nested public-query context.
`application-space.test.ts` exercises two real private sessions sharing a store and signer,
independent request identities, private grants and cold reopen.
`partition-consensus-and-interpreters.test.ts` and `PartitionConsensusAndFastInterpreters.tla` verify
partition-scoped consensus isolation, disjoint multi-committee scopes, private key-group scopes, and
the `order-key` / `append-only` fast-path interpreters. The Lean model (`ChronologCore.lean`) proves
abstract partition disjointness and prefix-stability properties over arbitrary traces. These models
are selected abstractions; they are not a whole-stack refinement proof of a filesystem or VM.
