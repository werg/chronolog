# Shared work accounting for continuation experiments

The source-only [continuation work meter](../tools/prototypes/continuation-work.mjs)
separates three quantities needed by a multi-instance Wasm machine:

1. **One hard work cap for the transition.** Kernel execution, user execution,
   host operations, restoration and snapshot preparation all debit this cap.
   Calling another instance, entering a syscall or creating a task does not
   create another allowance.
2. **A soft machine pause allowance.** Kernel, user and host work request a
   checkpoint after this allowance. Restoration and snapshot work consume hard
   budget but do not consume the soft allowance: reconstructing a large memory
   image must not make every next transition yield before executing guest code.
3. **A persistent scheduling slice for each task.** Only that task's user work
   advances its slice. Machine checkpoints preserve the spent slice and pending
   preemption request. The adapter acknowledges a slice only after its pinned
   guest scheduling entry has serviced the request.

This is experimental infrastructure for the real Linux continuation gate. It
does not add an accepted derivation profile, change `standardFuel`, or give an
ordinary WASI process a resumable stack. Its counters become meaningful only
with pinned instrumentation and a host adapter that charges every supported
operation. The surrounding runtime remains responsible for complete state,
pending host frames, rewind handling, safe points, and failure atomicity.

For native fixtures, guest charges come from the shared
[bytecode instrumenter](../packages/materializer/src/wasm-instrumentation.ts)
and [pinned native continuation compiler](../tools/prototypes/compile-native-wasm-continuation.ts),
which retain the existing instruction schedule. This helper records those costs;
it does not define another instruction schedule or transform guest code. The
adapter shares one imported fuel ledger across kernel and user instances,
attributes its decreases at polls and module/host boundaries, and charges host
work exactly once against that same remaining budget. Weighted call-depth state
belongs to each task's complete kernel/user call chain and is retained separately
from this accounting helper.

## Source-only API

```js
import { createContinuationWorkMeter } from '../tools/prototypes/continuation-work.mjs'

const policy = {
  fuelPolicy: 'per-transition',
  maxFuel: 100_000,
  taskSliceFuel: 20_000,
  maxCounterBytes: 32,
  maxTasks: 128,
}
const work = createContinuationWorkMeter(policy, previousAccounting)
work.beginTransition({ quantumFuel: 10_000 })
work.debit({ kind: 'restore', units: restorationCost })

// Every kernel/user instance and host wrapper shares this exact meter.
const action = work.debit({ kind: 'user', units: segmentCost, taskId: 7 })
// action.yieldRequested asks the adapter to save the whole machine at its
// safe point. action.taskPreemptionRequested asks the guest scheduler to
// service task 7; it does not authorize the host to dispatch a different task.

work.debit({ kind: 'snapshot', units: snapshotCost })
const usage = work.finishTransition()
const nextAccounting = work.snapshot()
```

The five debit kinds are `kernel`, `user`, `host`, `restore` and `snapshot`.
Units must be nonnegative safe integers; user debits require an explicit numeric
task ID. IDs are safe integers at least `-1`, permitting a distinguished
bootstrap context. The policy limits the number of tracked user tasks, while
integer IDs provide a fixed metadata bound. No task removal or counter
compaction is implemented in this experiment.

`task(id)` returns exact BigInt cumulative user work, work spent in the current
slice, completed-slice count and the current preemption request. The task record
survives instance replacement, kernel reentry and any number of machine pauses.
`acknowledgeTaskSlice(id)` requires an exhausted slice and an active transition;
calling it resets only that slice. It is an adapter operation, not a guest import.
The meter does not independently prove that Linux accepted a preemption request.

`finishTransition()` returns the work of that bounded transition and the
cumulative work of the prefix. `snapshot()` is available only after successful
completion or before the first transition. Its plain JSON contains exact
decimal counters, sorted task records and the complete fixed policy. Returned
objects do not alias live state. Restoring copies and validates the input,
including accounting conservation, task order, count bounds and counter sizes.

## Failure and resume rules

Both `per-transition` and `lifetime` policies are supported. The former renews
the hard allowance only after a successfully finished transition. The latter
also bounds cumulative work across all restored transitions. The hard cap,
scheduling slice, counter bounds and task limits cannot change on resume. The
soft allowance may change because it affects the next machine checkpoint,
not the already spent guest scheduling slice.

Hard exhaustion, invalid debits, task/counter overflow and invalid lifecycle
operations poison the candidate meter. It cannot then finish, begin another
transition or export a successful accounting snapshot. The caller must discard
its staged machine state and retry from the preserved predecessor. The meter
does not roll back memory writes or external calls made by an adapter.
Transition and debit commands must be plain records with the documented fields
as own data properties. Missing commands, extra fields, accessors and throwing
proxy traps fail closed without invoking argument getters.

The soft boundary does not interrupt an operation. The adapter reaches an
instrumented safe point, records its exact pending leaf, unwinds, and returns a
complete machine continuation. On replay, the adapter must recognize that same
already-paid leaf and skip its duplicate debit. There is deliberately no generic
`rewinding: true` or `skipCharge` flag: an arbitrary caller assertion must not
become an accounting bypass. Unwind, rewind, restoration and serialization costs
need their own bounded, pinned accounting in the enclosing profile.

This meter does not constrain the maximum distance between safe points. Nor does
it compute source transformation cost, engine RSS, implicit compilation work or
an exact serialization cost. Those depend on the qualified transform and adapter.
The soft allowance must leave enough hard-budget room for the largest supported
segment, pending host operation and checkpoint preparation. Exhausting that
reserve fails the transition; it does not mint a partial continuation.

## Evidence and authority

The [Layer 3 tests](../packages/verify/src/continuation-work.test.ts) exercise
shared-cap exhaustion across kernel/user/host calls, lifetime versus renewable
caps, restoration overhead, alias isolation, policy substitution, malformed
accounting, task limits and counter exhaustion. Generated work traces preserve
the same cumulative guest/host work and task scheduling state under varying
machine pause schedules, including fresh meter reconstruction at each boundary.

The bounded [TLA+ model](../specs/tla/ContinuationWork.tla) checks aggregate
accounting across instance switches and task-slice conservation across pauses.
Its [test](../packages/verify/src/continuation-work-model.test.ts) also refutes
mutations that refill the hard cap per instance or refill a task slice at a
machine checkpoint. This is a finite abstraction of accounting, not an unbounded
proof of the compiler, Linux scheduler or complete host implementation.

None of these checks proves that received machine state has legitimate ancestry
or grants effect-release authority. Production integration still binds its
accepted seed and trust policy, verifies the required computation tail, and uses
the log's authorized adoption/release boundary. The default page-log checkpoint
policy is unchanged: authorized owner/admin checkpoints can be accepted without
unconditional replay from genesis. See [the continuation trust
contract](WASM_CONTINUATIONS.md#checkpoint-identity-and-trust).
