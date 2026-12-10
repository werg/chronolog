# Reentrant native scheduling work

The experimental compiler can stop in a kernel → user → kernel chain. An
interrupt can also deliver a synchronous signal handler before its kernel
entry returns. The handler runs user instructions and may itself reach the
next scheduling boundary. Clearing the task's whole slice on the outer return
loses that work. Marking the outer slice complete on entry instead would turn
a parked frame into evidence that Linux had returned from the interrupt.

[The interrupt meter](../tools/prototypes/continuation-work.mjs) keeps the
hard machine ledger, task counters, transition policy and checkpoint charges
of the earlier meter. Its separate format,
**chronolog-continuation-interrupt-work/v1**, records an ordered stack of at
most 16 reservations for each task. Entering after a paid user poll reserves
the accumulated slice and starts the next debt at zero. Each reservation
names its per-task issue ordinal and cumulative user work at entry. A real
return must name the most recent outstanding ordinal. Only then does the
completed count increment. Returning never erases intervening user work.
Rewinding a suspended invocation reuses its original reservation.

For a task, issued = completed + outstanding. Ordinals increase along the
stack, but need not be consecutive: an inner entry may have returned before
the next one starts. The decoder checks the minimum paid work between issue
ordinals, the exact last boundary when still outstanding, ordered task IDs,
counter bounds and ledger totals. The host must also bind each reservation to
its actual frame, task, image generation and kernel state. The meter alone
does not prove that a checkpoint was legitimately reached or authorize an
effect. The two experimental formats cannot be interchanged.

The [bounded model](../specs/tla/InterruptWork.tla) checks debt conservation
and real returns under nested entries and arbitrary checkpoints. Negative
models lose callback work or clear the interrupt stack. [Generated execution
traces](../packages/verify/src/interrupt-work.test.ts) compare cold-restored
and retained runs across three tasks, including callback debt, LIFO returns,
malformed histories, stale acknowledgments and the nesting bound.
