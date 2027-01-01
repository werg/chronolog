# `@chronolog/standing`

Standing tasks: runs that somebody else does again and again, while their owner is away. The record of a task, its ids and keys, when a slot is due and whose turn it is, what a slot adds to the run, and the leaf that stands for it. [Private computing, phases 2 to 4, §4](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE2-4.md#4-phase-2-standing-tasks) is the specification. What a run is, and how its output is sealed and claimed, is `@chronolog/derivations/runs`.

```ts
import { runSalt, saidOf, sealOutput } from '@chronolog/derivations/runs'
import { due, freshOf, leafOf, noAct, openTaskWork, recordOf, sealTaskWork, standingTask, taskId, taskSlotKey, turn } from '@chronolog/standing'

// The owner. `store` keeps bytes as content and gives their reference
const { key, draft, box } = await sealTaskWork(work, runId, terms, [executorKey, standbyKey])
const task = standingTask(draft, await store(box))

// A seat: 0 is the executor
const opened = await openTaskWork(task, box, seat, mySecretKey, runIdOf)
const at = due(task.when, task.untilMs, n)
if (at !== null && turn(at, task.graceMs, 2, now) === seat) {
  const slot = { n, due: at, rows, receipts: [], carry: null }, slotKey = taskSlotKey(opened.key, n)
  const ran = await run(recordOf(opened.work.record, slot))
  const output = await sealOutput(slotKey, taskId(task), ran)
  const leaf = leafOf({ salt: runSalt(slotKey), task: taskId(task), n, fresh: freshOf(slot), said: saidOf(runSalt(slotKey), resultOfRun(ran), units), output: sha256(output), act: noAct() })
}
```

What §4 leaves open is settled so:

- **The key of the work takes the place of P1's `key`.** The commitment `base` and the body's own key follow from it, so a checker who has it and no more can compare the work with the task.
- **Seat number in a wrap:** one byte after the draft id. All wraps stand in the box in the seats' order.
- **Periods** (`atMost` in each `per`) are counted from 0, as the limits of a right are. A change beyond them makes no slot, and isn't made up for later.
- **An act counts before `due + lateMs`,** and at that time no more, as `ctx.before` asks it. The last standby keeps the turn.
- **An act's hash** is over task, slot and `what`. Its `opening` has that hash in it, so it can't be part of it.
- **A row that isn't there** is read as `null`, and is in `fresh` too.

The sealing is our own composition and awaits a review from outside. What is checked by machine is in `specs/crypto/standing_task.pv`. `due`, `changed`, `turn`, `mayAct` and the leaf's text are in Rust too (`rust/private/standing`), and there their laws are proved about that source. `src/*.vectors.*` hold both to what `ref/vectors.py` makes from the document alone; after a change of a format write them anew with `python3 packages/standing/ref/vectors.py --write`.
