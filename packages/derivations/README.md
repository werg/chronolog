# `@chronolog/derivations`

Verifiable computation derivations, claims, challenges, sanctions, and disclosure-scoped clean-fork SQLite-CAS reconstruction (`reconstructCleanForkDb`, from `@chronolog/derivations/clean-fork`) that rebuilds only permitted live tables and FTS indexes with zero leaked deleted bytes or freeblocks.

## Asking somebody else for a run (`@chronolog/derivations/runs`)

The formats of [private computing, phase 1](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE1.md#3-formats): a request names a run and who may do it, its input is sealed to that executor, and 40 bytes say what came out.

```ts
import { openOutput, openWork, runRequest, runRequestId, saidOf, sealOutput, sealWork, unitsOf } from '@chronolog/derivations/runs'

// The asker. `store` keeps bytes as content and gives their reference
const { key, draft, box } = await sealWork(work, runId, { maxFuel: 5_000_000, runs: { mode: 'trusted', executor } }, executorKey)
const request = runRequest(draft, await store(box))

// The executor
const opened = await openWork(request, box, mySecretKey, record => runIdOf(readRunRecord(record)))
const said = saidOf(opened.salt, resultOfRun(ran), unitsOf(ran.output, request.maxFuel))
const delivered = await sealOutput(opened.key, runRequestId(request), { output: ran.output, nodes })

// The asker again
const { output } = await openOutput(key, runRequestId(request), delivered)
```

- **Keep `key`** until you have the output. It opens the input and the output, and nothing else does.
- **The executor reads the input.** In a dispute `makeOpening` shows it to checkers too.
- **Units are in clear.** If a program's fuel depends on its input, a guess of the input can be tried against them.
- **The sealing is our own composition** of ML-KEM-768 in HPKE, HKDF-SHA256 and AES-256-GCM, and awaits a review from outside. What is checked by machine is in [`sealed_run.pv`](https://github.com/werg/chronolog/blob/main/specs/crypto/README.md#coverage).

`runs.vectors.json` holds test vectors for a second implementation. After a change of a format, write them anew with `WRITE_RUN_VECTORS=1 pnpm vitest run packages/derivations/src/runs.test.ts`.

## How a run may be done (`@chronolog/derivations/modes`)

How a run may be done, and who can read its input then ([docs/PRIVATE_COMPUTE.md](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE.md) §3.2 and §12.7). The rules are the crate [`rust/private/runs`](https://github.com/werg/chronolog/blob/main/rust/private/runs) as WebAssembly (`@chronolog/derivations/runs.wasm`, no imports), and what its comparisons mean is proved about that Rust.

| | |
| --- | --- |
| `readRuns`, `readTaskRuns` | the form in a request, and in a standing task, where a trusted run names who stands by |
| `readersOf` | nobody, any `k` of these people, or any `k` of a drawn group or of an epoch's keyholders |
| `noWeaker(a, b)` | nobody can read under `a` who couldn't under `b`. Modes have no order, so it may be no both ways |
| `sealFor(floor, runs, draft)` | the only way to a `SealContext`: null below what the person allows |
| `mayFollow(from, to)` | a redo, a replacement, a resharing or a child |
| `shapeOf`, `meetsMinimum`, `claimCounts` | seats from what is to be withstood, a domain's minimum, a claim's mode |
| `offerFor(offers, wanted)` | the first tolerance of a domain's that is enough |

Build: `node tools/build-runs-wasm.ts`, and `--check` for whether that was done. Proofs: `rust/private/runs/prove.sh`.

## Standing tasks (`@chronolog/derivations/standing`)

Standing tasks: runs that somebody else does again and again, while their owner is away. The record of a task, its ids and keys, when a slot is due and whose turn it is, what a slot adds to the run, and the leaf that stands for it. [Private computing, phases 2 to 4, §4](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE2-4.md#4-phase-2-standing-tasks) is the specification. What a run is, and how its output is sealed and claimed, is `@chronolog/derivations/runs`.

```ts
import { runSalt, saidOf, sealOutput } from '@chronolog/derivations/runs'
import { due, freshOf, leafOf, noAct, openTaskWork, recordOf, sealTaskWork, standingTask, taskId, taskSlotKey, turn } from '@chronolog/derivations/standing'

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

The sealing is our own composition and awaits a review from outside. What is checked by machine is in `specs/crypto/standing_task.pv`. **The program `tasks`** ([§4.7](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE2-4.md#47-unpaid-the-program-tasks-in-chronolog)) is the log's side of tasks that nobody is paid for. `./tasks.wasm` is its module, to bind in a domain; its config is `[beatMs, answerMs, owners]`, and an empty list of `owners` lets anybody whose entries get there begin a task. It is built by `tools/build-tasks-program.ts`, and `--check` says whether that was done.

`due`, `changed`, `turn`, `mayAct` and the leaf's text are in Rust too (`rust/private/standing`), and there their laws are proved about that source. `src/standing/*.vectors.*` hold both to what `ref/vectors.py` makes from the document alone; after a change of a format write them anew with `python3 packages/derivations/ref/vectors.py --write`.

## Computing on split data (`@chronolog/derivations/split`)

Runs that three named seats do on shares of hidden inputs, so that none of them sees one: if at most one of the three lies, nobody learns an input, and the asker gets the right output or none. Once two of them agreed on it in the log, the third can't keep it back. Or in a **drawn group**, of which `2c + 1` compute and any `c` may lie, when the data is the asker's own. [Private computing, phases 2 to 4, §5](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE2-4.md) is the specification.

| | |
|---|---|
| `splitRequest`, `splitDraftId`, `splitRequestId` | what is asked, and the ids that follow from it |
| `splitRequestText`, `parseSplitRequest` | the one writing of a request, which its id is the hash of and which the log gets |
| `sealDealing`, `openDealing`, `dealingNames` | an owner's inputs, sealed for the three seats. Every attempt needs a dealing of its own |
| `takeSplitSeat` | a seat: it runs the engine (`splitEngine`, or `workerEngine` with `./split/worker`), talks over the ways it is given (`linkWay`, `streamWay`, `SeatWays`), keeps on disk what a restart needs, and seals its output for the asker. It ends with the hashes of the three sealed outputs, as it heard them, and hands out none |
| `giveSplitOutput` | the seat's sealed output, once the log has the word of two seats for the same hashes |
| `openSplitOutput` | reads the output from any two of the three sealed ones (null for one that didn't come). `{ values, misfits }`: `misfits` is who gave something else than it should. Without `values` two or three were there and didn't fit, or fewer than two opened: try again when another one comes |
| `askingFor` | what to ask a drawn group to withstand in a domain, from its config and what somebody wants, or null if it has nothing for them. Everybody learns what a request withstands. Where a domain offers one tolerance for all it says nothing of who asks. Call it before anything is written: [who learns what](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE.md#128-who-learns-the-tolerance-and-how-to-say-nothing-by-it) |
| `sealGroupDealing`, `openGroupOutput` | the same for a drawn group: the asker's inputs for all its seats, and the outputs from the file of any one of them |
| `nextOfTry`, `stoppedAt` | what a seat of a drawn group says in the log after a run that failed, until the group knows who is out |
| `computing` | which places of the group compute. Seats are told apart by their place in this list |
| `standClaim`, `askClaim`, `seasonEnd` | what somebody proves who stands or asks in a domain with `hidden`, so that the log sees a name and not whose it is. `proveSeat` of `@chronolog/peer-session/zk-seat` makes the proof. [§5.7](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE2-4.md) says what the log's readers learn all the same |
| `seatEntry`, `reasonOf`, `SPLIT_REASONS` | the entry of `groups` that says how a seat ended, and why a seat doesn't go on, in the words that the program takes |

**Nothing goes to the asker before the log says that the attempt is done.** Until then any seat can end it, and the next one may run on other data: one request would have two outputs. The program `groups` ([§6.6](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE2-4.md)) is that log's side. A seat writes `done` with the hashes that it ended with, and `giveSplitOutput` takes those that the program has as agreed on, from its final state. They are never the seat's own: a liar can tell each seat another hash.

**For a drawn group** a `SplitRun` also has `drawn`: who asked, and the names and keys of all seats and who is out, from the final rows `group`, `sits` and `sealing`. `attempt` is the field `tries` of `group`, and the epoch has to be 0. The asker posts the file of `sealGroupDealing` with `share`, the seats `seatEntry`, and one of them `give`. `giveSplitOutput` takes the row `outputs`. 

**If a run of a drawn group fails,** the seats find out who spoiled it, and the next try goes on without that one. For a seat that stopped `seatEntry` gives null. Instead each seat of the group, also one that stood by or is out, calls `nextOfTry` with the final rows `halts` and `told` whenever they change, and posts the entry with its file. As soon as somebody halted the host tells each running seat `stopAt(stoppedAt(halts))`, and leaves it open, since others may still ask it for what it said. Once `tries` has gone up, whoever computes now takes a seat with the new run. All of them need the same `waitMs`. `late` is the host's word that the others had their time: too early it can cost an honest seat its place.

**What a host takes from here:**

| Module | |
|---|---|
| `./engine.wasm` | the engine, which `splitEngine` has in it already |
| `./groups.wasm` | the program `groups`, to bind in a domain. A run's seats have the keys in its row `keys`, as they were when it was asked. The query `groups/config/1`, asked null, gives the config: `[dealMs, runMs, askers, minimum, marginMs, hidden, offers]` |
| `./secret-compiler.wasm` | a WASI program that makes a circuit of a program over hidden values ([secret programs](https://github.com/werg/chronolog/blob/main/docs/SECRET_PROGRAMS.md)) |
| `./secret-programs.wasm` | example programs for it, such as `second_price` |

They are built by `tools/build-engine-wasm.ts`, `tools/build-groups-program.ts` and `tools/build-secret-wasm.ts`, each with `--check`.

Circuit and outputs are named as a log names content (`putBlobDag`), which isn't the SHA-256 of their bytes.

The seat checks the circuit's name and no more: that the dealings are the ones that count and have the `dealingNames` that their entries say, and that the circuit is what the compiler makes of the work, is for the caller. It stops without saying why, and `gone` names whom it was waiting for, which is not blame. **Not here yet:** drawn groups with the data of several or that stay for more than a day, and outputs that go to the log or to another than the asker.

**The protocol over our ring is our own composition and has had no review from outside.** Until it has, use it for your own data only.

Zero native C/C++ builds. Runs in Node.js, browsers, and edge runtimes.
