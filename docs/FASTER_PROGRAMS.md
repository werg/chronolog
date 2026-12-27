# Faster programs: what to change in how Chronolog runs Wasm

Status, 2026-12-25: A, B, C and D are in place, and so are the limits but one. **E is in place for one-shot runs** and their
proofs, and for long-running jobs. In a one-shot run processes compute at the same time, in workers. Two smaller changes came before these: programs stay ready for longer
([WASI_PROCESSES.md](WASI_PROCESSES.md), "A program between its steps"), and a small step is noted instead of saved
([WASI_PROCESSES.md](WASI_PROCESSES.md), "What a step saves").

Nobody has data to keep yet, so there are no two formats side by side: each change replaces what was there.

## In short

| | Change | What gets faster | Recorded results change | Proof program changes | State |
|---|---|---|---|---|---|
| A | The rules are the program's meaning, not one emitted module | Nothing by itself; B, C and E need it or get easier | The journal's `metered` field | Yes | In place |
| B | Fuel is written back before a memory access no more | Loops of loads and stores: 15 % | No | No | In place |
| C | 128-bit SIMD | numpy, compression, hashing, text search | Only of programs refused before | Yes | In place; no program of the image is built with it yet |
| D | Page checks end once all pages are there, in public domains too | Resident programs in public domains | No | No | In place |
| E | One kind of process | Shells, pipes, `configure`, `make -j`, cold starts | Yes: PIDs, order of effects, fuel shares | Yes | In place for one-shot runs |

## What must stay true

1. Every device gets the same results, fuel and checkpoints for a step, whatever it holds, however many workers it has and
   whichever browser it is.
2. A run that can be proven today can be proven afterwards.
3. No device waits for another to have a result it can compute itself.
4. Trust in claims, warm instances, memos and checkpoints stays. A change that is faster warm and slower cold is measured
   in both and says so.

## A and C. The rules, and SIMD

[WASM_RULES.md](WASM_RULES.md) says what a program means: which modules are refused, what each instruction costs, call depth,
NaN bits, `memory.grow` and outcomes. A receipt names the module and those rules, never the bytes an engine made of the
module. The tables are in [`wasm-rules.ts`](../packages/materializer/src/wasm-rules.ts) and, for the proof program, in
[`meter.rs`](../proofs/system/core/src/meter.rs).

`proofs/system/fixtures/rules-corpus.json` holds small modules with the outcome, output and fuel of each, among them every one of
the 236 SIMD instructions on numbers at their limits and on NaNs with odd bits. The metered module, the pausing pass in its
forms and the reference guest's engine all run it: `packages/verify/src/wasm-rules-corpus.test.ts` and the tests of
`proofs/wasi/host`. A new rule or instruction gets a case there first
(`npx tsx tools/generate-wasm-rules-corpus.ts`).

A NaN is made canonical only where its bits are read. A local that only arithmetic writes and reads (`sum = sum + a[i] * b[i]`) is
cleaned where it leaves for memory, a call or a frame. A value that may have come from memory keeps its bits.

Node 24 on a DGX Spark (`bench/pausing/pass.ts`, 2026-12-24):

| ms | plain | cleaned after each operation | the pass |
|---|---|---|---|
| Scalar dot product | 4.2 | 14.3 | 4.5 |
| The same with SIMD | 1.0 | 4.4 | 1.2 |
| Search for a byte, scalar | 13.8 | 15.3 | 15.1 |
| The same with SIMD | 1.3 | 1.4 | 1.6 |

**Left to do.**

- Build with it what gains from it, each with a number before and after: OpenBLAS kernels and numpy's loops, zlib and zstd, SHA-256 and
  BLAKE3, ripgrep's search. A kernel that gains under a fifth keeps its scalar form. The compiler's own vectorizing is switched on for
  packages where it pays, not for all: it makes code larger.
- A jet refuses a module with SIMD, and the reference guest proves it. wasm2c writes SIMD as SIMDe calls, which would have to be pinned with
  the jet.
- The corpus on ARM browsers. On x86-64, Chromium 158, Firefox 159 and WebKit 27.2 all pass 32/32 cases × 5 forms (`node tools/test-wasm-rules-browsers.mjs`; Chromium uses the full `chromium` channel because Playwright's `chromium_headless_shell` 158 crashes on Wasm OOB traps on Linux 7.0).

## B. Fuel after a crash

A function counts fuel in a local and no longer writes it to the global before each load, store, division and truncation. When a
program traps there, the count is lost. The host then runs that step again, from the checkpoint before it, in a form that does write it each time,
and takes fuel, outcome and output from that run. That form is made at a program's first crash. If the second run does not
end in a trap or without fuel, the engine is at fault, and the step ends as a fault of the device, never as an outcome.

| ms, Node 24 on a DGX Spark | with the write | without |
|---|---|---|
| Loop of loads and stores | 24.5 | 20.7 |
| The same with page checks | 34.3 | 28.6 |
| Loops of calls, of numbers, of indirect calls | | the same within 2 % |

[OWN_PAUSING.md](OWN_PAUSING.md), "Fuel in a local", has numbers for CPython. On x86-64 (`bench/pausing/browsers.ts 4`, 2026-12-25):

| ms (unguarded pass, x86-64) | Chromium 158 | Firefox 159 | WebKit 27.2 |
|---|---|---|---|
| `dotScalar` / `dotSimd` | 5.7 / 1.1 | 17.0 / 5.0 | 16.0 / 6.0 |
| `scanScalar` / `scanSimd` | 19.2 / 1.2 | 28.0 / 3.0 | 18.0 / 2.0 |
| `memory` (plain / unguarded / exact traps) | 29.7 / 31.9 / 29.8 | 31.0 / 33.0 / 43.0 | 28.0 / 32.0 / 35.0 |

## D. Page checks end once the pages are there

A cold program starts before its memory is there and checks each access for a missing page. Once it has all pages it goes on in a form
without checks, in every domain:

- In a public domain the first steps stay in the form with checks. The pages they touch are the advice for other devices' cold starts;
  later steps give none and readers keep the last.
- While a program waits after a saved step, what it lacks is loaded from this device's store — and from the remote host via `fetchNodes` when pages live only remotely — 64 pages at a time and never for longer than a slice of the thread, for memories up to 256 MiB (`wasm-lazy-memory.test.ts`).
- Both forms import their memory, so the second is a new instance on the same memory. Nothing is copied. It also happens within a
  step when its last page arrives.
- Without checks a save has to find what changed. Up to 128 MiB it compares with a copy of the last saved memory. Above that it keeps 16 bytes for
  each page ([`page-marks.ts`](../packages/materializer/src/page-marks.ts)).

Lines typed into CPython in a public domain (`bench/pausing/session.ts --public`, the same machine, the median of 15): `x = 1` takes 1.3 to
1.5 ms, before 2.7 to 2.9; one that makes a dictionary of 20,000 strings 10 to 11 ms, before 13 to 15. A step so large that it is saved takes as long as before.

**Done.** Pages that only a host has are now also loaded in the background via `fetchNodes` once a step parks on a saved checkpoint (stopping cleanly if the instance is taken or the host is offline).

## E. One kind of process

One-shot runs (a command in a fold or a derivation) and long-running programs (shell, Python, server) have the same processes, on one
schedule ([WASI_PROCESSES.md](WASI_PROCESSES.md), "Processes as POSIX programs expect" and "A long-running job"):

| | One-shot run | Long-running job |
|---|---|---|
| Can stop and go on | Where it waits. Lacking content still starts the run over (up to 256 times) | Yes, also at the end of a step |
| `fork`, pipes, any depth | Yes | Yes |
| How many | 4,096 at a time | The same |
| A fact | One for the run | One for each step of the job |
| At the same time | Never | Never |

### The process

A process is an instance of the pausing form with its frames, descriptors and PID. Every one can stop at every place. The pausing form
costs nothing for that: without page checks CPython runs in 1,440 to 1,510 ms with it and in 1,430 when only metered
([OWN_PAUSING.md](OWN_PAUSING.md)). A run's first program that has no call to start or wait for another runs whole, as do the few that the
pass refuses; what such a one does where it waits is in [WASI_PROCESSES.md](WASI_PROCESSES.md).

A **job** is a tree of processes with a scheduler, its pipes, its `/tmp` and its budget. A one-shot run is a job that is run until it
ends. A resident process is a job that is run until it waits for something outside or its slice is over, and is then
saved: a checkpoint of a job has the checkpoints of its processes and the scheduler's queue.

### The schedule is part of the result

Programs can tell in which order things happen: by files both write, by `waitpid(-1)`, by `poll`. So one order is
the right one, and it is defined without a clock or a device:

1. One process runs at a time. A process runs until it waits, ends or has used a **turn** of 100,000,000 fuel.
2. `posix_spawn` and `fork` run the child first; the parent is put at the head of the queue.
3. A process that waits leaves the queue. What it waits for puts it at the end: bytes or room in a pipe, a child's end, input,
   a signal. If one event wakes several, in the order of their PIDs.
4. A process whose turn is over goes to the end.
5. Lacking content is no event. The device fetches it and goes on at the same place; the schedule does not show it.
6. PIDs come from the job's one counter in the order of the spawns.

Child first is what a one-shot run did before, so for a tree without waits nothing changed but that it works in more cases.
A job in which nobody can go on and nothing outside can help is a deadlock: it ends with an outcome of its own
(`wasi:deadlock`) in a one-shot run, and waits in a resident one, where a signal can come.

**Fuel** is charged to the job. A process with a limit of its own (`tool.limits`, `spawn` with fuel) has the lesser of it and
what the job has left when the turn begins.

### At the same time, with the same result

Between two host calls a process works on its own memory and nothing else. No other process can see how far it is, and nothing another
does can change what it computes. So it may compute in a worker while others run, and nothing has to be guessed: **the order belongs
to the host calls, and the scheduler still answers all of them, one at a time, in the order of the schedule.**

A process that is **away** has its instance (memory, globals, frames) in a worker. Its descriptors, and the drive, pipes, `/tmp`, topics and
fuel of the job, stay with the scheduler:

1. The worker ([process-workers.ts](../packages/materializer/src/process-workers.ts)) computes up to the next host call. It sends the call's name and arguments, the bytes the call reads, and the fuel used since the last.
2. When it is the process's turn, the scheduler charges that fuel and answers the call, as it does for a process that is here: with the
   same functions, on a memory that holds the bytes sent. What they write to that memory goes back with the result.
3. Where the process's turn ends (after 100,000,000 fuel, counted from where its last one ended), the worker notes the fuel and the size of the memory and
   goes on at once with the next turn. The scheduler takes the note when it gets there.

A call can be answered only in its turn, so a process that is away waits at each. One that computes for several turns between
two calls is that far ahead, and it does not matter which of them is slow. Nothing is thrown away, no reads are recorded and no memory is copied but once on the way out.

- **Who goes away.** A process that has used up a whole turn while others were ready, as compilers do and `sh` and `make` do not. One that then makes many calls for
  the fuel it uses comes back: a call costs a message each way.
  A process that calls `sched_yield` goes at once: nobody owes it an answer, so what comes next it can compute while others have their turns. A program that
  splits its work reads what each part needs, yields, and computes: then all parts compute at the same time from the start, not each a turn after the last.
- **How a worker waits for an answer.** The engine suspends the program at the call (`WebAssembly.Suspending`, as for lacking content: Chrome 137, Firefox 153,
  Safari 27, Node 24). Without that all processes stay here. No program needs another build for it.
- **What goes back and forth.** A call takes the bytes along that it may read or write (`TOUCHED`; of one that is not listed there, the whole memory), and only those that
  changed come back. The worker gets the compiled program, so nothing is compiled again.
- **Fuel limits.** The scheduler charges in the order of the schedule, so the limit is reached at the same turn. The process ends there, and how far its worker got does not show.
- **Traps and ends** are messages like calls, and count when the scheduler gets to them.
- **`fork`** is a call at which the process comes home: its frames and memory do, and it makes the call again here. So are `dlopen` and `dlsym`. The libraries a process has loaded go along with it, there and back.
- **Budget of the device.** As many workers as `ComputeEnvironment` allows less one, at most three in a browser and none on a phone. The worker that has the run starts them, the
  first when a process could go, and a process only goes to one that is up: no run waits for a worker to start. After 30 seconds with nothing to do a worker ends.
- **A worker that dies** takes nothing with it: the run is made again without workers.
- **Long-running jobs.** *Open.* A step ends within a turn, and the checkpoint has each process as it is there. A worker that is ahead is past that. So in a job a worker
  may start a turn only if it is sure to end within the step: the fuel of all turns before it fits too. *Open:* what a process started in between does to that.

`make -j8` is the case to aim for: each compiler computes for many turns, and all are ready. `configure` is the other: hundreds of small processes one after
the other, where the gain is that no process starts over and nothing nests.

### Between a job and the log

A step of a job is one fact, whatever its processes did. The process table (`proc-tree`) keeps one row for the job, which lists its live
processes for `ps`. A process with a session of its own (`setsid`, a server started with `&` from a shell that ends) stays in the job, which
goes on after its first process for as long as that one does.

A step is noted (what it was given, no memory) while the job has one process. *Open:* the same for a job of several, if none of them read
or wrote outside it.

### Proofs

The reference guest runs the same schedule (`proofs/system/core/src/schedule.rs`), one process at a time. wasmi suspends a call when a
host function traps and resumes it (`call_resumable`), so a process that waits is a suspended call, and nothing nests in the
guest either. `fork` cannot copy a suspended call: the guest runs the program again up to the `fork` with the recorded answers of
its host calls. That is slow for a program that forks often. A turn's end is a stop between two instructions, which the guest
does not know: it refuses a run in which a process used a whole turn while others were ready. A jet still proves runs of a
single program.

### Limits after that

| Limit | Before | With E | Why there is one |
|---|---|---|---|
| Processes alive in a job | 1,024, or 16 per step | 4,096 | A table of a job is read as a whole |
| Processes in the life of a job | 128 without POSIX processes | None but fuel: with POSIX processes a start costs 1,000,000 | |
| Depth of the tree | 16 or 64 | None | Nothing nests on the engine's stack |
| Memory of a job | 1 GB above the program's | 4 GB. The youngest process ends when it is more. A device keeps 32 instances, and of the other processes only the pages they wrote | Must be the same on each device |
| Restarts for lacking content | 8 and 256 | None: it goes on (not built: 256) | |
| Slices of children per fact | 8 | None: the step's fuel | |

A device without room for a job that is within its limit says so as a fault of the device, and takes another's result if there is one.

### What was tried

- A small runtime of its own for jobs (2026-12-24) knew only `/tmp` and pipes: no drive, topics, terminal or network, a clock at 0 and
  no random bytes. Its scheduler and model were the start of the ones that are there.
- A resident runtime on the same scheduler (2026-12-24) lost what the present one can: a program that opens libraries did not start
  (Python), and a job was never kept between two steps, so each step read and wrote all of its memory. The one that is there began with these.
- Guessing (2026-12-24): processes ran on copies ahead of their turn, with their reads recorded and checked later. It needed a second way through every
  call, and threw work away when two processes met. The above needs neither.

### Steps to it

Each lands by itself and leaves the tree working.

1. One-shot runs of a single program on the pausing form; lacking content pauses. `MAX_STOPS` and starting over go. *Open.*
2. The scheduler as a pure state machine (`process-schedule.ts`: events in, next process out), with a bounded model (`ProcessSchedule.tla`):
   no lost byte, no process that waits for what has happened, no fuel past a limit. *In place.*
3. Children of one-shot runs through it. Nested calls and their limits go. *In place*, but for `chronolog_proc.spawn`, whose answer is
   the whole output of what it runs: it runs a job within the call.
4. Long-running jobs through it: checkpoint of a job, `fork`, one row and one fact a step for the whole of it. *In place.*
5. The reference guest. *In place.*
6. Processes in workers. *Done for one-shot runs.* Eight processes that compute take a third of the time on a machine with 16 threads.
   Open: long-running jobs, whose steps end at exact positions.
7. The shell: a pipeline and `&` in the OS's shell use `fork` or `posix_spawn` freely, bash from the image without patches. *Open.*

### Tests

- The schedule: for random trees of small programs with pipes, files, `waitpid(-1)`, `WNOHANG`, `poll` and signals, the same output, fuel
  and checkpoint one-shot, in slices of any size, warm, cold, with content that comes late, and with 1, 2 and 8 workers.
- With workers: two processes that both compute and then write one file, a sibling that fills a pipe, a fuel limit that is reached while a worker is
  ahead, a trap and a `fork` in a worker. Each as without workers, also when a worker is made slow.
- Interrupted: the device goes away in the middle of a step; the next one goes on from the last checkpoint with the same result.
- Real programs: bash scripts of the image, `configure && make -j8` of GNU hello and ed with the same bytes twice, the Python tests of
  `subprocess`.

**Expected.** `configure` of hello: the share of time spent on starting over and nesting is to be measured first. `make -j8` on a
device with 8 workers: a third of the time of `make -j1` or less.

## Small limits

Compiled programs and the answers of pure runs are kept by their bytes now, not by their number. Two are left:

| Limit | Now | Proposal |
|---|---|---|
| Fuel a device repeats to go on from a noted checkpoint | 500,000,000 and 32 steps | Measure: the fuel that takes a phone 200 ms |
| Compiled code between page loads | Not kept by us | Measured on x86-64 with 1.3 MiB `sqlite-cas.wasm`: raw `WebAssembly.compile` takes 3.8 / 15.0 / 5.0 ms (Chromium 158 / Firefox 159 / WebKit 27.2) vs 8.2 / 17.0 / 13.0 ms via Service Worker CacheStorage `compileStreaming`. Baseline JITs already outpace Service Worker IPC; keep direct `compileStreaming` from HTTP/CAS without a Service Worker cache layer |

## What it costs to leave it

E changes the rules, receipts and recorded fuel. Today that means making test pages anew. Once there are users it means keeping
the old proof program and the old scheduler running for good. So E should be in place, or decided against, before the first
real pages are made.
