# Faster programs: what to change in how Chronolog runs Wasm

Status: a specification. Nothing in it is built, except where it says so. It covers what is left of the review of
2026-12-24 after two changes that are made: programs stay ready for longer
([WASI_PROCESSES.md](WASI_PROCESSES.md), "A program between its steps"), and a small step is noted instead of saved
([WASI_PROCESSES.md](WASI_PROCESSES.md), "What a step saves").

Nobody has data to keep yet, so there are no two formats side by side: each change replaces what was there.

## In short

| | Change | What gets faster | Recorded results change | Proof program changes |
|---|---|---|---|---|
| A | The rules are the program's meaning, not one emitted module | Nothing by itself; B, C and E need it or get easier | The journal's `metered` field | Yes |
| B | Fuel is written back before a memory access no more | Loops of loads and stores: about a quarter by an earlier trial, to be measured again | No | No |
| C | 128-bit SIMD | numpy, compression, hashing, text search | Only of programs refused today | Yes |
| D | Page checks end once all pages are there, in public domains too | Resident programs in public domains; CPython takes about half as long again with the checks | No | No |
| E | One kind of process | Shells, pipes, `configure`, `make -j`, cold starts | Yes: PIDs, order of effects, fuel shares | Yes |

Order: **B and D, then A and C together, then E.** B and D touch no recorded byte and can land any day. A and C
change the proof program once. E is the large one; its proof program is a second change, made when E's schedule is
settled, not before.

Two things said earlier were wrong and are put right here:

- *"Exact fuel for a crash needs a new rule."* It does not. Fuel is charged for a stretch of code at its start already.
  What costs time is that the count lives in a local, which a trap loses. B gets it back in another way.
- *"NaNs are cleaned after every float operation."* The canonical module does that. The pausing pass already leaves it
  out where the only reader of the value cannot tell ([`wasm-body-walk.ts`](../packages/materializer/src/wasm-body-walk.ts),
  `canonical`). What is left to gain for scalars is small and is part of C.

## What must stay true

1. Every device gets the same results, fuel and checkpoints for a step, whatever it holds, however many workers it has and
   whichever browser it is.
2. A run that can be proven today can be proven afterwards.
3. No device waits for another to have a result it can compute itself.
4. Trust in claims, warm instances, memos and checkpoints stays. A change that is faster warm and slower cold is measured
   in both and says so.

## A. The rules, not one module, are what a program means

**Today.** `instrumentWasmModule` writes a metered module. Its bytes are the definition: a receipt names their hash
(`metered`), and `meter.rs` must give the same bytes. The pausing pass emits other code and has to show the same results,
fuel and depth. So any better way to meter is either not canonical or a change of the proof program and of every receipt.

**Change.** Write down the rules the metered module implements, with a name, `chronolog-wasm-rules/v1`:

- which modules are accepted and with which reason others are refused;
- the charge of each instruction, where a stretch begins, and what a bulk operation costs;
- the depth of a call and the limit;
- the bits of a NaN;
- what `memory.grow` answers, and when a refusal is a fault of the device;
- the outcome of a run, and `fuel.used` for each outcome.

A journal names `module` and `rules` (the name of the rules, a constant of the proof program). `metered` goes. How an engine
follows the rules is its own affair: the runtime uses the pausing pass, the reference guest may go on using `meter.rs`,
a jet binds the module it was translated from in its build record, where that belongs.

The rules get a test corpus of their own: small modules with the outcome, the results and the fuel of each, as data. The
TypeScript engine, the pass in all its forms, the reference guest and the jet each run all of it. This takes the place of
comparing bytes of two rewriters.

**Not part of it.** Receipts for steps of resident programs. The frames of a stop are defined on the source program
([OWN_PAUSING.md](OWN_PAUSING.md), "A frame"), so a guest could go on from one, but nobody has asked for such a proof.

**Done when** the corpus passes in all engines, no code outside an engine reads metered bytes or their hash, and a change of the
emitted code (try it with B) changes no fixture.

## B. Fuel after a crash is found by running the step again

**Today.** A function counts in a local and writes the count to a global before each instruction that may trap, once per
stretch. In a loop of loads and stores that took about a quarter of the time when it was tried
([OWN_PAUSING.md](OWN_PAUSING.md), "Fuel in a local"). It is there for one reason: a trap throws the
local away, and `fuel.used` of a crashed program is recorded.

**Change.** `settle()` stays before calls, returns, stops and `unreachable`, and goes before loads, stores, divisions and
truncations. When a program traps in such an instruction, the count is not known. The host then runs the step again from
where it began in a form that writes the count each time, with the answers of the host calls of the first run, and takes
fuel, outcome and output from that run.

- The second run begins from the checkpoint before the step (a warm instance's memory is spoiled by then) or, for a one-shot
  run, from the start. Both exist: nothing a step does leaves it before it ends.
- Host answers must be the same. All come from the step's inputs, its recorded reads or its own files, so the host is made
  anew. This is what a step that lacked content does already.
- Whether the program had run out of fuel first is decided by the second run too. The first one's count is never read.
- A crash costs the time of one step more. A program that catches crashes does not exist here: a trap ends the process.
- For a child process inside a one-shot run, the whole run repeats today. After E only the child does.
- The exact form is compiled on the first crash of a program. Compiled code of the current pass is that form.

**What it cannot do.** A device could loop: crash, repeat, crash. The second run is the last one; if its outcome is no trap, the
engine is at fault and the step ends as a fault of the device, never as an outcome.

**Tests.** For each trapping instruction: trap in the first and in a later round of a loop, after a call, inside a callee, in a
side module, out of fuel within the same stretch, after a host call with output, warm and cold; fuel and output equal those
of the canonical module. `bench/pausing/search.ts` gets programs that trap (it has some) and compares fuel.

**Expected.** Not known. The two numbers there are do not agree: a quarter was measured for the store in that loop, but in the
table of the same document the loop takes 32 ms in the pass and 31 ms in the plain program (Node 24). So the first step is a build of the pass without the store, measured on
that loop, SQLite, zlib and CPython in Node, Chromium, Firefox and WebKit. If none of them gains 3 %, B is dropped.

## C. SIMD

**Today.** A module with one 128-bit instruction is refused (`simd`). numpy, OpenBLAS, zlib and the hash functions are
compiled without.

**Rules** (`chronolog-wasm-rules/v2`, together with A):

- Accepted: the fixed-width 128-bit instructions. Refused as before: the relaxed ones, whose results differ between
  machines by design, and threads.
- `v128` may be a local, a global, a parameter, a result and an operand at a stop. JavaScript cannot hold one, so an exported
  function or a host import with such a type is refused, and the pass reads and writes `v128` globals and frame slots through
  memory, 16 bytes each.
- NaNs: a float instruction that can make a NaN gives the canonical one in each lane where it does. In code: the value, a
  comparison with itself, and a `v128.bitselect` with the canonical NaN. Instructions that only move bits (loads, shuffles, lane
  reads, `and`, `abs`, `neg`) keep what they get, as the scalar ones do.
- Charges: one per instruction, like scalar ones, but for those that take several machine instructions on x86 or ARM. Which, and
  how much, is measured once on both and written into the rules as a table. A charge need not be exact; it must not
  let a program run many times longer than its fuel says.
- `forbidFloats` refuses the float instructions among them.

**Leaving cleaning out.** A NaN's bits matter where something reads them as bits: a store, a reinterpretation, a call,
a global, a return, `copysign`, `abs`, `neg`, a stop's frame. An arithmetic instruction gives the canonical NaN whichever NaN it
gets. The pass knows this for a value used once. It gets two steps more:

1. **Through locals.** A local that only arithmetic writes and only arithmetic reads (`sum = sum + a[i] * b[i]`) is cleaned where
   it is read as bits. A stop cleans it before it writes the frame.
2. **Never where a value may be either.** A value that came from memory keeps its bits, also if it is a NaN. So where a
   value may be a loaded one or a computed one (a `select`, a join of two ways), the computed one is cleaned at once, as now. Otherwise
   the result would differ from the rules.

So this is an optimization the rules do not mention, and a wrong one is found by comparing with the plain engine.

**What to build with it.** One image, with SIMD: every engine we run on has it. In this order, each with a number before and
after: OpenBLAS kernels and numpy's loops, zlib and zstd, SHA-256 and BLAKE3, ripgrep's search, QuickJS and SQLite
(probably nothing). The compiler's own vectorizing is switched on for the packages where it pays, not for all: it makes code
larger.

**Proof program.** `meter.rs` (or what takes its place after A) learns the instructions. The reference guest uses wasmi, which has a
`simd` feature (seen in 2.0.5); that its results follow the rules is for the corpus to show. The jet goes through wasm2c, which
writes SIMD as SIMDe calls; SIMDe has to be vendored and pinned with the jet, and compiles to scalar code for RV32IM. If
that does not work out, a jet refuses modules with SIMD and the reference guest proves them. **To check first:** that both do, with
one small module, before the image is built with SIMD.

**Tests.** Each instruction with edge values in each lane, NaNs with odd bits included, against a table made from the specification's own
tests; the same in Chromium, Firefox, WebKit and Node on x86 and ARM; stops at each site with live `v128` values; the random
search with `v128`.

**Expected.** To be measured with numpy's matrix product and FFT, `gzip` of 10 MB and SHA-256 of 100 MB. The aim is
half the time or less for the first two. If a kernel gains under a fifth it keeps its scalar form.

## D. Page checks end once the pages are there

**Today.** A cold program starts before its memory is there and fetches a page when it first touches it. For that each access is
checked, and CPython takes half as long again. A private domain's program goes over to the form without checks at a later step. A public
domain's never does (`preferUnguardedWarm`, `partition !== 'public'`), because its steps tell others which pages they
touched, and that comes from the checks.

**Change.**

1. **Go over in every domain.** Which pages a step touches is advice for later cold starts and part of no result. It is
   collected until the program goes over, which covers the cold start it is for. After that a step says nothing about pages, and
   whoever reads the advice keeps the last one.
2. **Fetch the rest in the background.** After a resident program's first step, its remaining pages are loaded, from this
   device's store at once, from a host only after its second step and only up to 256 MB. Nothing waits for it.
3. **Change over without a copy.** The emitted forms import their memory instead of exporting it. Then the form without checks is a new
   instance on the same memory, with the globals and tables carried over and the same frames. It happens at a stop. A step that
   runs for long while the last page arrives is stopped by the host between two instructions, as at the end of a slice, and goes on
   at once.
4. **Say which pages changed.** The marks for noted steps come from the checks too. Without them the next save compares all
   of the memory with the last saved image. That is one comparison per save, and saves are rare now. The image is a
   second copy of the memory; above 128 MB none is kept and pages are compared by hash.

**Limits.** A program whose pages never all arrive (a host is gone) stays in the checked form and is right, only slower.

**Tests.** The change at every stop of a program with pages, libraries, fork and nested frames; the same results, fuel and
checkpoints as with checks throughout; in a public domain, a second device's cold start still gets advice.

**Expected.** CPython's steps in a public domain take two thirds of the time after the first few. `bench/pausing/session.ts`
with a public partition is the measure.

## E. One kind of process

**Today there are two.**

| | One-shot run (a command in a fold or a derivation) | Resident process (shell, Python, server) |
|---|---|---|
| Can stop and go on | No. Lacking content starts it over (up to 256 times) | Yes |
| `fork` | Yes | No |
| Children | Run to their end inside the parent's call, nested on the engine's stack | Processes of their own with a fact per step, if the package has a stoppable build; else nested |
| How many | 128 in all, 16 deep; with POSIX processes 1,024 and 64 deep | 16 a step |
| When a child must wait for a pipe | Refused or answered `EAGAIN` | The parent's step is undone and made again |
| At the same time | Never | Never |

Each new feature is built twice, and what a child may do depends on where it happens to run.

### The process

A process is an instance of the pausing form with its frames, descriptors and PID. Every one can stop at every place. The pausing form
costs nothing for that: without page checks CPython runs in 1,440 to 1,510 ms with it and in 1,430 when only metered
([OWN_PAUSING.md](OWN_PAUSING.md)). So the metered module is no longer run by a device at all, and the choice between
two builds of a command (`tool.continuation`) goes.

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

Child first is what a one-shot run does today, so for a tree without waits nothing changes but that it works in more cases.
A job in which nobody can go on and nothing outside can help is a deadlock: it ends with an outcome of its own
(`wasi:deadlock`) in a one-shot run, and waits in a resident one, where a signal can come.

**Fuel** is charged to the job. A process with a limit of its own (`tool.limits`, `spawn` with fuel) has the lesser of it and
what the job has left when the turn begins.

### At the same time, with the same result

On top of that a device may guess. While a child runs, its parent and siblings may go on in other workers, **as if** the
child had already ended without touching what they see. Each process that runs ahead records what it read (paths in `/tmp` and on the drive, listings,
pipe states, ends of children) and keeps what it writes to itself. When its turn in the schedule comes:

- nothing it read has changed: its writes are applied, and its fuel is charged, as if it had run now;
- something has: it is thrown away and run in its place.

The outcome is always that of the schedule. Things to get right:

- **Where to go back to.** Running ahead begins from a copy of the process: memory, globals, frames. A copy of 16 MB takes a few
  milliseconds, so a parent runs ahead only if its memory is below 64 MB or its last children ran for longer than 50 ms.
- **When it stops guessing.** At a `waitpid` for a child still running; at a blocking read of a pipe that a process ahead of
  it may still write; at a write to a topic. It keeps its state and waits for its turn.
- **Turns.** A process ahead counts its own fuel and marks where its turn would end. It must be cut there, so the turn's
  length is counted from the fuel at which it was started.
- **Fuel limits.** The job's budget is checked when the turn is applied. If it would have run out, the process is run in its place.
- **Budget of the device.** As many workers as `ComputeEnvironment` allows less one, none on a phone, none while the page is
  hidden. Memory of processes ahead counts as kept programs do and is freed first.

`make -j8` is the case to aim for: compilers read headers, write one object each and end. Their reads never meet, so all guesses hold.
`configure` is the other: hundreds of small processes one after the other, where the gain is that no process starts over and
nothing nests, not that they run at once.

### Between a job and the log

A step of a job is one fact, whatever its processes did. The facts for steps of children, their limit of 8 chained slices per
fact and the undoing of a step when a nested child must wait all go. The process table (`proc-tree`) keeps a row for each live process
of a job, for `ps`, signals and the terminal, written with the step. A process that leaves its job (`setsid`, a server started
with `&` from a shell that ends) becomes a job of its own at the end of the step in which that happens; pipes between two jobs are kept
by the process table as today.

A noted step (what a step was given, no memory) holds for a job as for a program: it is noted if none of its processes read or
wrote outside the job.

### Proofs

The reference guest runs the same schedule, one process at a time; running ahead is no part of it. wasmi can suspend a call when a
host function traps and resume it (`call_resumable`), so a process that waits is a suspended call, and nothing nests in the
guest either. A turn's end is a stop between two instructions; the guest needs its metering to call the host there. `fork` cannot copy a
suspended call: the guest runs the program again to the `fork` with the recorded answers of its host calls. That is slow for a
program that forks often; such runs may stay outside the profile at first, as they are today. A jet still proves runs of a
single program.

### Limits after that

| Limit | Today | Then | Why there is one |
|---|---|---|---|
| Processes alive in a job | 1,024, or 16 per step | 4,096 | A table of a job is read as a whole |
| Processes in the life of a job | 128 without POSIX processes | None but fuel: a spawn costs 100,000 | |
| Depth of the tree | 16 or 64 | None | Nothing nests on the engine's stack |
| Memory of a job | 1 GB above the program's | The descriptor's `maxJobMemoryBytes`, 4 GB if not given. The memory of waiting processes may go to the store | Must be the same on each device |
| Restarts for lacking content | 8 and 256 | None: it goes on | |
| Slices of children per fact | 8 | None: the step's fuel | |

A device without room for a job that is within its limit says so as a fault of the device, and takes another's result if there is one.

### Steps to it

Each lands by itself and leaves the tree working.

1. One-shot runs of a single program on the pausing form; lacking content pauses. `MAX_STOPS` and starting over go.
2. The scheduler as a pure state machine (`process-schedule.ts`: events in, next process out), with a bounded model in `specs/tla`
   that takes the place of `ChildProcesses` and `ProcessPipes`: no lost byte, no process that waits for what has happened,
   budget never exceeded, one order for one input.
3. Children of one-shot runs through it. Nested calls and their limits go.
4. Resident jobs through it: checkpoint of a job, `fork` in resident programs, process table by step. Facts for steps of children go.
5. The reference guest.
6. Running ahead.
7. The shell: a pipeline and `&` in the OS's shell use `fork` or `posix_spawn` freely, bash from the image without patches.

### Tests

- The schedule: for random trees of small programs with pipes, files, `waitpid(-1)`, `WNOHANG`, `poll` and signals, the same output, fuel
  and checkpoint one-shot, in slices of any size, warm, cold, with content that comes late, and with 1, 2 and 8 workers.
- Guesses that must fail: a child writes a file its parent has just read, lists or removes; a sibling fills the pipe; the budget
  runs out in the child.
- Interrupted: the device goes away in the middle of a step; the next one goes on from the last checkpoint with the same result.
- Real programs: bash scripts of the image, `configure && make -j8` of GNU hello and ed with the same bytes twice, the Python tests of
  `subprocess`.

**Expected.** `configure` of hello: the share of time spent on starting over and nesting is to be measured first. `make -j8` on a
device with 8 workers: a third of the time of `make -j1` or less.

## Small limits to lift on the way

| Limit | Now | Proposal |
|---|---|---|
| Fuel a device repeats to go on from a noted checkpoint | 500,000,000 and 32 steps | Measure: the fuel that takes a phone 200 ms |
| Compiled programs kept | 64 modules | By their bytes, with the kept instances, under `keptProgramBytes()` |
| Answers of pure runs kept | 256 | By bytes |
| Compiled code between page loads | Not kept by us | Check whether each browser keeps compiled code for `compileStreaming` from a service worker; if so, serve programs that way |

## What it costs to leave it

B and D cost nothing later. A, C and E change receipts, the rules and recorded fuel. Today that means making test pages anew.
Once there are users it means keeping the old rules, the old proof program and the old scheduler running for good. So A, C and E
should be in place, or decided against, before the first real pages are made.
