# Faster starts: what to change so that a large program starts sooner

Status, 2026-12-28: **implemented** (Parts D, B, C and A across `chronolog` and `chronolog-os`). It follows [Faster programs](FASTER_PROGRAMS.md),
which made programs run faster; this is about everything that happens around the program while it starts.

## Where the time goes

One profile of Claude Code's full-screen start as a long-running job in Chronolog OS: Node, an ARM server, the main thread
only, the log service in a process of its own, the store in memory. 20 steps, 80.8 s sampled, the exit included. It is one
run of one program in a test harness, so take the sizes as rough and the gains below as estimates. A page has IndexedDB for a
store and was not measured.

| | s |
|---|---:|
| Storing and loading memory and content | 12.5 |
| The program itself | 11.2 |
| Garbage collection | 8.2 |
| Rewriting the program so that it can stop | 7.6 |
| The engine compiling, and other native code | 7.2 |
| Idle | 5.0 |
| Hashing and signing | 4.3 |
| Compression | 2.2 |
| Encoding stored nodes | 2.0 |
| Other code of Chronolog and the OS | 20.6 |

Most of the last row is the content store too. Counted by source file, with their hashing and compression, the content store
and what serves it take 28.5 s; the materializer and session code outside them take a few seconds and the OS's own next to
nothing. By what is asking the store:

| | s |
|---|---:|
| Loading the program, files and memory | 10.9 |
| Saving memory after a step | 6.3 |
| Keeping a revision (retention) | 3.5 |
| Preparing content to send to the log's host | 2.7 |
| Writing files and other content | 1.1 |
| Not attributable: after an `await` | 4.0 |

Bytes are also copied at every layer. A read of a node stored plain copies it in the store and again in the store above it
(`#readBodyAsync`, 1.1 s). A write copies it in `#prepareWrite` (0.9 s), again when the retention update captures its writes
(0.8 s), and again in the store. The harness's in-memory store is behind about 3 s of further copying, which a page pays in
another form.

## What must stay true

- Every device gets the same results, fuel and checkpoint hashes for a step.
- Warm instances, memos, claims, checkpoint trust and warm restore stay. A change is measured on a cold second device as well
  as on the device that did the work.
- A step stays as short as now, so that input and Ctrl-C get through.
- Nothing runs a program outside a reducer.

## A. Save memory when there is a reason to

**Implemented** ([what a step saves](WASI_PROCESSES.md)). A step that ends only because its fuel is used is noted instead of
saved, up to 32 steps and 4,000,000,000 fuel since the last save. That holds for a job of several processes too (a shell while
its command runs, a program after `proc_exec`), while at most 8 of them have run since the save, with at most 128 MiB of
memory between them. It may read the drive, give commands and write `/tmp`; the note fixes what each step was given and a hash
of what it gave. A job saves when it waits for something from outside (after noted steps), exits, or `quantum.save` asks. The
pages that the save writes are counted for each process against an image that follows from the saved checkpoint and the noted
steps, so a device that kept the instances and one that made the steps again count the same.

**Not done:** a job in which a process with more than one thread has run since the last save is saved at every step.

**Tried and taken back** (2026-12-29: `d2f825a82`, `dd101ef21`): noting threaded jobs and their waits, a bound on repeated
fuel that grows with the memory, no memory limit, and noting steps given HTTP answers. Claude Code then skipped most saves
but started no faster: 59, 96 and 56 s to its prompt against 64, 66 and 60 s, with in-place pauses as Chrome has them.
**What has to come first:** a step that starts over (content or a query answer that the device does not have yet) must not
cost a replay. The attempt uses up the kept instance, the only copy of the memory, so the retry repeats every noted step
since the last save. Some ten restarts in one start cost 10 to 15 s. A device could copy the memory before a step whose
repeat would cost more than the copy, or every such stop could pause in place (and engines without that would still
replay).

**Tried again with that copy** (2026-12-29, not landed): a journal copied each such memory and its globals before a step
took it, and put them back when the step started over. The restarts then repeated far less, and with no time for storage
the start was about the same (23 s against 27 s, one run each). With storage as slow as the browser's packed store it was
slower: 68, 50, 42 and 58 s to the prompt against 30, 30, 27 and 51 s (20 cores, other work running). Noted runs still
repeated 1 to 6 steps (a memory that had grown cannot be put back) and every one of them compressed 810 MB of content,
where most saved runs compressed 600 MB; why is not known. The copy is also the whole memory in every such step,
which a keystroke in a large program would pay. Skipping saves does not make a start faster while its time is in running
the program.

**The fuel bound stays** ([measurements](#measurements)). A device without the instance repeats the chain in one turn that
nothing interrupts.

**It changes recorded outputs**: which steps save is part of a step's output.

## B. Prepare each program once

**Implemented for one device's own work.** The module that runs is emitted from a program's `prepared` data: the form without
page checks and the one with exact fuel. A device keeps what it emitted (`createEmittedModuleBuilds`), under the hash of the
prepared data, the variant and the compiler's version, and takes it instead of emitting again, after a reload too. It stores a
module for a step that ran the program, since emitting often outlasts the step that asked. The step's answer does not wait
for that (tens of MB for CPython): the thread that ran the step stores them next, in a job of its own (`keep-builds`).

**No package pins and no claims name an emitted module.** Its bytes are code that decides a run's results, and nothing short of
emitting it again could tell whether it is what its key says. So an image ships none, and a device's first start emits them
itself, on a worker where there is one (C). Shipping them would need a source of builds that is trusted as the runtime is.

A test pins the emitted bytes to the compiler's version, so that a change to them can't leave devices with old modules.

**Changes no recorded result.**

## C. Do the runtime's own work beside the program

**Implemented.** Process workers also emit modules (`emitModule`), hash what was loaded (`hashCas`) and compress what is written
or sent (`compressCas`), large batches split over up to four of them. A worker gets copies, so one that dies leaves the caller
its bytes. Nothing waits for a busy worker: the caller does the work itself, and only emitting, which takes seconds, waits for
one that is starting. Reducer workers in browsers and in Node wire this up; an in-process Node session takes
`createNodeProcessWorkers()` (`@chronolog/peer-session/native`).

## D. Copy and check bytes once

**Implemented.**

- **Ownership instead of copies.** `copyBytes` uses `new Uint8Array(value)`; `BytesStore` reads return unshared buffers and
  writes take ownership (`MemoryBytesStore`, `OverlayBytesStore`, `PersistentOverlayBytesStore`, `NativeBytesStore`,
  `IndexedDbBytesStore`), removing redundant write and `#readBody`/`#readBodyAsync`/`#prepareWrite` copies (`SeatKeyVault`
  copies before zeroing).
- **Retention.** `MemoryBytesStore`, `OverlayBytesStore`, and `NativeBytesStore` raise `conditionalBatchLimit` to 2048;
  `flushBatch` collapses single-chunk retention writes into one `conditionalBatch` commit instead of four; `CasRetention.#tryCommit`
  takes a fast path when `owners` and `requireActive` are empty.
- **Checks.** `getTransferBodies(..., { unread: true })` skips re-hashing and copying plain stored bodies (preserving
  compression for `packsValues` stores).

## Measurements

Claude Code's full-screen start in the OS, on an ARM server (Node 24, ten cores, a load of 6 to 14 from other work), in a
harness whose stores are in memory. Three runs of each on a device that has converted the program, at f4d4d3636:

| | to the prompt | to the end of the run | first run, to the prompt |
|---|---|---|---|
| 0.15.1 | 62 s (52 to 77) | 73 s | 88 s |
| with this | 49 s (45 to 56) | 65 s | 56 s |
| with this and process workers | 43 s (43 to 44) | 53 s | 62 s |

- A Node host has to pass the workers (`processWorkers`); reducer workers have them already.
- With process workers the session's thread is still the limit: in a profiled run it was busy 73 s of 80, each worker 1 to 2 s.
- A start without workers compresses 0.9 GB where 0.15.1 compressed 0.7 GB: the modules a device now keeps, which this
  harness throws away after each run.

Making noted steps again, for a loop of arithmetic with loads and stores (same server, a load of 15): three steps of
1,000,000,000 fuel and one more took 0.5 s with 64 KiB of memory touched and 1.4 s with 64 MiB, where one step takes 0.2 and
0.5 s. `REPLAY_MAX_QUANTUM_FUEL` stays at four such steps. Programs that call more are slower than this loop, and so is a phone.

CPython in the image, warm, runs about 11,000,000,000 fuel a second on this server (600,000 dictionary entries: 5.1e9 fuel
in 0.45 s, 2026-12-29), so a quantum chain of four such billions is under half a second of it. A phone is several times
slower. Claude Code's memory is over the noting bound, so none of its steps are made again.

A second device that opens the OS while Claude Code waits at its prompt, in the same harness, shows the screen after 21 to
32 s (six runs at 8f6d45e3a) and then answers a key in 0.2 to 0.7 s; its one thread is busy for nearly all of the start.
Until then about half of such runs had not finished after ten minutes. A device that had not made the program's memory
again itself got the pages it lacked one at a time, and the step started over after each: a private topic had no way to ask
for many at once, and neither had the read of a whole image. Measure a second device several times, since which of the two
it does varies from run to run.

## Not done: saved memory is never deleted

About 40 s of Claude Code leaves 824 MB of content in a store: 524 MB of memory pages (23 images of about 148 MB, which
share pages), 268 MB of pieces of 64 KiB and more (204 MB of them the program) and 32 MB of the rest. Every step's output
names its checkpoint, and the log's fold keeps every step's output, so every saved image stays reachable. Log sessions also
name no owners to the store's collector, which would delete content in use if it ran. Deleting older images means that a
device can no longer open old checkpoints from its own store. That needs a rule for which outputs are kept and which only
named, and owners for what is kept.

## Order

D, then B, then C: none changes a recorded result. Then A, which does. Each is measured with the profile above, warm and on a
cold second device, before and after.

## Tests

- **A:** a cold device repeats the noted steps and reaches the same checkpoint hash; a step interrupted between saves; a fork
  of a noted checkpoint; a changed note is refused (`wasi:invalid_checkpoint`). Of jobs that fork, spawn and `proc_exec`: the
  whole outputs, usage included, with any step made on a cold device; one process's instance lost within a step.
- **B:** a module a device kept gives the same results as one emitted afresh; a pin or a claim is never asked for; one that
  is not the build its key names is emitted again; changed bytes under the same compiler version fail.
- **D:** an array changed by its caller after a write leaves the stored node as it was; `npm test` and the retention tests.

## Not proposed

A faster engine for the program's own 11.2 s. Claude Code's JavaScript is interpreted inside Wasm; running it on the
browser's engine would mean it could no longer be paused, saved or replayed.
