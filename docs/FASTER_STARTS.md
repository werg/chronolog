# Faster starts: what to change so that a large program starts sooner

Status, 2026-12-28: a proposal. Nothing below is in place unless it says so. It follows [Faster programs](FASTER_PROGRAMS.md),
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

**In place already.** A small step is noted instead of saved ([what a step saves](WASI_PROCESSES.md)): its checkpoint names
the last saved memory and what each step since was given, and another device makes those steps again. A step is noted only
if the steps since the save used at most 500,000,000 fuel, are at most 32, the note is at most 32 KiB, the job has one
process, and the step read nothing of the drive or the log and gave no commands. The OS gives a job's step at least
1,000,000,000 fuel, so a large start is never noted.

**Change.** A step that ends only because its fuel is used (`waitReason: quantum`) is noted. The job saves when it waits for
something from outside, and when the fuel since the last save passes a bound. The bound is the longest another device can be
made to repeat, so it is chosen from a measurement of replay, which skips the saving. It depends on the steps alone, never on
what a device has.

**What has to follow.**

- *Reads.* A note has to fix what each step read: the drive's root, and whatever else came in. Content is named by hash, so
  the note can carry names instead of bytes.
- *Effects.* A replayed step only rebuilds memory. Its commands and writes were applied when it first ran, and must be
  compared, never applied again.
- *Several processes.* A job is one checkpoint, so the rule is about the job. Today every process that ran is saved.
- *State root.* It hashes `checkpointRoot` and `ramRoot`. For a noted step it commits to how to make the memory rather than to
  the memory, and `ramRoot` stays that of the last save, which is what a cold device prefetches.
- *Another device.* One without the kept instance repeats the steps since the save before it can go on. That is the cost of
  this change, and the bound limits it. A device that trusts claimed outputs doesn't run anything, as now.
- *Fork and history.* A fork of a noted checkpoint, and going back to one of the 64 kept in a row's history, repeat steps too.
- *Proofs.* Proofs of a job's steps need the memory root; a job that is to be proved asks `quantum.save`, as now.

**Gain.** At most the 6.3 s of saving in this profile, and the part of uploading, retention and collection that it causes.
Nobody has measured how much that part is.

**It changes recorded outputs**: which steps save is part of a step's output.

## B. Prepare each program once

**In place already.** A build is a derivation with a key, stored, claimed and pinned by packages (`tool.builds`). The image
ships forms of many programs, so most are not rewritten on the device.

**What is not kept** is the module that runs. Each device emits it from the stored program's `prepared` data
(`stoppableProgram(...).code.emit()`), in the background for the form without page checks. In the profile the rewriting passes
ran 8.0 s: 5.7 s emitting such modules, 0.6 s building one program from its source, the rest on the forms for resuming.

**Change.** An emitted module is a build too. Its key is the program's hash, the variant (page checks, exact traps, imported
memory) and the compiler's version. The image ships those of its programs, a device keeps its own after making one, and a
package pins them as it pins its other builds. Trust is that of any build.

**To measure first:** the size of each emitted module against the time it saves on a phone's connection. The image has Bun as
a job only because one more form of it adds 82 MB, so ship what a start needs and no more.

**To find out:** whether browsers keep the compiled code of a module compiled from a cached response. If they do, serving the
emitted module that way also removes part of the engine's own compiling on a later start.

**Changes no recorded result.**

## C. Do the runtime's own work beside the program

None of this is recorded, so where it runs changes no result: compressing what is sent (2.7 s), hashing what was loaded
(about 1.7 s), emitting what B doesn't have ready, and compressing saved pages.

Process workers exist (`createProcessWorkers`, up to three in a browser), and a build is already compiled beside the thread
that stores it. Bytes have to be handed over, not copied, or the gain goes into the copy. The work stays in Chronolog; the OS
and the desktop have none of it. The Node harness starts no process workers, so it needs them before this can be measured.

## D. Copy and check bytes once

These came out of the breakdown, and change nothing that is recorded.

- **Ownership instead of copies.** The store contract says whose bytes they are: what `get` returns nobody else holds, and
  what is handed to a write is not changed afterwards. Then one copy stays at the edge where a caller's own array comes in,
  and the ones between layers go. Where a copy stays, `new Uint8Array(bytes)` is twice as fast here as
  `Uint8Array.from(bytes)` (64 KiB arrays, Node 24).
- **Retention.** Find what a commit per batch of writes costs apart from copying, and whether the batches of a step can be one
  commit.
- **Checks.** Content this process made or has verified is known (`verifiedNodes`), and need not be hashed again on its way
  to the host, which hashes it anyway.

## Order

D, then B, then C: none changes a recorded result. Then A, which does. Each is measured with the profile above, warm and on a
cold second device, before and after.

## Tests

- **A:** a cold device repeats the noted steps and reaches the same checkpoint hash; a step interrupted between saves; a fork
  of a noted checkpoint; a changed note is refused (`wasi:invalid_checkpoint`).
- **B:** an emitted module taken from elsewhere gives the same results as one made here; one that is not the build its key
  names is made again; a new compiler version has a new key.
- **D:** an array changed by its caller after a write leaves the stored node as it was; `npm test` and the retention tests.

## Not proposed

A faster engine for the program's own 11.2 s. Claude Code's JavaScript is interpreted inside Wasm; running it on the
browser's engine would mean it could no longer be paused, saved or replayed.
