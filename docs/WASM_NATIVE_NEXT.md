# Wasm-native proofs: what comes next

Status: a plan of 2026-12-27. It says what is to be built, in which order, and how we see that each part is done. How the proofs work today is in [WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md),
[WASM_NATIVE_PROCESSES.md](WASM_NATIVE_PROCESSES.md), [WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md) and [WASM_NATIVE_JOBS.md](WASM_NATIVE_JOBS.md). Once a part is built, it is described there and goes from this page.

**The goal:** somebody runs a command in the sandbox, such as Python with numpy, makes one small proof of it, and any device accepts that proof without running the command. Chronolog has one proof system for this, its own.

| | Part | Needs | Done when |
| --- | --- | --- | --- |
| 1 | [The sandbox has provable programs](#1-the-sandbox-has-provable-programs) | Chronolog 0.11.0 on npm | a device accepts proofs of commands from the real image |
| 2 | [Only our own proof system is left](#2-only-our-own-proof-system-is-left) | a review of the removal | neither Chronolog nor its applications name RISC Zero or SP1 as something that they accept |
| 3 | [Proofs go on from a saved state](#3-proofs-go-on-from-a-saved-state) | nothing of the others | `print(1+1)` is proved from a Python that has already started, and `import numpy` as a job of several steps |
| 4 | [Room for large libraries](#4-room-for-large-libraries) | nothing; numpy needs both 3 and 4 | a run with numpy's three largest modules has a folded proof |
| 5 | [One Rust version of the passes](#5-one-rust-version-of-the-passes) | nothing; best after 3 | the runtime and the proofs use the same code for pausing, fuel and the schedule |

## Where we stand

Folded proofs, checked natively. Both were made on the ARM machine, on 10 cores.

| Command | Steps | Proving | Memory for it | Proof | Check |
| --- | --- | --- | --- | --- | --- |
| `node src/a.js` | 12.4 million | 332 s | 7.8 GB (measured on x86) | 740,976 bytes | 0.09 s |
| `python3 -c 'print(1+1)'` | 89.1 million | 1,255 s | 22 GB | 744,672 bytes | 0.10 s |

- **These proofs are of recorded commands**, with programs that were converted for them. The image that the sandbox ships is made for older rules, by which its shell and tools are rejected. So nobody can use this in the sandbox yet.
- **A folded run has room for about 200 million steps** (256 shards). Time itself ends at 2^29, about 537 million: the word for it has 33 bits for time and 31 for fuel, and is full.
- **`import numpy` takes 785 million fuel** with Python's compiled files (`.pyc`), and 5.6 billion without. That is an estimated 650 million steps, which is more than either limit.
- **The checker is built by GitHub**, in about half an hour, for every push to a branch `build/wasm-native*`.
- **There has been no outside review.** The proofs are on by default all the same, and the documents say so plainly.

## 1. The sandbox has provable programs

**Why first:** the image is the only thing between what is built and somebody who uses it.

1. **Move Chronolog OS from Chronolog 0.9.0 to 0.11.0** (`npm run chronolog:pin -- --from-npm 0.11.0`, then `npm run chronolog:check`).
2. **Build the image again with that version's compiler** (`nix build .#image`), so that its programs follow the rules `chronolog-wasm-rules/v3`.
3. **Give the image its list of fingerprints.** A device makes the fingerprint (the *root*) of a program of up to 1 MB itself. It has to be told that of a larger one: the shell, Node.js, CPython and the large libraries.
   - `moduleRoots.list` in `flake.nix` makes the list. It gets the very files that go into the image, from the same Nix expression, so nobody keeps a second list by hand.
   - It takes the programs and libraries themselves and not their prepared forms (`*.continuation.wasm`), since no proof is about those.
   - Its Chronolog is the pinned one. Another version of the lowering can give other roots.
4. **Ship the list in the OS's npm package**, and give it to the session as `processProofs.moduleRoots`. A device trusts it like the checker, so it never comes from a log.
5. **Say which programs have no root.** `moduleRoots.line` writes the reason to the build's log. Each such program is a gap to be looked at, those that most people use first.

**Done when**

- [ ] In a sandbox made from the new image, these are recorded, proved, and accepted by a second device that never ran them: `cp a b`, a Node.js script, and `python3 -c 'print(1+1)'`.
- [ ] The same proof is refused by a device without the list, and by one whose list has another root for Python.
- [ ] The image's own tests pass (`image.tested`).

## 2. Only our own proof system is left

The removal is written, on the branch `one-proof-system`. It takes out about 99,000 lines and adds 2,300. It is breaking, and goes into the version after 0.11.0.

1. **Review it for one question above all: does a device accept anything now that it refused before?** In particular:
   - A proof by RISC Zero or SP1 is refused as unknown. It is never skipped, and never counts as checked.
   - A program that calls `zk_verify` on such a proof is told 0.
   - Batches and hidden programs keep all their checks under the new names (`batchRef`, `hiddenPrograms`).
2. **Land it on main**, with a new build of the checker by GitHub if its bytes change.
3. **Chronolog OS:**
   - `packages/wasm-os/src/zk.ts` and `cli.ts` prove and check by the Wasm-native prover alone. What there is for SP1's workers, chains and proofs of compilation goes.
   - `tests/zk-processes.test.ts` and `tests/run-record.test.ts` test the new way. `tests/zk-sp1-full.test.ts` goes.
   - `docs/ZK_PROCESSES.md` and `docs/VERIFIABLE_COMPUTING.md` are written anew around it.
4. **Tendriller:** it serves the old verifier as `/_tendril/receipt-verifier.wasm` and names it in its import map, build, router, platform check and documents. It serves `wasm-native-checker-metered.wasm` under a name that says what it is, and the page calls `installProcessProofVerifier`. The old name goes, too.

No proof is made again with the old systems, and there is no time in which both are accepted. Nobody has proofs that they need to keep.

**Done when**

- [ ] The tests of all three repositories pass without the old systems.
- [ ] A Tendriller page in a browser accepts a proof that was made in the sandbox, and refuses the same with one byte changed.

## 3. Proofs go on from a saved state

This is the largest part, and it does two things:

- **Long runs get proofs.** A job of any length is a chain of steps, each short enough for one proof.
- **Python gets cheap.** We expect most of the 89 million steps of `print(1+1)` to be Python starting, which is still to be counted. Everybody who starts the same Python has the same first step ([A start that everybody shares](WASI_PROCESSES.md#a-start-that-everybody-shares)), so its proof is made once, and each command proves only its own work.

### What there is

A job of **one process without files** has proofs of its steps (`slices.wasm`, `src/slices.rs`, `job-slices.ts`). The proof takes the state before, runs the step, and says the hash of the state after. It opens only the memory pages that the step uses, and shows that it used no others. This stays as it is. What is missing is everything that the system keeps for a process with files.

### The decision: steps of a job, and no cuts inside a run

There are two ways to get past the limit of one proof:

| | Steps of a job | Cuts inside one run |
| --- | --- | --- |
| Where it is cut | where the runtime saves a checkpoint anyway | anywhere |
| What is hashed at the cut | the runtime's checkpoint | the whole machine, with the trusted system's own memory |
| A command can start from a running Python | yes | no |
| A device can go on from the result | yes | no |
| A run that was made in one piece can be proved | no, it has to be run as a job | yes |

**We build the first.** It gives both things above, with one kind of state that the runtime knows already. Cuts inside a run come only if somebody needs a proof of a long run that was recorded in one piece.

It has two consequences:

- **A job that is to be proved runs in smaller steps:** 10 to 100 million fuel. Chronolog OS gives a step 1 to 16 billion today. `quantumFuel` is part of what the job is asked, so this is said when the job begins.
- **Each of its steps saves its state** (`quantum.save: true`). A small step is only noted otherwise, and a note has no state that a proof could end at.

### What a state has to hold

The first case is **one resident process with files and libraries, with no child, thread or pipe at the moment when it stops**. That is Python in a notebook that waits for input.

| Part | Today, without files | To be added |
| --- | --- | --- |
| Memory | root of the page tree, and length | |
| Frames and globals | the program's | those of each library, with its place in memory and in the table |
| Libraries | | which are loaded, in which order, with their handles and errors |
| Streams | unread input, bytes written | terminal mode and an unfinished line |
| Files | | open descriptors and their positions, the directory, `umask`, changes not yet on the drive, `/tmp`, locks |
| Time and chance | | how long the process has run, the counter for random numbers |
| Signals | | handlers, masks, those that wait |
| Mappings | | shared memory and what of it is mapped |

The runtime's checkpoint has all this as JSON (`StoredMerkleCheckpoint`, `StoredWasiHostState`, `StoredWasiExt`). A proof should not have to write JSON, so **the state has a fixed form in bytes**, made of the same fields.

**Anything that a checkpoint holds and the form can't say refuses the proof by name.** That includes a field that somebody adds to the checkpoint later. A state that leaves something out would let a prover change it between two steps.

### Steps to build it

1. **The form.** Written once in Rust in `proofs/system`, and in TypeScript from a checkpoint. A test compares the two on the runtime's own jobs, to the byte.
2. **The reference.** `proofs/system` starts from a state and stops where the runtime does, with the same rule for when a step ends. Compared with the runtime over whole jobs: same output, fuel, files and state after every step.
3. **The trusted module.** `system.wasm` learns to begin and end at a state, with what `slices.wasm` does for pages and frames. If that makes ordinary runs dearer, it becomes a module of its own.
4. **What a proof says.** The form of the run statement stays ([RUN_STATEMENT.md](RUN_STATEMENT.md)). `input` has the state before and what arrived. `state` has the state after. `reads` and `effects` are those of the step. The outcome keeps the mark by which nobody can take a step for a whole run.
5. **The device.** `job-slices.ts` makes the next checkpoint from a proved step, and `ContinuationChain.advanceFromSlices` goes on by it. The runtime can go on from there as if it had run the step.
6. **Folding.** A step becomes one proof of about 0.75 MB, like a run. Then a chain of steps becomes one proof that names the first state, the last one and the number of steps.
7. **The sandbox.** A notebook cell can be proved from the state before it.

After this, in this order: jobs with children and pipes, then threads. Their states are in the same checkpoint, with an image for each process and the schedule beside them.

### What a cheating prover would try

Each of these has a test that tries it and has to fail, beside a proof that holds:

- a file, position, handler, or library in the state that the step before didn't leave
- a library at another place, or with other globals
- a page or a file left out of the state
- a state in which Python has already computed something, given as the start that everybody shares
- a step left out, repeated, or from another job
- the last step alone, given as a whole run

### Done when

- [ ] The start of `python3` has a proof, and so has `print(1+1)` from there. The second takes less than a tenth of the time of today's whole run. This figure is a target and not a measurement: we first count the steps after the start.
- [ ] `import numpy` runs as a job of steps, and each has a proof. This needs [part 4](#4-room-for-large-libraries), too.
- [ ] A second device goes on in Python from the proved state, without having run anything before it, and gets the same results as the first.
- [ ] Python's jobs give the same output with small steps as with large ones.

**What it will cost to prove `import numpy`:** at the speed of the Python proof above, 650 million steps would take about 2.5 hours on 10 ARM cores (reckoned, not measured). It is needed once for each version of numpy and Python, if the state after it is shared like the start. The steps are independent once the job has run, so several machines can share the work.

## 4. Room for large libraries

Two limits, independent of each other:

### Three very large modules in one fold

A fold has places for modules in three sizes. Each place takes a module up to its number of lines, and the largest set has 1 huge, 2 large and 13 small ones.

| Size of a place | Lines | What of numpy needs it |
| --- | --- | --- |
| huge | 5,505,000 | CPython; OpenBLAS (2.55 million lines); `_multiarray_umath` (1.99 million) |
| large | 1,376,000 | |
| small | 344,000 | `_umath_linalg` (39,000) |

numpy needs three huge places, and there is one.

1. **Measure first:** what a second and third huge place cost in the prover's memory, and in the time that it takes to make the pinned circuits. `print(1+1)` takes 22 GB already.
2. **Then choose:** a set with three huge places, or a new size of about 2.75 million lines between large and huge, of which numpy would need two. The new size should cost less, since OpenBLAS and `_multiarray_umath` would fill it well.
3. **Pin the new set** (`folded.pins`). A device's checks stay as they are: a proof of about 0.75 MB, and memory below 96 MiB.

### More than 30 libraries

A module's number has 5 bits, in a word of 64 that is full:

| Bits | What |
| --- | --- |
| 30 | place of the frame |
| 14 | whose slots and globals (a process or thread) |
| 14 | whose memory |
| 1 | whether it is a program's frame |
| 5 | module |

That leaves 30 for libraries, and 15 in a run that has programs with exceptions and programs without, since each library then counts twice. The runtime lets a process load 1,024. Our estimate, still to be counted, is about 20 for numpy and
over 100 for SciPy.

**Proposal: 12 bits each for the owner and the memory, and 9 for the module.** That gives room for 510 modules, which is as many as a run can know today (`MOST_MODULES`). The price is that a run has fewer than 4,096 processes and threads
together, where a job may have 4,096 processes. A run with more is refused by name.

Before it is built, count what the usual programs load: `import` of numpy, SciPy, pandas and matplotlib, alone and together. If 126 are enough, 13 bits each and 7 for the module cost nothing in processes. The word for an entry in a function
table has the module's number, too, and needs room for as many bits.

**Done when**

- [ ] A run that loads CPython and numpy's three modules has a folded proof, which the pinned checker accepts within 96 MiB.
- [ ] A run with 31 libraries has a proof, also beside a program of the other kind, and one with more than the new limit is refused by name.
- [ ] Every size still has an error of at most 2^-100 for each step (`tests/limits.rs`).
- [ ] A program of full size whose libraries share C++ exceptions has a proof. Until now only small test programs have one.

## 5. One Rust version of the passes

**Why:** the runtime prepares and schedules programs in TypeScript, and the proofs do the same again in Rust. Wherever the two differ, either a run has no proof, or a proof says something that the runtime wouldn't. With one version there is nothing to differ.

| What it does | Runtime (TypeScript) | Proofs (Rust, `proofs/system/core/src`) |
| --- | --- | --- |
| Exceptions | `wasm-exception-lowering.ts` | `exceptions.rs`: **same bytes** for 181 libraries and 636 modules |
| Atomic instructions, threads | `wasm-threads-lowering.ts` | `side_atomics.rs` |
| Fuel | `wasm-instrumentation.ts` | `meter.rs` |
| Pausing | `wasm-pausing.ts`, `wasm-body-walk.ts` | `stops.rs`: where a program can stop, and what its frames hold |
| Whose turn it is | `process-schedule.ts` | `schedule.rs` |

One part at a time, from the top to the bottom. For each:

1. The Rust version gives the same bytes as the TypeScript one, or for the schedule the same decisions. Compared on all programs of the image and on random ones.
2. The runtime calls the Rust version, compiled to WebAssembly.
3. The TypeScript version is deleted in the same change.

**Conditions**

- **Not slower.** Preparing CPython takes about 3 s today. The passes also work on several threads and on a large program in parts, and that stays.
- **Not larger for a page that doesn't need it.** The new WebAssembly is loaded only when a program has to be prepared.
- **Nothing is prepared anew for no reason.** With the same bytes, the programs that devices have kept stay valid.
- **The other work on pausing goes into the same code.** Before starting on fuel and pausing, ask the session that works on them what is open.

Known differences today: six cases in which the reference refuses what the runtime allows, all in a library's constructor (a process that signals itself, or ends its own thread there). They are safe, since there is no proof. They are mended in the reference when its part comes up.

**Done when**

- [ ] The five TypeScript files are gone, or hold only what calls the Rust version.
- [ ] The runtime's tests pass unchanged, and preparing CPython and Clang takes no longer than before.

## Order and way of working

1. **Parts 1 and 2 first**, since they make usable what is built. Part 1 doesn't wait for part 2: it takes 0.11.0, and the next version comes with the next pin.
2. **Then 3**, beginning with the form of the state. The measurements for part 4 can run beside it, since they only need a machine.
3. **Then the rest of 4, and numpy** as the test of both.
4. **Then 5.** Its first piece, exceptions, can come earlier wherever there is a gap.

- **One thing at a time.** One agent works at once. Runs and landings are the coordinator's.
- **Work lands on main when it is written**, and what the checks find is mended there. The exception is a known hole, by which a device would accept something false: that is closed first, with a test that failed before.
- **Heavy work runs on the ARM machine or on GitHub**, after that of other sessions. No machine is started without the user's word.
- **Python is always measured with its `.pyc` files.**

## Open questions

| Question | How it is answered | Before |
| --- | --- | --- |
| How many steps does `print(1+1)` take after Python's start? | count them on a job | step 1 of part 3 |
| What do three huge places cost in memory? | one run on the ARM machine | choosing the set in part 4 |
| How many libraries do the usual scientific programs load? | count them in the sandbox | changing the word in part 4 |
| Can `system.wasm` start from a state without making ordinary runs dearer? | compare the steps of the reference cases before and after | step 3 of part 3 |

## Not part of this

- Proofs by RISC Zero or SP1, also for a time of transition.
- An outside review as a condition for anything here. The published system is what a reviewer can look at.
- Hidden sets of programs with files, and proofs that are checked inside of other runs. They have their place in [WASM_NATIVE_PROCESSES.md](WASM_NATIVE_PROCESSES.md) and [WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md).
