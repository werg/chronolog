# Wasm-native proofs of long jobs

No step of a Chronolog OS job is proved yet; [JOB_ENGINE.md](JOB_ENGINE.md) has the plan for that.

Status: slices of a job of one process, with a mounted drive or without one, are proved, by the native prover, and a device goes on by them without running anything (`packages/materializer/src/job-slices.ts`), step by step or by one proof of the chain. No session makes or uses such proofs yet. [What is built](#what-is-built) has the figures and the limits. The rest of the page is the design. Where a number is measured, it says by what.

A long job runs in slices. Each goes on from the state that the last one saved. This page says how a slice gets a proof, so that a replica can take the state after it without running anything, and how a run of any length is cut into proofs.

## What a job is today

- **A slice is a quantum of `wasi-proc-v3`** (`wasi-proc-v3-quantum.ts`). It ends where the program waits or exits, or at the first stop after its `quantumFuel` is used: the head of a loop, or the entry of a function that can run long ([OWN_PAUSING.md](OWN_PAUSING.md)).
- **Its state** is a checkpoint. A single process has:
  - `memoryRoot`: a tree over pages of 4 KiB, 64 children to a node, hashed with SHA-256. Pages of zeros are holes.
  - `stackRoot`: the frames. For each call under way its live values, the site and the function, by the numbers of the canonical program and not of the emitted code.
  - the mutable globals, the index and the fuel used so far
  - what the host keeps: arguments, unread input, the last 64 KiB of each output, open files, clocks, signals
- **A job of several processes** has such an image for each, and a schedule, pipes, pending signals and budgets beside them.
- **A small step saves no state.** Its checkpoint names the last saved one and what each step since was given: at most 32 steps and 500 million fuel. `quantum.save: true` saves. Only such a checkpoint has a root that a proof can start from or end at.
- **By proof** a device goes over slices without running them (`followJobSlices`, `followJobSliceChain`, [below](#what-is-built)).

### How large slices are

Chronolog OS gives a job 1 to 16 billion fuel a slice, as much as a device does in about 4 seconds (`slice-fuel.ts`). A line typed at a prompt is a slice too, and a small one.

### How much of its state a slice touches

`npx tsx bench/pausing/states.ts`, the middle slice of up to 23. A touched page is counted with the one after it, because the check that a page is there covers both, so the true numbers are lower.

| Program | Fuel | Pages touched | Written | 1 KiB blocks written | 64 B blocks written | Frames | Memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Shell starting | 10,000 | 28 | 11 | 13 | 45 | 216 B | 1.4 MiB |
| SQLite, a query that sorts | 100,000 | 22 | 11 | 13 | 31 | 284 B | 16 MiB |
| | 1 million | 24 | 13 | 21 | 122 | 276 B | 16 MiB |
| | 10 million | 45 | 25 | 72 | 974 | 280 B | 18 MiB |
| | 100 million | 184 | 161 | 611 | 9,546 | 312 B | 22 MiB |
| CPython, starting up | 1 million | 150 | 45 | 84 | 518 | 284 B | 20 MiB |
| | 10 million | 562 | 270 | 604 | 4,457 | 1,580 B | 20 MiB |
| CPython, JSON | 1 billion | 793 | 605 | 2,305 | 36,087 | 360 B | 35 MiB |

Globals take 21 to 36 bytes. What the host keeps took 340 to 810 bytes of JSON.

So a slice touches a small part of its memory, and the part grows much more slowly than the fuel.

## The choices

### One mechanism: a memory that nobody writes to

Processes ([WASM_NATIVE_PROCESSES.md](WASM_NATIVE_PROCESSES.md)) need cells that begin with what another memory has: a forked child inherits its parent's cells at the time of the fork, one by one, when they are first touched. A program's first memory belongs to a number that no process has.

A slice needs less. Its memory comes from a state and not from the module, and of that state the prover says which pages the slice uses:

1. **Its pages are brought.** The trusted code hashes each of them as it was brought, puts it into the memory, and follows it to the root before. Of a page that has other bytes at the end it makes the new hash.
2. **Of all others it shows that nobody opens them.** Every memory has its cells in one chain, which only rises. A row `Rest` is a link of that chain which opens nothing: between its two ends no other link has room, in the whole run. So
   there is no page that a slice could read as zero, or with other bytes, without having brought it. The argument is in [WASM_NATIVE_SECURITY.md](WASM_NATIVE_SECURITY.md), "Cells that nobody opened".
3. **A page that isn't brought** has the same hash in both roots, and costs nothing. One row speaks for all between two that are brought.

This replaced the plan of a row that looks its page up for each cell: it needs nothing of the rows that open cells, and one row in place of one for each.

**Shards need no state.** All shards of a proof share one bus, and a row can lie in any of them.

**A run isn't cut into parts.** The first plan was to do so, with the machine's state hashed at each border, for two reasons that don't hold. All shards have to be committed to before the first is proved, but that takes time and no memory: the prover makes the rows of each shard again (`prove_pinned`). And time has room for 2^29 steps, which `system_at` holds against the rows that the tables have room for. So a slice is one proof with as many shards as it needs, and has no borders inside at which anybody could cheat. How many shards the soundness allows is said in [WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md).

### The runtime's page tree, as it is

A page takes 65 rows of SHA-256 with 988 words each, 64,000 words. BLAKE3 opens a single block of 1 KiB of a page, with 16 rows of 370 words and two more for the way up: about a tenth. But the store names nodes by SHA-256, so a second tree would have to be kept beside the first, and who fetches a page would check it against both.

What that adds to a slice, reckoned from the pages above. It takes 25 words for a step, which is what counting the rows of `filter.wasm` gave without its hashes (24.5 to 28.8), and one step for each unit of fuel. A page costs its cells and one hash, or two if it was written. The inner nodes are a guess of how close the pages lie together.

| Program | Fuel | Pages and nodes, million words | Of the run's own words |
| --- | --- | --- | --- |
| Shell starting | 10,000 | 3.4 | 13 times as much |
| SQLite | 100,000 | 3.1 | 123 % |
| | 1 million | 3.4 | 14 % |
| | 10 million | 6.3 | 2.5 % |
| | 100 million | 30 | 1.2 % |
| CPython, starting up | 1 million | 17 | 69 % |
| | 10 million | 66 | 26 % |
| | 100 million | 25 | 1.0 % |
| CPython, JSON | 1 billion | 111 | 0.4 % |

So a small slice pays mostly for its pages, and one of 100 million fuel hardly notices them. The first slice of a job has no state before it, but its end root needs every page of the program's data that isn't zero. For a large program that is worth proving once, with its translation.

Two things in the format cost more than the hash itself:

- **A leaf's bytes begin 25 bytes into the message**, after the store's prefix and the CBOR head. The row of SHA-256 reads 8 cells as they lie. Copying a page to shift it would take about 2,500 steps. A second form of the row that reads 9 cells and takes half of the first and of the last needs none.
- **An inner node has its children twice**, by place and as a sorted list of links. The start's nodes are known to be right by their hash. Of a new node the code has to show that the list is the sorted set of the children, which takes some thousand steps.

### Slices end at the same place

The end has to be the runtime's, to the instruction: a replica that runs the slice gets the same checkpoint reference as one that takes the proof.

- **Where.** At the first stop at which `quantumFuel` is used. The trusted code sees that the fuel at the end has reached it. That no earlier stop was passed is shown by the program's lines: each stop is a line, and past the mark it goes to the trusted code and nowhere else.
- **Frames.** At a stop the slots become canonical frames, and at the start frames become slots. The lowering makes lines for both, for each site and with the values that are live there. So it needs the runtime's numbers of functions and sites and its liveness (`proofs/system/core/src/pausing.rs`), in Rust. Both are compared on random programs, frame by frame.
- **A program's fuel** starts at what the state says. The charge of a stretch that was paid before the stop isn't paid again.

### What the statement says

A slice is a run, with a name of 16 fields like any other ([RUN_STATEMENT.md](RUN_STATEMENT.md)). Its rules are its own, and they say what the bytes of the fields are:

| Field | Of a slice |
| --- | --- |
| `rules` | `wasi-proc-v3.2 quantum chronolog-wasm-rules/v3`: those of a run, with `quantum` between |
| `program`, `args`, `limits`, `place` | the same in all slices of a job |
| `environment` | folder and variables, the same in all slices of a job; time 0 and no id |
| `input` | the state that it went on from (32 bytes, zero for the first slice), `quantumFuel` (8), the step's time (8), how long before it the job began (8), its id and a zero, and what arrived |
| `outcome` | an end that no whole run has: 0x80 is added to the number of the end. One more end is **`suspended`**, whose code says what the job waits for |
| `stdout`, `stderr` | what this slice wrote, as bytes: it may end inside of a character |
| `reads`, `effects` | what this slice read of a mounted drive, and what it wrote there, as of a whole run |
| `state` | the state after it, 32 bytes; empty if the job has ended |
| `fuel` | of this slice, and its instructions; 0 instructions if it ended badly |

- **A state** is a SHA-256 over a fixed form in bytes: a salt, the memory's root and size, the root of the frames, the globals, the index and fuel so far, and the hash of what the host keeps. Whoever takes a slice gets these parts, checks them against the hash and writes the checkpoint's node from them. No JSON is written in the proof.
- **What the host keeps** follows from the state before and the slice's open fields: unread input, the end of each output, clocks. The reader computes it for a job of one process.
- **A chain** is checked by names: `program`, `rules`, `args`, `limits`, `place` equal, and the state in one slice's `input` is the `state` of the one before. The first has none. The index is in the state, so a slice can't be left out, come twice or in another order.
- **Hidden.** With a salt for each state, two neighbours show the same 32 bytes and nothing else. What stays open is the number of slices, and that of the pages only by the proof's class.
- **Trap, end of fuel, too deep.** The runtime keeps the checkpoint before. The slice says how it ended, and `state` is empty.

**Why the outcome says that it is a slice.** The rules' name alone isn't enough. Everybody can prove the last slice of a job from a state of their own making, in which the program has already found whatever they like. It exits with 0. A reader that looks only at program, arguments, place and outcome would take it for a whole run, and until now those of private topics did just that. So no slice has an outcome that a whole run can have, and whoever compares with "exit, 0" refuses it without knowing about slices. Only the check of a chain that begins at the zero state says how the job ended.

This needs one addition to the form: these ends. No name that exists changes.

## What it will take

**Time.** The fastest that we measured is 590,983 fuel in 1.8 s on a laptop, and about 1.9 times that since sizes are hidden ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)). At that speed:

| Fuel | One laptop |
| --- | --- |
| A slice of 1 million | 6 s |
| 10 million | 1 minute |
| 100 million | 10 minutes |
| 1 billion, a slice of the OS | 1.5 hours |

These are reckoned and not measured, without what pages add. A device runs 1 billion fuel in a few seconds, so the prover is the limit, and its speed is a task of its own.

**Shards at the same time.** The prover runs the slice once and commits to each shard, and all random numbers are drawn from these commitments. Then no shard waits for another. Both passes can be spread over cores or computers, with that one meeting between them. A shard of 2^24 words takes 1.4 GB, and one of 2^23 0.8 GB. A prover holds one at a time.

**How large a job's slices should be if it is to be proved.** 10 to 100 million fuel. Below 10 million, pages cost a noticeable part of the proof. Above 100 million they cost next to nothing already. What it costs to save so often without any proof, for an SQLite query of 1.9 billion fuel (`bench/pausing/job.ts`, on a busy laptop, one run each):

| Fuel in a slice | Slices | On a device that keeps its instance | A slice from the store, the middle one |
| --- | --- | --- | --- |
| all | 1 | 1.3 to 2.7 s | |
| 100 million | 19 | 6.0 s | 0.46 s |
| 10 million | 190 | 7.7 s | 0.51 s |
| 1 million | 1,899 | 35.5 s | 0.22 s |

## What a cheating prover could try

| Attempt | What stops it |
| --- | --- |
| a start state other than the last end | the state is in the name, and the chain compares |
| another value in a page of the state | the page's hash |
| a page of the state left out: a cell opened as zero | the row that shows the page untouched is the one link that crosses it |
| a page written and not said to be | the trusted code compares all its bytes with those that were brought |
| a page declared twice, with two contents | the numbers of the pages only rise |
| a slice left out, twice, or out of order | index and state in the name |
| other input | `input` is in the name. What a job begins with is in the digest of the job, which every slice shows (`jobDigest`): the first slice makes it from the input that it sees. Input that arrives later is refused (`JOB_SLICE_INPUT`) unless the follower says itself what arrived (`SliceInput`) |
| another `/tmp` than the state's | what the prover brings has only the fields that `/tmp`'s root is made of, and an empty `/tmp` begins again at its first inode |
| the last slice from an invented state, as if it were a whole run | its outcome is one that no whole run has |
| a stop before the fuel is used, or a later one | the trusted code compares; each stop is a line |
| frames of another site, or other values in them | they are made by the program's lines, from its slots |
| a slice of another program or with other limits | the chain compares the fields |
| a shard left out, or of another proof | all shards share one bus, and random numbers drawn from all of them |

Each has a test that tries it and has to fail, with a proof that holds next to it.

## What is built

- **Stops** (`proofs/system/core/src/stops.rs`): where a program can stop, and what its frames hold there.
- **State** (`proofs/wasm-native/state`): the tree of memory pages, and a state's hash.
- **Lines for frames** (`lower/src/slices.rs`): for each stop some that write its frame as the runtime has it, and some that read it. A table of public cells (`Space::Sites`) says which lines belong to which stop. The system goes to them between slices, and they talk to it through a few cells (`Space::Border`).
- **The system** (`seal/system/src/slices.rs`, built as `slices.wasm`): takes the state before in, runs the slice, hashes the state after it, and says the slice's name. It looks only at the pages that the prover names, and has a row for all others.
- **The chain** (`src/slices.rs`): `follow` makes each name from the end of the slice before, so nothing that somebody hands in is compared with anything but a name.
- **On a device** (`packages/materializer/src/job-slices.ts`): the same names in TypeScript, and from each slice the checkpoint that the runtime would have saved, to the byte. The runtime goes on from it (`putJobState`). Whether a slice is proved is asked of the caller, or of the checker (`slicesHold`).
- **A mounted drive** isn't part of the state. A step has the drive as it then is, its writes are applied before the next one, and the saved state keeps of the drive only the files that are open and not written yet. An open file that didn't change is named by the drive's own reference, whatever its size. What the drive is told is what the runtime tells it: a file when it is closed or synced, a time only if it was set or the step had read the file, and inode numbers where a rename cuts the step's writes. A device that takes a step by its proof holds the drive against what the step states that it read and applies what it wrote (`SliceDrive`), so it has the same drive and the same checkpoint as one that ran it.
- **Proving a recorded job** (`proveJobSlicesWith`, `packages/materializer/src/native-process-prover.ts`): from the job and the fuel of each step. A job that opened files of its packages needs their bytes, too: run every step of the job with the store `jobContent(cas).cas`, and give the prover that `content`. Of a job on a mounted drive, each step also needs what it saw there: `content.drive`, with the step's context and reads and the files that were open (`openFiles`). `checkJobSlicesWith` says, without proving, whether every step has a proof.

**Compared with the runtime:** 320 jobs with 3,891 slices leave the same frames, globals and memory (`tests/slices.rs`, `SLICES_OF`). For the jobs in `tests/slices.txt` also the state's name is the same, as TypeScript makes it from the runtime's checkpoint, and for the job on a mounted drive the reads and writes of every step.

**The attempt above, made for real.** Somebody stops the program of a private balance after 17,047 fuel, writes 1,000,000 where 70 is left, and proves the last slice from there. The proof is right. The checker refuses it for a run, and so does a private topic (`last_slice` in `checker/examples/fixtures.rs`, `private-history-slice.test.ts`).

**What a slice costs.** Steps of the second slice of a job, before and since a slice looks only at the pages that it uses:

| Job | Fuel | Pages in the state | Steps before | Steps now |
| --- | --- | --- | --- | --- |
| three pages of 4 MiB used, all of it filled | 60,018 | 1,024 | 19.54 million | 0.36 million |
| the same with 16 MiB | 60,018 | 4,096 | more than 6 GB of memory had room for | 0.38 million |
| `sum --sort` | 200,008 | 15 | 1.27 million | 0.47 million |
| `private-balance.wasm` | 413 | 3 | 0.30 million | 0.18 million |

About 0.33 million of those with a tree of two levels don't come from the program's own fuel: seven nodes of the tree are hashed, three pages, the invocation and the names. The slice that fills the 4 MiB takes 6.2 million steps, about 6,000 for a page.

Proofs were measured before all that, on 8 cores of a server (x86-64), each the second slice of its job:

| Program | Fuel | Steps then | Proof |
| --- | --- | --- | --- |
| `sum --sort` | 200,000 | 1.87 million | 9.2 s |
| | 1 million | 2.25 million | 9.0 s |
| | 4 million | 3.92 million | 11.9 s |
| `filter --upper` | 368,152, and the end | 0.52 million | 3.0 s |

It took up to 2.8 GB, and checking a slice about 0.3 s. A unit of fuel is about half a step here, so a small slice pays for its state and little else.

**Limits of this version**

- A slice is one proof. How many steps that can have is in [WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md).
- A program's step form is about twice its form for one run, mostly the lines that write and read the frame at each stop and the table of where they are. CPython's takes the largest place that a folded proof has.
- One process. It may read its input, write its outputs, use files of its own, of its packages and of a mounted drive.
- A session of Chronolog OS runs its jobs with POSIX processes, so the jobs of a session aren't proved yet ([JOB_ENGINE.md](JOB_ENGINE.md)).
- Refused by name: jobs with POSIX processes, programs that drop a data segment, those with a vector in a global or in a frame at a stop, and writes to the log, a directory renamed on the drive, and states that the checkpoint's binary form doesn't hold: a changed file larger than a blob held open over a step, locks, a terminal. A program that exports `raise`, as C programs with signals do, is proved: without processes nothing queues a signal.

## The order

1. **The canonical stops in the lowering.** Built.
2. **The state.** Built.
3. **One process.** Each slice proved and a chain checked by names: built. A device makes the next checkpoint of it: built. A slice looks only at the pages that it uses: built. The pinned checker takes a slice by the root of the job's module, and `slicesHold` gives `followJobSlices` that check: built.
4. **Files**: built, with the trusted system. **Processes**: not yet.
5. **One proof for many slices** ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md)): built (`proofs/wasm-native/src/slice_chain.rs`, `followJobSliceChain`). Its statement is 128 bytes and the number of slices:

| Bytes | What |
| --- | --- |
| the job | what all slices have in common: SHA-256 over `chronolog-wasm-job/v2\0`, the run statement's leaves of `program`, `rules`, `args`, `environment`, `grants`, `limits` and `place`, and the SHA-256 of the input that the job begins with |
| the state before | zero for a job's beginning |
| the state after | or, for a job that ended, SHA-256 over `chronolog-wasm-ended/v3\0` and the job |
| what they were given and gave | the root (BLAKE3) of the list, in order, of each slice's SHA-256 over `chronolog-wasm-gave/v1\0`, `quantumFuel`, the step's two times, the hashes of its id and of the input that arrived, and the leaves of `outcome`, `stdout`, `stderr`, `effects`, `reads`, `fuel` and `given` |

   The trusted system says the job and the last digest of its own slice beside the run's name and the two states (`slices::shows`, 160 bytes), so a chain's circuit only compares them, and slices of two jobs can't be joined even where they go through the same states. Whoever checks makes the job's digest and the list from what they are told, and needs no state between the first and the last.
