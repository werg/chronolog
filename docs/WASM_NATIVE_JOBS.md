# Wasm-native proofs of long jobs

Status: slices of a job of one process without files are proved, and a chain of them is checked by names, in Rust (`proofs/wasm-native/src/slices.rs`). A device can go on by them without running anything (`packages/materializer/src/job-slices.ts`), but no session does it yet: the checker that Chronolog pins refuses slices, so nothing on a device can say that one is proved. [What is built](#what-is-built) has the figures and the limits. The rest of the page is the design. Where a number is measured, it says by what.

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
- **`ContinuationChain`** moves a frontier forward by running each step through the `DerivationTable`. By proof it moves only over SP1's own slices. Those have a checkpoint format of their own (`CQCK`) and are not the runtime's quanta, which have no proof by any prover.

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

A slice is the same with one difference: the first memory comes from a state and not from the module.

1. **Kept memory.** The prover brings cells of a memory that nothing writes to. The process inherits from it at time 0.
2. **Its pages are declared.** A trusted line says "this page of 4 KiB belongs to the state". A row that opens a cell of a process looks its page up there. So no cell can be opened as zero, or with another value, without its page being declared.
3. **Declared pages are hashed.** The trusted code hashes each declared page as the kept memory has it, and follows it to the start root. If the page was written it hashes it once more as the process left it, and makes the end root from these.
4. **A page that isn't declared** has the same hash in both roots. So it costs nothing, and the end root follows from the start root and the pages written.

What says that a declared page wasn't written: the rows that open its cells show that first and last value are the same. A page counts as written if one of them doesn't.

**Shards need no state.** All shards of a proof share one bus, and a row can lie in any of them.

**Parts do.** One bus can't hold a slice of the OS: it is limited to about 2^24 steps by the soundness that we want, and all shards have to be committed to before the first can be proved. So a run is cut into parts, each a proof by itself. Between two parts lies the state of the machine as it is: slots, globals, memories of all processes and of the trusted code, all of them cells, in pages under one root by the same mechanism, with the line, the frame and the time. A part can end after any line. Files, pipes, children and signals need nothing of their own, since they are in the memory of the trusted code. A part's state is internal to the proof of the run, like a shard. It is salted and has no name of its own.

| | Between two slices | Between two parts of one run |
| --- | --- | --- |
| Whose state it is | the runtime's, which any engine can go on from | the machine's |
| Where it can lie | where the runtime stops | after any line |
| Call stack | canonical frames | the slots as they are |
| Who sees it | named in the run's statement | only the proof's own check |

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
- **Frames.** At a stop the slots become canonical frames, and at the start frames become slots. The lowering makes lines for both, for each site and with the values that are live there. So it needs the runtime's numbers of functions and sites and its liveness (`wasm-body-walk.ts`), in Rust. Both are compared on random programs, frame by frame.
- **A program's fuel** starts at what the state says. The charge of a stretch that was paid before the stop isn't paid again.

### What the statement says

A slice is a run, with a name of 16 fields like any other ([RUN_STATEMENT.md](RUN_STATEMENT.md)). Its rules are its own, and they say what the bytes of the fields are:

| Field | Of a slice |
| --- | --- |
| `rules` | `wasi-proc-v3.1 quantum chronolog-wasm-rules/v3`: those of a run, with `quantum` between |
| `program`, `args`, `limits`, `place` | the same in all slices of a job |
| `environment` | time and id of this step; folder and variables as in all others |
| `input` | the state that it went on from (32 bytes, zero for the first slice), `quantumFuel` (8), and what arrived |
| `outcome` | an end that no whole run has: 0x80 is added to the number of the end. One more end is **`suspended`**, whose code says what the job waits for |
| `stdout`, `stderr` | what this slice wrote, as bytes: it may end inside of a character |
| `state` | the state after it, 32 bytes; empty if the job has ended |
| `fuel` | of this slice, and its instructions; 0 instructions if it ended badly |

- **A state** is a SHA-256 over a fixed form in bytes: a salt, the memory's root and size, the root of the frames, the globals, the index and fuel so far, and the hash of what the host keeps. Whoever takes a slice gets these parts, checks them against the hash and writes the checkpoint's node from them. No JSON is written in the proof.
- **What the host keeps** follows from the state before and the slice's open fields: unread input, the end of each output, clocks. The reader computes it for a job of one process without files.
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

**Parts at the same time.** The prover first runs the slice once without proving anything, as fast as an interpreter does, and keeps the machine's state at each border. After that no part waits for another: each can be proved on any core or computer, in any order. Only folding them needs all.

- **How many.** One proof holds about 16 million steps at the soundness that we want ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md)), and fewer if a run does much more of one thing than the size classes expect. So 1 billion fuel is more than 60 parts, and only a slice of up to about 10 million fuel is one part. Where to cut is decided by the rows counted, not by the steps.
- **What a border costs.** The pages that a part touches, as in the table above: between 2.5 and 26 % for a part of 10 million. The machine's own state isn't bound to the store's format. So its pages can be hashed with BLAKE3 in blocks of 1 KiB, which takes about a tenth.
- **Memory.** A shard of 2^24 words takes 1.4 GB, and one of 2^23 0.8 GB. A part of 16 million steps has about 25 shards of the larger kind. A prover holds one at a time, and beside it the run of its part: a few bytes for each step.
- **Inside a part** all shards are committed to first, and then proved. Both can be spread over cores or computers, with one meeting between them, where the random numbers are drawn from all commitments.
- **One shape.** Every part has the same kind of proof, so that folding needs one circuit: a part without a state before it, or without a name, has a fixed value there.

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
| a page of the state left out: a cell opened as zero | the row looks its page up |
| a page written and not said to be | the row shows that first and last value are equal |
| a page declared twice, with two contents | the kept memory has one cell for each address; pages are declared in rising order |
| a slice left out, twice, or out of order | index and state in the name |
| other input | `input` is in the name |
| the last slice from an invented state, as if it were a whole run | its outcome is one that no whole run has |
| a stop before the fuel is used, or a later one | the trusted code compares; each stop is a line |
| frames of another site, or other values in them | they are made by the program's lines, from its slots |
| a slice of another program or with other limits | the chain compares the fields |
| a part left out, or of another run | the proof's own check compares the states of the parts |

Each has a test that tries it and has to fail, with a proof that holds next to it.

## What is built

- **Stops** (`proofs/system/compiler/src/stops.rs`): where a program can stop, and what its frames hold there.
- **State** (`proofs/wasm-native/state`): the tree of memory pages, and a state's hash.
- **Lines for frames** (`lower/src/slices.rs`): for each stop some that write its frame as the runtime has it, and some that read it. A table of public cells (`Space::Sites`) says which lines belong to which stop. The system goes to them between slices, and they talk to it through a few cells (`Space::Border`).
- **The system** (`seal/system/src/slices.rs`, built as `slices.wasm`): takes the state before in, runs the slice, hashes the state after it, and says the slice's name.
- **The chain** (`src/slices.rs`): `follow` makes each name from the end of the slice before, so nothing that somebody hands in is compared with anything but a name.
- **On a device** (`packages/materializer/src/job-slices.ts`): the same names in TypeScript, and from each slice the checkpoint that the runtime would have saved, to the byte. The runtime goes on from it, and `ContinuationChain.advanceFromSlices` moves a chain by it. Whether a slice is proved is asked of the caller.

**Compared with the runtime:** 320 jobs with 3,891 slices leave the same frames, globals and memory (`tests/slices.rs`, `SLICES_OF`). For the jobs in `tests/slices.txt` also the state's name is the same, as TypeScript makes it from the runtime's checkpoint.

**The attempt above, made for real.** Somebody stops the program of a private balance after 17,047 fuel, writes 1,000,000 where 70 is left, and proves the last slice from there. The proof is right. The checker refuses it for a run, and so does a private topic (`last_slice` in `checker/examples/fixtures.rs`, `private-history-slice.test.ts`).

**What a slice costs.** The second slice of `sum --sort` with 200,000 fuel takes 1.27 million steps. The program has 1 MiB of memory or a little more, of which 15 pages of 4 KiB aren't zeros. 0.52 million of the steps look for these in the whole memory once the slice is over, 27 steps for 64 bytes. A small program (`private-balance.wasm`), stopped after about 400 fuel, takes 0.3 million.

Proofs were measured before one of two such passes over the memory was gone and hashing got cheaper, on 8 cores of a server (x86-64), each the second slice of its job:

| Program | Fuel | Steps then | Proof |
| --- | --- | --- | --- |
| `sum --sort` | 200,000 | 1.87 million | 9.2 s |
| | 1 million | 2.25 million | 9.0 s |
| | 4 million | 3.92 million | 11.9 s |
| `filter --upper` | 368,152, and the end | 0.52 million | 3.0 s |

It took up to 2.8 GB, and checking a slice about 0.3 s. A unit of fuel is about half a step here, so a small slice pays for its state and little else.

**Limits of this version**

- It hashes all memory that isn't zero at both ends, and looks through the whole memory for it, and not only at the pages that the slice touches. For a program with 20 MiB that is far too much. The lookup of pages in [the choices](#the-choices) replaces it.
- A slice is one proof, so it has at most about 2^24 steps. Parts lift that.
- One process, without files. It may read its input, write its outputs, and ask for its arguments, environment and descriptors. Any other call is refused before anything is proved.
- Refused by name: programs that take signals or drop a data segment, and those with a vector in a global or in a frame at a stop.

## The order

1. **The canonical stops in the lowering.** Built.
2. **The state.** Built.
3. **One process without files.** Each slice proved and a chain checked by names: built. A device makes the next checkpoint of it: built. Missing: slices in the pinned checker, and the lookup of pages.
4. **Parts.**
5. **Files and processes**, with the trusted system.
6. **One proof for many slices** ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md)): the names of the first state, the last one and the number of slices, whose check is the chain's.
