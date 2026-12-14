# Lazy process memory

A resumed process should fetch the memory pages its run touches, not its whole image. This page
compares the ways to get there for the two kinds of process Chronolog runs, and recommends one for
each. It is the U2 and U8 entry of the lazy replica audit (`LAZY_REPLICAS.md` on the lazy-replicas
track).

## Where things stand

- **Wasm continuations** (`wasi-proc-v3` quanta: CPython, notebook cells, jobs) keep memory as a
  Merkle page file of 4 KiB pages (`wasi-proc-v3-quantum.ts`, `CHECKPOINT_PAGE_SIZE`). A resume
  calls `readMerkleMemory`. It fetches the image's whole graph level by level
  (`hydrateMerkleMemory`, 64 nodes a batch) and copies it into linear memory before the first
  instruction runs. One notebook cell fetched 266 of the image's 272 nodes. The guest is charged
  `pageReads = ceil(memoryBytes / 4096)` for the resume, whatever the device held. Fetches are
  shared and bounded (`requestContent`), so the remaining cost is how many pages are fetched. A
  program compiled with the residency check (`residency: true`, opt-in) resumes lazily instead: see
  [Wasm continuations: residency check](#wasm-continuations-residency-check).
- **Machines** (`riscv-linux-v1`, the RISC-V emulator) already fault pages lazily. Guest RAM is
  read through `chronolog_pages.read`, and an emulator that exports `cm_resume` stops cleanly on a
  missing page (`pageMissing`: the faulting instruction did not happen). The host then fetches the
  page and continues the same machine (`machine-bridge.ts`). What machines lack is a working set to
  prefetch. Every page a resume touches costs a round trip.

Wasm has no page faults. Linear memory is one array. A load from a page that was never filled
reads zeros, which is a wrong answer and not a fault. Every option for Wasm continuations therefore
needs a check that the page is present. They differ in what happens when it is not.

## Options

### A. Residency check, trap and restart the quantum

The compiler adds a check before every load and store: `page = addr >>> 12`, one byte of a residency
bitmap in a secondary memory, and a branch. On a miss the program traps. The host fetches the page
plus a read-ahead window, then runs the quantum again from its checkpoint.

- **Cost.** About 6 added instructions per memory access. On memory-heavy code such as an
  interpreter this is the same order as software bounds checks, roughly 10 to 30 percent slower.
  The code grows about as much. Each miss re-executes the quantum from its start, so a quantum that
  touches `k` cold pages one at a time costs up to `k` partial re-runs. Read-ahead and a prefetched
  working set keep `k` small, but the worst case is quadratic.
- **Determinism.** Safe. A restarted quantum computes exactly what an uninterrupted one does. The
  host discards the aborted attempt's meter, as it already does for a missing dependency. The fuel
  charge must not depend on residency: keep `pageReads` charged for the whole image as today, or
  charge pages touched. Pages touched is a function of the run, so either is Tier-1 safe. Pick one
  and never charge pages fetched.
- **Support.** Plain Wasm and multi-memory. Runs everywhere the continuation runtime already runs.

### B. Residency check, stop through Asyncify

Same check, but a miss calls the continuation's stop import. The compiler already places these as
fuel guards (`wasm-continuation-compiler.ts`), and they unwind the stack through Asyncify. The host
fetches the page and rewinds into the same instruction. The guest sees nothing and nothing re-runs.

- **Cost.** The check costs what it does in A. Under `polls: 'fuel'`, every function that can reach
  a fuel guard is already instrumented by Asyncify, which is nearly all of them, so a miss adds
  little code. Under `polls: 'io'`, Asyncify instruments only the functions that can reach a
  waiting call. A check in every other function would force Asyncify over the whole program, so
  that profile would lose its smaller and faster code. One unwind and rewind costs about as much
  as a quantum boundary, with no re-execution.
- **Determinism.** Safe, if the stop is invisible to the guest. It must not count as a quantum
  boundary, change the fuel global or appear in the checkpoint index. The same `pageReads` rule as
  in A applies. A stop for a missing page must never be written as a checkpoint. If it were, two
  devices would record different step chains.
- **Support.** Everywhere: Asyncify is plain Wasm and is already required.

### C. Residency check, suspend through JSPI

Same check. A miss calls a `WebAssembly.Suspending` import that awaits the fetch, and the
instance's stack is suspended natively, with no Asyncify.

- **Cost.** The cheapest suspension: no unwind code and no rewind. The check still costs what it
  does in A.
- **Determinism.** Safe on its own terms. The suspension is invisible and nothing re-runs.
- **Support.** This is the deciding problem. JSPI has shipped in Chromium (137 and later). To my
  knowledge Firefox and Safari have not shipped it, and Node needs a flag. A page that runs
  processes in every browser cannot depend on it. Keeping a non-JSPI path anyway means maintaining
  B as well.

### D. Recorded working set (`hotPages`) and prefetch

A checkpoint records the pages the run touched, and a resume prefetches them in one bounded batch.

- **Machines.** The emulator sees every page access, so it can record the touched set at no extra
  cost (U8). A resume then fetches the working set in one request instead of one round trip per
  fault, and lazy faulting still covers the rest. This is a pure win.
- **Wasm continuations.** Without a residency check, a run cannot start with any page absent. A
  working set alone changes only the order of the full fetch, not its size. Recording reads also
  needs the check. Pages a quantum wrote come free, though: `writeDirtyMerkleMemory` already
  computes them. With A or B in place, the last quanta's dirty pages plus the stack region make a
  good prefetch set, and they cut the misses that make A expensive.
- **Determinism.** The working set is a hint. It is not part of what a step computes, so it must
  stay out of the step's output and read set: two devices that recorded different sets agree on
  everything else. It can travel in the checkpoint node as unhashed advice, or as a separate node
  the checkpoint does not commit to.

## Machines: recorded working sets

Option D is in place for machines.

- **Recording.** A machine records each RAM page it reads or writes through `chronolog_pages`: the
  first `MACHINE_HOT_PAGES_MAX` (1024 pages, 4 MiB) it touches. The record costs nothing the guest
  sees. At each checkpoint the sandbox keeps a working set, `{ from, to, pages }`, with the RAM root
  the machine opened at and the roots it checkpointed to. The sandbox hands the sets to
  `onMachineWorkingSets` once the invocation ends.
- **Advice, not state.** `DerivationTable` stores a run's sets as one content node
  (`chronolog-machine-hot-pages/v1`, at most 64 KiB, pages as runs, roots as bare hashes, no
  links). The node is not part of the output, the read set or any key. The run's claim names it
  beside its read set: `context: { reads, hotPages }`. Two replicas that recorded different sets
  sign different claims of the same run, and those claims agree on everything that counts. Fetching
  the node never pulls a RAM tree.
- **Prefetch.** Before a machine run, the table looks at each content root the request names. It
  finds advice for that root in one of two places:
  - the claims of this run, which give its exact working set when this replica verifies it;
  - the claim of the answer whose output named the root, for the next step.

  The table fetches the pages under that root with `prefetchMerklePages`, one request per tree
  level: the manifest, the interior nodes on the pages' paths, then the leaves. It fetches no
  sibling and no subtree, and a root it ran from or to is never prefetched again.
- **Cost.** Without advice, the fold's fault on the RAM root fetched the whole image, then ran
  again. With advice, the run starts with the touched pages present: no restart, and one request per
  tree level (five for a 256 MiB machine) after the advice node. A page the advice missed faults in as before.
- **Determinism.** Fuel charges every node a run visits, whether the node was held or fetched, so
  a prefetched page costs the guest what a faulted one did. A missing-page stop is never a
  checkpoint (`MachineCallLog`). The sets stay out of outputs and read sets. Tests in
  `materializer/src/machine-hot-pages.test.ts` compare the output root and usage vector of an eager
  cold replica, a cold replica with the advice, and the replica that ran first.

## Wasm continuations: residency check

Option B, with A's restart under `polls: 'io'` and D's prefetch, is in place for programs compiled
with `compileWasmContinuation(bytes, { residency: true })`. It is **off by default** until the
gate below says it pays.

- **A new transform version.** A program built with the check has the format
  `chronolog-asyncify-secondary-memory-prototype/v2+residency`
  (`WASM_CONTINUATION_RESIDENT_TRANSFORM`). Its code, and so its module hash and program identity,
  differ from a build without the check. Existing programs keep their keys and load whole images. A
  side module is built with the check exactly when its main is, and a main refuses a stored side
  build of the other format. A kept or claimed build (`continuationBuildKey`) names the transform in
  its key, so a resident build and a plain one of the same source are never taken for each other.
- **The check.** The main module defines a second memory, the residency map: one byte per 4 KiB
  page of the 32-bit address space (1 MiB, `__chronolog_continuation_resident`; side modules import
  it). Zero means present, so a fresh instance and the pages `memory.grow` adds start present. Each
  load and store checks the first and last page it touches; `memory.copy` and `memory.fill` check
  every page of each range. Operands are evaluated before the check, so a quantum stopped in the
  middle of one never skips it. The checks come after fuel metering and charge nothing.
- **A miss under `polls: 'fuel'`** calls `chronolog_continuation.miss(first, last)`, which stops
  through Asyncify. The host fetches the missed pages' 64 KiB blocks, fills them and rewinds the
  same instance. The stop is not a quantum boundary: the fuel global, the quantum's counters and the
  checkpoint never see it.
- **A miss under `polls: 'io'`**, or inside a call that cannot unwind (a host import running guest
  code), restarts the quantum (A): the attempt is discarded, the pages are fetched, and the quantum
  runs again from its checkpoint. After 8 restarts it resumes eagerly.
- **The host side.** WASI calls and the dynamic linker read and write guest memory through views
  that fill the pages they touch first, so the host never sees an absent page as zeros.
- **Resume.** A lazy resume does not call `readMerkleMemory`. It opens the image's page file and
  fills pages as the run touches them. A page no device can supply stops the step as a missing node
  (`MISSING_DEPENDENCY:cas/<hash>`), never as an outcome. The next checkpoint is written over the
  previous image, and only pages the run touched are compared, so an untouched page is never
  written back. The `pageReads` charge stays `ceil(memoryBytes / 4096)`.
- **Working sets.** A resident quantum records the pages it filled or wrote
  (`QuantumWorkingSet`, `{ from, to, pages }` over the memory roots it resumed from and checkpointed
  to). `DerivationTable` keeps them as machines' advice (`chronolog-machine-hot-pages/v1`), names
  them in the claim beside its read set, and before a quantum runs prefetches the advised pages of
  the memory root it resumes from, one request per tree level. A run with this advice starts with
  its pages present and stops for none of them.
- **Determinism.** The output, read set, usage vector and fuel of a quantum are identical whether
  memory is lazy or eager, warm or cold, advised or not. Tests in
  `materializer/src/wasm-lazy-memory.test.ts` compare them under both poll policies, with a lost
  page, and through a derivation table on a trusting and an executing replica.

### Gate

`pnpm tsx bench/wasm-lazy-memory.bench.ts` runs a notebook-like cell: a 64 MiB image whose first
quantum builds a heap, then an interpreter loop with scattered heap reads and a bulk copy. It
reports code size, compile time, warm run time, and a cold resume's requests, nodes, bytes and
time (plus `requests × --rtt`) for a build without the check, with it under each poll policy, and
with it plus advice. `--wasm python3.wasm` adds code size and compile time for a real program. The
check stays opt-in until those numbers show that it costs less than the fetch it saves on a
typical cell.

## Recommendation

- **Machines: D, done** (above).
- **Wasm continuations: B, with D's prefetch, implemented and opt-in** (above).
  - Add the residency check in the compiler pass that already inserts fuel guards. Bulk
    operations (`memory.copy`, `memory.fill`) check every page of their range, and pages added by
    `memory.grow` start resident.
  - Stop through the existing Asyncify unwind on a miss. Keep the `pageReads` charge for the whole
    image, so fuel does not change.
  - Under `polls: 'io'`, take A's restart path instead of instrumenting every function. Those
    quanta run until the program waits, so restarts are rare.
  - Not C: it would split the runtime by browser for a gain B already gets.
  - Not A alone: re-execution on every miss is what B avoids at almost no extra code under
    `polls: 'fuel'`.
- **Gate.** The check is a compiler change, so it changes the program's hash and its profile: it
  is a new transform version, and existing programs keep loading whole images. Before turning it
  on, compare one notebook cell with the check against one without
  ([the gate](#gate)): run time, code size, and nodes fetched on a cold resume. The check must
  not cost more than the fetch it saves on a typical cell.
