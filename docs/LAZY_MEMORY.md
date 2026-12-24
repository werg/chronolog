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
- **Support.** Chrome 137, Firefox 153 and Safari 27 (September 2026), and Node 24. Older ones need
  A as well. A step's reads of files pause this way
  ([WASI_PROCESSES.md](WASI_PROCESSES.md#a-step-pauses-where-it-lacks-content)). Missing pages do
  not yet: they go by A and speculation.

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

A residency check with A's restart, speculative attempts and D's prefetch is in place for programs
compiled with `compileWasmContinuation(bytes, { residency: true })`. It is **off by default** until
a real interpreter compiles within budget with it (see [the gate](#gate)).

- **A new transform version.** A program built with the check has the format
  `chronolog-asyncify-secondary-memory-prototype/v3+residency-2`
  (`WASM_CONTINUATION_RESIDENT_TRANSFORM`). Its code, and so its module hash and program identity,
  differ from a build without the check. Existing programs keep their keys and load whole images. A
  side module is built with the check exactly when its main is, and a main refuses a stored side
  build of the other format. A kept or claimed build (`continuationBuildKey`) names the transform in
  its key, so a resident build and a plain one of the same source are never taken for each other.
- **The check.** The main module defines a second memory, the residency map: one byte per 4 KiB
  page of the 32-bit address space (1 MiB, `__chronolog_continuation_resident`; side modules import
  it). A page's byte is set while that page or the next one is absent, so each load and store looks
  up one byte, that of the page its first byte is on, and an access that crosses into the next page
  is still caught. Zero means present, so a fresh instance and the pages `memory.grow` adds start
  present. `memory.copy` and `memory.fill` check every page of each range. Operands are evaluated
  before the check, so a quantum stopped in the middle of one never skips it. The checks come after
  fuel metering and charge nothing.
- **A miss never stops through Asyncify.** It calls `chronolog_continuation.miss(address)`, which
  fills the page and the next from what the device holds, or ends the attempt; the quantum then runs
  again from its checkpoint with the pages fetched (A). The first version stopped through Asyncify
  under `polls: 'fuel'`, which made every memory access a stop site: on CPython that multiplied
  Binaryen's memory past its 4 GiB heap, and the compile failed (`std::bad_alloc`, thrown as a bare
  number). Without stop sites the check adds about a fifth to the code and nothing to Asyncify.
- **Speculation.** After a miss in guest code, the attempt goes on as if the absent pages held
  zeros, to learn the other pages it needs, and ends at the first host call that touches memory, at
  its end (an outcome, a trap or a stop alike), or after `WASM_CONTINUATION_SPECULATION_PAGES`
  (4096) missed pages. It ends with every page it missed, and the host fetches them all at once.
  Nothing it computed is ever used: no outcome, no checkpoint, no host call past the first miss.
  Misses that do not depend on each other cost one restart; a chain of misses, each behind the last,
  costs one restart per link.
- **Read-ahead.** Each missed page is fetched with the rest of its 64 KiB block for the first four
  restarts of a step; then the blocks double, to 1 MiB (`lazyBlockPages`). After 8 restarts the step
  loads its image whole.
- **The host side.** WASI calls and the dynamic linker read and write guest memory through views
  that fill the pages they touch first, so the host never sees an absent page as zeros. Guest code a
  host call runs (a constructor in `dlopen`) does not speculate: a miss there ends the attempt.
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
  its pages present and misses none of them.
- **Determinism.** The output, read set, usage vector and fuel of a quantum are identical whether
  memory is lazy or eager, warm or cold, advised or not. Tests in
  `materializer/src/wasm-lazy-memory.test.ts` compare them under both poll policies, with a lost
  page, through speculation, and through a derivation table on a trusting and an executing replica.

### Gate

`pnpm tsx bench/wasm-lazy-memory.bench.ts` runs a notebook-like cell: a 64 MiB image whose first
quantum builds a heap, then an interpreter loop with scattered heap reads and a bulk copy. It
reports code size, compile time, warm run time (rounds interleaved across builds; `fuel/eager` is a
resident build resumed from the whole image, so the check's own cost shows apart from what a lazy
resume saves), and a cold resume's requests, nodes, bytes and time (plus `requests × --rtt`) for a
build without the check, with it under each poll policy, and with it plus advice. `--wasm
python3.wasm` adds code size and compile time for a real program.

With the first version (Asyncify stops), at 64 MiB and 50 ms per request: an eager cold resume made
9 requests for 16,361 nodes (9.4 s); a blind lazy one 545 requests (28.6 s); one with advice 10
requests for 607 nodes (1.3 s). CPython did not compile. With speculation, at 16 MiB: the check adds
21% to the code; a blind lazy resume makes 8 requests for half the image's nodes (one restart), one
with advice 9 requests for a tenth; warm, a lazy resume is the fastest and an eager resident one
costs what an eager plain one does. The check stays opt-in until CPython's build with it is
measured.

## Idle prefetch

What a replica will likely read next comes before anyone asks for it, while the session has
nothing else to do (`idle-prefetch.ts`, `LogSessionOptions.idlePrefetch`). Prefetching changes only
what the device's store holds. Content is addressed by hash, so no fold, run, key, claim or charge
depends on whether a node came early, late or on demand: `pageReads` charges the whole image either
way, and an executing replica runs the same steps with the same fuel.

It is aggressive by default. While idle it fetches at whatever the link gives: several requests in
flight, closure answers (never node by node), no per-minute rate and no throughput share. What makes
that safe is preemption:

- **When.** A job starts only when the platform reports idle time (`requestIdleCallback`; in a
  page's worker, a short timer), no content read anyone waits on is in flight, no domain is
  folding, and the page is visible. A demand read, a sync or a fold stops the job in flight before
  its next request (`idlePreempted`); its fetched nodes stay, and it runs again from its start
  later, so the nodes it already holds cost nothing. A demand read also cancels a pack on its way.
  A sync or a fold lets it arrive: a pack begins again from its root, so one that takes longer than
  the time between two syncs would be asked for again and again and never come. A server process has no idle signal and
  prefetches only when given a `schedule`.
- **Limits.** A storage-safety ceiling of 1 GiB a session (`budget.totalBytes`), lowered to the
  store's free space where the device reports it (`navigator.storage.estimate()`); a job stops at
  most one round of requests past it. Bytes are counted as `idleFetchedBytes`, and in `fetches`,
  `nodes` and `bytes` too.
- **Data saver.** The user's explicit signal (`navigator.connection.saveData`, read before every
  request) turns all speculative work off; only the fill of an image this session resumed goes on.
  The link's type or speed (2G, cellular) is not a signal. `idlePrefetch: false` or the
  application's `prefetch: false` turn idle prefetch off for anyone who wants less.
- **What, highest first.**
  1. What the page asks for: `app.prefetch(refs | { topic }, { priority: 'idle' })`, which returns
     a handle whose `cancel()` drops the job. A topic means the pages its processes and machines
     resume from next and the content its latest facts name.
  2. Working sets: a claimed answer that carries its claimers' advice (`hotPages`) hands it to
     the session (`onResumeAdvice`). `DerivationTable.prefetchAdvised` fetches those pages under
     each root the next step resumes from, one request per tree level. A notebook kernel's next
     cell then resumes warm. A root counts as held only once all its pages came.
  3. The rest of an image: a resident program that resumed lazily on this device without advice
     reports it with the image's size (`onBlindResume`). The whole image then comes in closure
     answers, up to its size (at most 256 MiB), which later steps share all but their written
     pages with. This fill is not speculative.
  4. Programs: the descriptor of a process this replica follows by claims, then its program and
     packages in closure answers.
  5. Content that the last facts of each fold batch of a public topic name (`cas:sha256-…` in a
     command's input, and the fact's declared content), at most 8 references a fact and 16 a
     topic, and at most 4 MiB of what each links: a reference does not say how much that is, and
     readers of a large tree read parts of it. What the store already holds of it counts, so a page
     opened many times does not take the tree in slices.

On the gate cell at 16 MiB, the fill after a blind resume (`fuel+fill`) takes 8 requests for the
remaining 7.5 MiB, after which a later cell fetches nothing. A 64 MiB image fills whole.

The TLA+ model's state space is unchanged. Idle prefetch adds no transition to the log, the fold
or the derivation state: it moves content into a store that the model already treats as able to
hold any node at any time (a demand fetch can do the same).

## Run prefetch

A `wasi-proc-v3` run this replica is about to execute fetches, before its first attempt, what it
reads at once (`DerivationTable` option `prefetchRun`, which the session gives its own tables and
each scratchpad's). Without it, a cold run faults on each in turn and starts again after each
fetch: on its program, then the image node, then the package roots, then each drive file. With
it, all of these are in flight together:

- the program, with all it links;
- the image node, then every mounted package's root, alone (what the first `/pkg` lookup of a run
  fetches anyway, never a package's files);
- the drive files that the latest answer this replica knows for the same descriptor read (executed
  or claimed: `earlierAnswer`), looked up in this run's drive as it is now, each with all it links.
  The drive's nodes on the way are fetched alone, a level at a time, up to 8 levels.

Only nodes not held are asked for, through the same requests as any fault (`#getContentOnce`), so
a run's prefetch and an idle job asking for the same node share one request. A program fetch for
a descriptor taken alone (`fetchProgram`) and the image fetch go out alongside. It is best effort and
timing only: a fetch that fails leaves the run to fault on what is missing, as without it, and no
output, read set, fuel, key or claim depends on it. A scratchpad's prefetch goes into its overlay,
as its faults do. What a run reads only after it starts (a package's library, a Python standard
library) still comes by its faults; on the cold scratchpad Python run in Node (`python3 -c`) the
two restarts this saves are each well under 100 ms, so the gain shows where each request takes
longer than the work between them, as in a browser.

The TLA+ model's state space is unchanged, for the same reason as idle prefetch's.

## A claim checked against another drive

A run's derivation leaves its context out, so a claim made over one drive is a candidate for the
same run over another. The candidate is checked by looking up, in this drive, each entry and
directory the claimed run read (`validateWasiProcV3Reads`): it is taken where they match, without
running. A node that lookup lacks faults as one read alone (`MissingContentNodesError`), so a
fold fetches the drive's nodes along those paths, a level at a time, and never what they link.
Before, the fold fetched the drive's root with its whole closure. On a 48 KB file no run read,
the reader fetched 113 KB with the old behaviour and 56 KB now, in 3 more requests of a few
hundred bytes each (wasi-package-faults). Which claims are candidates, and what a match decides,
are unchanged, and so is the TLA+ state space.

## Recommendation

- **Machines: D, done** (above).
- **Wasm continuations: A with speculation, and D's prefetch, implemented and opt-in** (above).
  - The residency check sits in the compiler pass that already inserts fuel guards. Bulk
    operations (`memory.copy`, `memory.fill`) check every page of their range, and pages added by
    `memory.grow` start resident. The `pageReads` charge stays the whole image, so fuel does not
    change.
  - Not B: stopping through Asyncify at every access is what made CPython's build run out of
    compiler memory. Speculation gets most of what B saved (independent misses cost one restart in
    all), and advice gets the rest.
  - Not C: when this was decided, only Chromium had it. Reads of files use it now.
- **Policy.** Resume lazily whenever the program has the check. With advice, the pages are
  prefetched before the run and it misses none. Without it, speculation batches what one attempt
  can see, blocks grow from the fifth restart, and the step loads its image whole after the eighth.
- **Gate.** The check is a compiler change, so it changes the program's hash and its profile: it
  is a new transform version, and existing programs keep loading whole images. Before turning it
  on, compare one notebook cell with the check against one without
  ([the gate](#gate)): run time, code size, and nodes fetched on a cold resume. On the synthetic
  cell it pays at every setting; it turns on by default once CPython builds with it within the
  compiler's memory.
