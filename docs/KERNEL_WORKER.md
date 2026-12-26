# Reducer worker: keeping the session live during long reducer calls

A QuickJS reducer call is one synchronous WebAssembly call. A domain fold awaits each reducer call
in turn and never interrupts one, and a metered call may run its whole fuel budget (minutes) while
an unmetered (`trusted`) one may run longer. Whatever thread runs that call stalls with it:
heartbeats, sync links, WebRTC relaying, storing incoming operations, local queries and signing the
user's own writes.

Reducer calls therefore run on a **reducer worker**: a dedicated thread (a nested dedicated Worker
in the browser, a `worker_threads` Worker in Node) behind one interface, `ReducerHost`. Page logs
(`LogApplicationSession`) use a `WorkerReducerHost` by default (`defaultReducerHost()`): in a browser
page Worker the tab owner's pool (`serveTabWorkerOwner`), in Node the pool of
`createNodeReducerHostAt(...)` when passed as `reducerHost`. Where no worker can run (no `spawn`,
Cloudflare Workers, a Node process that passed none) the same host runs every call on its
**in-process endpoint**: the worker protocol served on the calling thread, so messages, host reads,
proxies and errors take one code path. A caller can pass a bare
`QuickJsSandbox` as `sandbox` instead.

## The boundary

The boundary is the reducer invocation (`ReducerSandbox.invoke`), not the domain fold (`DomainFoldEngine`).

Measured against the code, everything that can run unboundedly long on a session thread is inside
`QuickJsSandbox.invoke` (QuickJS, `chronolog:wasm`, the SQLite-CAS VM and every
nested `ctx.query()`).
The fold's own work per fact (ordering, authority checks, state staging, checkpoints, commit) is
small. On a worker host the fold's await of each call is a message round trip, so the session
thread serves other work while the call runs; on the in-process endpoint the call holds the thread
until it returns.

Moving the fold itself would put its synchronous getters (topic state, outcomes, cuts, ...) and
every consumer (authority registers, key groups, read views, checkpoints, forks) behind a
mirrored-state proxy. Cutting at the
invocation keeps every caller unchanged and makes the worker stateless with respect to consensus:
it holds caches only.

| Thread | Owns |
| --- | --- |
| Session | domain folds, canonical order, outcomes, commit, checkpoints, the CAS store and its persistence, facts and outbox, signing, sync, network, participation, queries' kernel-side caches |
| Reducer worker | `QuickJsSandbox` instances (one per kernel), QuickJS images and module cache, the SQLite-CAS driver (loaded on demand), the WASM sandbox, a read-through CAS cache per session CAS, mirrors of the topic states it was last sent |

## The pool: no call waits behind a long one

A worker runs one call at a time, so the host keeps a small **pool** (`WorkerReducerHost`):

- A call goes to a worker with nothing in flight, the oldest first (warm caches).
- When every worker is busy, the call waits for the first to free up or for a fresh worker, and one
  more worker starts for each call waiting. So a long call (a 58 s Linux boot run as a
  `chronolog:derive` derivation, a heavy metered reduce, a long query) never delays the next
  write's reduce. A call suspended on a host read keeps its worker, so the derivation it resolves
  runs on another worker and never deadlocks behind it.
- Once every worker has been busy for `spareAfterMs` (100 ms), a spare starts, so the next call does
  not wait for a worker to load while a long call runs.
- Until a first worker listens (its module graph still loading), calls run on the in-process
  endpoint, so a cold boot is never delayed by a worker start.
- A worker beyond the first stops after `idleMs` (30 s) idle while another is free: a second worker
  exists only while something long runs.

### Scheduling: priority, cap and ceiling

- **Priority** (`ComputePriority`): `own` (this device's writes and queries) > `ingest` (others'
  facts, the default) > `verify` (backlog) > `long` (derivation jobs nobody waits on). A freed
  worker takes the most urgent waiting call, first come first served within one priority. A caller
  may set `ReducerInvocationInput.priority`; a local query (`input.local`) is `own`, and folding a
  fact this device signed is `own` (`ModuleProgramOptions.localAuthor`: the authored write, its
  preflight and its derivations). A cold replay of this device's own history folds those facts at
  `own` too, ahead of peers' `ingest` work; the order work is scheduled in never changes a result. It is scheduling only: stripped before posting, never part of a
  memo key, the VM image key, a result or anything hashed.
- **Nested runs never queue**: a run its caller is suspended on (a `derive` host read's derivation
  run or machine run, a job's `topicQuery`) carries the caller's priority and `nested`
  (`DeriveScheduling`, through `DeriveHost.resolve`, `DerivationJobEnv` and
  `ReducerInvocationInput.nested`). It takes a free worker, else a worker started for it (served
  before any queued call), else the in-process endpoint; never a place behind other work.
- **Cap**: at most `maxWorkers` (default `computePoolCap()`: `hardwareConcurrency − 1`, at least 1,
  1 on a phone) workers count as active. A worker suspended on a nested run (a `derive` or
  `topicQuery` host read) does not count, so the run it waits for gets a worker.
- **Ceiling**: all workers, suspended ones included, stay within the cap plus `nestedWorkers`
  (`NESTED_WORKERS`, 8). Past it, while some call waits on a nested run, the next call runs on the
  in-process endpoint instead of queueing: it may be the very run a suspended worker waits for.
- **Long work never blocks own work**: when every worker the cap counts runs long work (a job, or a
  call busy for `spareAfterMs`) and no worker may start, an `own` or `ingest` call runs on the
  in-process endpoint (on a phone: the one worker boots Linux, the user's write still folds). One
  that queued while a worker was busy for less than `spareAfterMs` moves there once that worker
  turns long (a timer at its call's start plus `spareAfterMs`).
- **Bounded waiting for `long` (aging)**: a `long` call is a Linux command, a machine derivation
  or a build the user started, so it must not starve while the user types or peers sync. A queued
  call's rank rises with its wait: one priority level per half of `agingMs` (`LONG_AGING_MS`, 2 s,
  tunable per host), so `verify` ranks with `ingest` after 1 s and `long` after 2 s; it never
  outranks `ingest`, and among equal ranks the older call goes first. Once a `long` call has aged
  to `ingest`, an arriving `own` call that finds no free worker runs on the in-process endpoint
  instead of queuing ahead of it (`own` can always run there). With a cap of 2 or more, `own` and
  `ingest` never take the last worker a queued `long` call needs: a freed worker goes to the oldest
  `long` call when no other worker runs long work, so long work always makes progress on one
  worker while urgent work has the rest. An `own` call queued while the kept worker serves long
  work waits for the next free worker, or moves in process through the long fallback once every
  counted worker is long.
- **Re-checked, not only timed**: whenever what made a call wait changes (a starting worker fails,
  a call becomes a derivation job, a worker's capacity changes), queued `own` and `ingest` calls go
  through the long fallback again. A worker that failed to start is not counted on for it: until
  some worker listens again, the fallback treats no worker as able to start.
- **No stranded calls**: when the last worker fails and no other can start (a spawn failing after
  workers ran), calls still waiting run on the in-process endpoint (`strandedInProcess`); a worker
  that failed to start is not retried for them (a spawn that keeps failing would loop).
- **An aborted call keeps its worker busy**: `abortCalls` rejects a sandbox's calls at once, but a
  worker thread still runs them; it counts as busy (`draining`) until each reply arrives, and what
  a late reply reports beyond its answer (a jet divergence) still applies at the session.

`poolStats()` counts `byPriority`, `waited`, `nestedInProcess`, `longInProcess`,
`strandedInProcess` and `computeTasks` (`reducer-pool-scheduling.test.ts`; folds under every
priority, at the cap and through the long fallback agree in `page-log-host-parity.test.ts`).

Which worker ran a call never changes its result: workers hold caches only, and each call's fuel,
meter, outcome and state are those of the in-process sandbox (`page-log-host-parity.test.ts`).
`poolStats()` counts workers spawned, calls per path and calls that waited (regression counters,
`page-log-reducer-pool.test.ts`). This replaced the v2 `consensus` / `local` lanes and
`callRunningFor` (no page-log caller).

## Message protocol (plain structured clone; no SharedArrayBuffer, no COOP/COEP)

Session to worker:

- `init { quickjs?: WebAssembly.Module }` once per worker; `sqlite { module?: WebAssembly.Module }`
  when a kernel first needs `chronolog:sqlite` (a compiled module, posted, never recompiled). The
  session's `BuiltinRuntime` loads it once and hands the same module to the worker
  (`ReducerHost.useSqliteWasm`), so it is never downloaded or compiled twice: a worker sandbox
  whose session runtime provides SQLite (`open.options.sessionSqlite`) asks for it with a
  `builtin` host read, and the session posts `sqlite` before the answer (the worker takes that
  message at once, not behind the running call).
- `open { sid, options }` / `close { sid }`: one sandbox per kernel (engine options only).
- `invoke { id, sid, cid, input, topics, capTopics }`: the invocation input without its `cas`
  object and callbacks; `cid` names the session CAS it reads and writes. A callback the session
  answers (`derive`) is named in `input.hostReads` instead (see below). A call gets the topics that
  calls of this sandbox read lately (at most 1,024; of a domain with up to 64 topics all), as a
  delta against what the sandbox was last sent, compared by reference (kernel topic values are
  immutable, so an unchanged topic is the same object). For any other topic it asks (`topicState`,
  `topicList`), so a call costs what it reads, not what its domain holds. `state` that is one of the topics is sent
  as a reference to it.
  It also asks for a topic still in storage, and for every topic of a call that runs beside unfinished facts:
  the fold then knows what the call rests on.
- `job { id, sid, cid, job, hostReads, jets? }`: a derivation job (below): plain data, the session
  callbacks it may ask named in `hostReads`.
- `compute { id, kind, input, jets? }`: a compute task (below): no sandbox, CAS or host reads.
- `jets` (on `invoke`, `job` and `compute`, workers only): the session registry's live worker-safe
  jets for this call and its audit rate (`jetsForWorker`, see "Jets on workers").
- `cas { rid, values }`: the reply to a worker CAS read.
- `read { rid, reply }`: the reply to a host read, `{ value }` or `{ error }` (a `WireError`).

Worker to session:

- `get { rid, cid, keys }`: CAS keys the worker's cache misses (a fault, or its read-ahead).
- `read { rid, id, read: { kind, payload } }`: a host read of call `id` (below).
- `use { sid, builtin, logId }`: sandbox `sid` used a builtin (`chronolog:machine`,
  `chronolog:sqlite`) on `logId` for the first time on this worker; the host calls the session
  runtime's `noteUse(builtin, logId)` (the runtime of the sandbox's `QuickJsSandboxOptions.builtins`),
  which its prefetch hints read. Fire-and-forget, no reply.
- `done { id, value | error, puts, durable?, reads, perf }`: the result, every node the call
  `putSync`'d (in order), for a job the nodes it stored durably (`{ hash, bytes, partition }`,
  stored with `putManyVerified` before the job answers), the hashes `onCasRead` observed, and the
  worker's perf-counter deltas (merged into the session's `perfCounters()`, so boot budgets keep
  seeing `vm.*` and `reducer.*`; a compute task's under `pool.worker:`), and `jets?`, what the
  call's jets did (`WireJetReport`: hits, audits, quarantines, jets it could not build).

A worker announces itself with `ready` once it listens (a browser Worker drops messages delivered
before that), and nothing waits for it: until a worker is ready calls run in process, so a worker
still loading its module graph (seconds on a slow or failing network) never delays a session's
first materialization (a new device's key and enrolment, a cold boot). The worker takes over at its
first call after `ready`. A worker that fails to load, or is not ready within 20 s, while no worker
ever listened, is given up and every call runs on the in-process endpoint. With `deferStart` no worker starts before `host.start()`: a browser page Worker
starts its reducer workers shortly after its session opens, so their module loads (each worker
evaluates the page Worker's module graph again) never compete with the page's boot.

Each worker runs one invocation at a time, in arrival order (the in-process endpoint runs them
concurrently, as a bare sandbox does). Errors cross by kind:
`MissingDependencyError` (hash, kind, parent), `CasMissingNodeError`,
`ReducerStuckError`, `OperationalTimeoutError`, otherwise `Error` with its message and name.

## Host reads: session callbacks on a worker

An invocation can carry callbacks that read session state, such as `derive` (`chronolog:derive`, a
`DeriveHost`). Functions cannot be posted, so the
host strips them and names their kinds; the worker gives the sandbox proxies that ask the session
over one generic channel (`HOST_READS` in `reducer-host.ts`, `HostReads` and `HOST_READ_PROXIES`
in `reducer-worker.ts`):

| Kind | Payload | The session answers |
| --- | --- | --- |
| `derive` | `{ request }` | `input.derive.resolve(request, view)`, then `input.derive.answer(request, view, input.tx?.factId)`, with `view` = `{ topics, topicBindings, imports }` |
| `topicState` | `{ name }` | the state of the topic, loaded from storage when it is still there |
| `topicQuery` | `{ topic, query }` | a job's `queryTopic(topic, query)` (`chronolog_proc.log_query` of a descriptor with `queriesLog`) |
| `builtin` | `{ builtin: 'chronolog:machine' }` | `builtins.load(builtin, { logId })` on the session sandbox's runtime, answered `{ builtinId }` |

- `derive`: the proxy's `answer` reads the call's answers; a miss ends the attempt with the
  sandbox's existing `DerivationPendingError`, whose retry calls the proxy's async `resolve`, which
  asks the session and keeps the answer.
- `topicState` is synchronous: a miss throws `HostReadPendingError` (uncatchable, latched like a
  pending derivation), the sandbox's retry loop awaits its `load()`, and the call runs again
  (`HOST_READ_LIMIT` after 1024 reads per call; each distinct key costs one attempt).
- A read the session cannot answer ends the call; the program never learns of it. The error
  crosses as a `WireError`, and the host rethrows the session's own error object (a
  `FoldInterruptedError` stays one).
- `builtin`: a worker sandbox whose session sandbox has a `chronolog:machine` provider
  (`WireSandboxOptions.machine`) gets a provider of its own that asks the session, so the first
  import of the machine loads it through the session's runtime: its state and load progress
  (`fetching`, `ready`) show where the application looks. It is asked under the running call's id.
- Each handler says from its `HostReadContext` (`{ input?, job?, builtins? }`) whether a call
  offers it (`offered`) and answers it (`serve`).
- Only the final attempt's meter and result are reported, so outcome, state and fuel equal the
  in-process sandbox's. To add a kind (lazy `ctx.can` / holders reads), add its payload to
  `HostReadPayloads`, its handler to `HOST_READS` and its proxy to `HOST_READ_PROXIES` (an
  invocation field) or `JOB_READ_PROXIES` (a job's).

## Derivation jobs: WASI derivations on a worker

`DerivationTable` runs `wasi-proc-v3` and `wasi-process` descriptors itself, not through a reducer
call. They run as **jobs** (`derivation-job.ts`): `ReducerSandbox.runJob(job, env)` takes a worker
from the pool as a call does, posts the job (descriptor, inputs, context, partition, `drvHash`,
`auditMode`, the receipt verifier's bytes), and the worker runs `runDerivationJob` on its CAS. A
sandbox without `runJob` (a bare `QuickJsSandbox`) runs the same function in process, so output,
reads, fuel and the content written are the same whichever ran it
(`page-log-host-parity.test.ts`). A long WASI run (a Linux boot) holds one worker; the reduce
that asked waits on another; writes, ingest and queries take a third
(`page-log-reducer-pool.test.ts`).

- Log queries (`queriesLog`) cross as `topicQuery` host reads.
- Durable writes (the run's derivation and result nodes, streams as blobs) are recorded by the
  worker's store and stored in the session CAS before the job answers; staged writes cross as a
  call's `puts`.
- Errors cross as a call's do (`MissingDependencyError` stays one, so the fold waits for the
  content).
- Jets: a worker runs the job with the session's live worker-safe jets ("Jets on workers"); a job
  whose jet a worker cannot run stays on the session thread. A page log has none unless the
  application registers one (`setDefaultJetRegistry`).

## Compute tasks: pure work on the same workers

A compute task (`@chronolog/kernel` `compute-pool.ts`, `ComputeTask`) is a pure function of its
input named by `kind`: the worker serves the kernel's (`kernelComputeTasks`, e.g.
`signature-receipts`). `WorkerReducerHost` is the device's `ComputeRunner`: `runTask(kind, input,
{ priority, chain, transfer, jets })` (default priority `verify`) and `runBatch` (parts across
workers, results in input order). A task opens no sandbox and has no CAS or host reads, so a worker
that ran only tasks never instantiates QuickJS or SQLite (`reducer-worker.sandbox.open`,
`reducer-worker.sqlite.load` stay 0). Tasks of one `chain` run one after another. In process (no
worker, or the fallbacks above) the in-process endpoint runs the same task, so the answer is the
same (`sameComputeValue` in process, on one and on N workers).

The session prewarms signatures this way (`prewarmSignatures`): workers return receipts for the
signatures they accepted, the session takes them into its verification memo, and its unchanged
checks find them there. The pool never decides what is accepted. A prewarm is opportunistic
(`ComputeRunOptions.opportunistic`): one part per worker free now, each run only on a free worker,
never queued and never on the session thread (it would only do the session's checks earlier while
the session waits); a part that finds no free worker is skipped (`ComputeSkippedError`), and fewer
than `PREWARM_MIN_CHECKS` checks are not sent. A compute task given jets (`runWithJets`) holding a
live one workers cannot run runs on the in-process endpoint, as a sandbox's calls do.

## Jets on workers

One jet dispatch, wherever a call, job or task runs (`@chronolog/kernel` `worker-jets.ts`):

- A jet that may run on a worker says how a worker builds it: `ChronologJet.worker`
  (`JetWorkerEntry { module, export?, args?, workerSafe }`). The worker imports `module` and calls
  its export with a registry of its own and `args`; the jet it registers under the same id,
  program and profile answers there. Only a binding that loads in a worker thread, and in several at
  once, says `workerSafe: true` (plain JavaScript, WebAssembly, a context-aware N-API addon). Without
  it (or when a worker reported it could not build the jet) the jet's runs stay on the session
  thread: a sandbox holding such a live jet for reducer calls (`riscv-linux-v1`, `wasm-pure`) runs
  its calls in process, and a `wasi-proc-v3` job whose jet it is runs here.
  A jet a worker could not build stays off workers for a while that doubles with each failure (1 s
  up to 60 s, `UnavailableJets`), and the worker builds it afresh when it is sent again.
- `workerSafe` and process-wide native state: workers share one process, so an addon's process-wide
  state is shared too. The wasmtime WASI jet's pooling allocator has one pool of instance slots
  (`total_memories`) for the whole process: N workers running it at once draw from the same slots,
  and a run that finds none falls back to the canonical engine (same result, slower). Its
  `workerSafe: true` holds because that fallback is a slower run, never a different one; a jet whose
  shared native state could change a result must not say `workerSafe`.
- The session registry decides: each call to a worker carries its live worker-safe jets
  (`jetsForWorker`; never a quarantined one) and the registry's audit rate. A profile's own jet
  left out (quarantined, not worker-safe, or not built there) is sent as `blocked`: the session's
  registry resolves that profile to its own jet or none, never to the profile-free jet, and so does
  the worker's. The worker's `WorkerJetRegistry` resolves, samples (`auditSampled`, the same rule
  and rate) and audits exactly as the session's registry would (driven in process by
  `packages/kernel/src/worker-jets.test.ts`).
- The worker reports back (`done.jets`): hits and audits count in the session registry, and a jet
  it quarantined after a divergence is quarantined there (`recordDivergence`, `onDivergence`), so
  the next call is not sent it. Audit mode sends no jets.

Jet vs canonical on a worker gives the same outcome, fuel and meter, a worker divergence is
quarantined at the session and the next job runs canonical (`page-log-host-parity.test.ts`).

## CAS, missing data and writes

The worker's CAS is a `ContentAddressedStore` over a remote `BytesStore` whose reads are answered
by the session CAS (`getStoredMany`: staged, cached or persisted, a public node as it is stored; the
worker's store inflates and checks it), so every node the session can read the
worker can fault in, and nothing else. The sandbox's existing demand-paging loop is unchanged: a
synchronous miss ends the attempt, `ensureLoaded` fetches the node (and its read-ahead) from the
session, and the call restarts with a fresh budget. A node the session does not hold either ends
the call `MissingDependencyError`, which suspends the operation exactly as before; the session
pulls it from peers or mirrors and rematerializes.

Writes (`putSync` from reducers, SQLite pages, `chronolog:cas.put`) are recorded and replayed into
the invocation's session CAS with `putSync` before the result is returned, so they land in the
caller's staged batch as they did in process, and the worker keeps them cached for the next call. A job's
go with its durable writes, compressed on the worker.

## Execution state

Reducers read execution state (`ctx` receipts, topic and author heads, SQL `chronolog_*`
functions) through an `ExecutionStateView`. Committed partitions are CAS roots and cross as-is.
A live partition (during replay) crosses as its last staged root plus the entries touched since
that stage (the kernel stages every 16 operations), so a view costs a handful of entries per call,
not the partition. If a rewind ever reached below the last stage the partition stages itself
first; staging is a pure function of its content.

## Determinism

Unchanged by construction. The worker runs the same sandbox code on the same input: the kernel
still decides canonical order, and the worker sees invocations in exactly the order the kernel
issues them. Worker state is cache only (modules, CAS nodes, topic mirrors keyed by the values they
were sent); a cache miss can only cost a restart, never change a result. A test replays a large
log through the in-process and the worker host and compares state roots and digests.

## Compiling WebAssembly

A synchronous compile holds its thread for the whole compile. On a session thread (a page, a Node
process's main loop) a large module is a visible stall, and a browser's main thread refuses one
past its own limit. Every compile and instantiation goes through `@chronolog/canonical`'s
`wasm-compile.ts`, and the lint rule `no-restricted-syntax` refuses `new WebAssembly.Module`,
`new WebAssembly.Instance`, `WebAssembly.compile` and `WebAssembly.instantiate` elsewhere (tests and
a few named fixtures and prototypes excepted):

- `compileWasm` compiles asynchronously, and `WasmModuleCache` shares one compile per key among
  concurrent callers and serves synchronous readers once it is ready.
- `compileWasmSync` remains for a caller that must answer synchronously (a host function of a
  running guest). It is counted (`wasm.compile.sync`), and a module past
  `WASM_SYNC_COMPILE_LIMIT` (64 KiB, the size past which a compile is a noticeable stall) counts
  again as `wasm.compile.sync-large`: every path with an async boundary compiles there first, so
  that counter stays at zero in normal operation.
- `instantiateWasm` instantiates a compiled module: cheap, and a fresh instance per call stays
  the contract for authority hooks, finality verifiers, receipt verifiers and `chronolog:wasm`
  calls (their mutable globals are not all reachable from JavaScript, so a reused instance could
  not be reset reliably). ML-DSA's one instance is reused by design (its key caches).

Where a synchronous run reaches a module it has not compiled (a `wasi-proc-v3` process spawning
a `/pkg` child, a quantum child, a proof run's engine), a module past the limit stops the run with
`PendingWasmCompileError`: the runner compiles it asynchronously and runs again from the start,
with a fresh meter, exactly as after a missing CAS node; only the final attempt's charges count. A
run's root program compiles before the run starts. Children are not compiled ahead (a package can
name a whole distribution, and only the run knows which binaries it spawns), so a run that first
reaches K distinct large child modules restarts up to K times; compiled modules stay cached per
process, so later runs of those programs restart for none (`wasi-proc-v3.compile-restart` counts
the restarts). An aborted attempt leaves nothing behind
but content-addressed nodes its `cas_put` calls wrote (as after a missing node): its staged writes,
reads, output and observer reports are dropped with it. ML-DSA's module compiles at session open
and worker start (`preloadMLDSA65`). Authority hook bodies (inline in `authority_rules` facts, up to
256 KiB) compile asynchronously before the authority fold takes the facts that bind them
(`prepareAuthorityHooks`: a session's ingest and local authoring, the service's submit and stored
facts, recovery); only a body that stands for its ref is compiled, since the
cache is keyed by ref. A reducer call that reaches a large module it has not compiled (a machine
emulator at `open`, a `chronolog:wasm` module or a pure-WASM reducer) throws
`PendingWasmCompileError`. The program cannot catch it (it latches like a missing node). The
sandbox compiles the module asynchronously and runs the call again from the start (`vm.compile-restart`,
`MAX_COMPILES_PER_INVOCATION`, 16 per call; past it the module compiles synchronously, counted as
`wasm.compile.sync-large`, and the call runs again); only the final attempt's meter and result count. A `chronolog:wasm` module
whose asynchronous compile fails compiles synchronously on the next attempt, so its refusal reads the
same as on the sync-only path.

The bytes decide the module's behaviour however it was compiled, so none of this changes an
outcome, a fuel count or a receipt: `setSyncWasmCompiles(true)` puts every compile back on the
synchronous path, and the tests compare both paths' outputs, fuel and reads.

Where the host has `CacheStorage`, Chronolog's own modules of 64 KiB or more are kept there and
compiled from there, so that the browser can keep their compiled form (`compileWasm(…, { cacheCode: true })`, the cache `chronolog-wasm-code-v1`, at
most 48 of them), so a page that is opened again doesn't compile them anew. A program of a log is
never kept so. `wipeBrowserProfile` clears the cache.

## Queries, writes, receiving and persistence during a long call

What follows holds for a page log (`LogSession`, `LogApplicationSession`) on a worker host with a
worker running. On the in-process endpoint (a Node process that passed no `reducerHost`, a browser
page Worker where nested Workers cannot start, Cloudflare Workers) a long call holds the session
thread, and everything below waits for it.

- **Queries and writes in other domains** run on a free worker of the pool while the long call
  holds its own, so they answer and fold at once.
- **Writes to the domain the long call folds** are signed at once, then wait for it: a domain
  folds its facts in order under its lock (`withDomainLock`), and the write is folded onto the live
  engine, stored and queued for upload when the lock frees. A write with `attest: 'deferred'` while
  the service is online is stored and queued at once, without folding here; its outcome comes from
  the settled fold.
- **Receiving**: a pull from the service or a peer's delivery checks each fact and stores it
  (`putReceived`, `putFact`) before it folds the domain; the fold waits for the domain's lock. A fact
  that arrived during a long call is therefore durable at once and folded by the next fold of its
  domain; the pull or delivery resolves once that fold is done.
- **Persistence** (`LogSessionStore`) and content-store writes stay on the session thread. A call's
  writes reach the session's content store before its result is returned (see "CAS, missing data
  and writes").

## Runtimes

- Browser: `createBrowserReducerHost()` spawns nested dedicated Workers from the owner Worker's own
  script (`self.location.href`, type `module`, a reserved `name`); `serveTabWorkerOwner` serves the
  reducer protocol when it finds itself started under that name. The tab owner creates this pool
  (deferred), registers it as `defaultReducerHost()`, passes it to `openSession` as `reducerHost`,
  starts it once the session is open, and closes it with the owner. Nested dedicated workers work in
  Chrome, Firefox and Safari (15.5+); no extra asset or bundle entry is needed.
- Node: `createNodeReducerHostAt({ workerUrl })` (`@chronolog/peer-session/native`) runs a
  worker entry that serves `@chronolog/peer-session/reducer-worker` in `worker_threads` (idle
  workers are unref'd).
- Cloudflare Workers (blind host, hosted MCP): no `spawn`, so the host's in-process endpoint runs
  reducer calls (`hosted_cpu_budget` still bounds them).

## Risks

- Per-invocation message overhead (one round trip, small payloads; topic deltas by reference).
  Boot workloads are tens to hundreds of calls; a large replay pays ~tens of microseconds per call.
  Watched by the Tendriller bench gate.
- Cold worker CAS: the first calls fault in modules and state pages from the session (batched
  read-ahead, one round trip per level).
- Memory: one QuickJS and SQLite instance per worker plus their CAS caches (byte-bounded); a second
  worker only while a call runs long, stopped when idle.
- A jet that is not `workerSafe` keeps its runs on the session thread (see "Jets on workers"); a
  worker-safe native jet shares process-wide state across workers (the wasmtime pooling
  allocator's slots), so many concurrent runs may fall back to the canonical engine's speed.
- A topic value mutated in place after being sent would leave a stale mirror; kernel topic values
  are immutable and the determinism test guards it.
- A spare worker loads its module graph before it serves (seconds in Node from source, less in a
  browser with a warm cache): the first call that finds every worker busy waits that long.
