# Reducer worker: keeping the session live during long reducer calls

A QuickJS reducer call is one synchronous WebAssembly call. The kernel yields to the event loop
between operations (`REPLAY_SLICE_MS`), never inside one call, and a metered call may run its
whole fuel budget (minutes) while an unmetered (`trusted`) one may run longer. Whatever thread runs
that call stalls with it: heartbeats, sync links, WebRTC relaying, storing incoming operations,
local queries and signing the user's own writes.

Reducer calls therefore run on a **reducer worker**: a dedicated thread (a nested dedicated Worker
in the browser, a `worker_threads` Worker in Node) behind one interface, `ReducerHost`, with an
in-process implementation for hosts that cannot spawn threads (Cloudflare Workers: the blind host
and hosted MCP) and for tests.

## The boundary

The boundary is the reducer invocation (`ReducerSandbox.invoke`), not the `TopicKernel`.

Measured against the code, everything that can run unboundedly long on a session thread is inside
`QuickJsSandbox.invoke` (QuickJS, `chronolog:wasm`, the SQLite-CAS VM and every
nested `ctx.query()`), or `verifyReplayStep` (the `$builders` `prove` verdict, a bounded replay).
The kernel's own work per operation (ordering, assumption bookkeeping, execution-state staging,
snapshots, commit) is small, already sliced and yields every ~20 ms.

Moving the kernel itself would put ~30 synchronous getters (`topic`, `outcomes`, `revision`,
frontier sets, execution state, ...) and every consumer (`ReplicaKernels`, admission passes, key
groups, roster, read views, snapshots, forks) behind a mirrored-state proxy. Cutting at the
invocation keeps every caller unchanged and makes the worker stateless with respect to consensus:
it holds caches only.

| Thread | Owns |
| --- | --- |
| Session | `TopicKernel`s (main, control, probe, final), canonical order, outcomes, commit, snapshots, the CAS store and its persistence, facts and outbox, signing, sync, network, participation, queries' kernel-side caches |
| Reducer worker | `QuickJsSandbox` instances (one per kernel), QuickJS images and module cache, the SQLite-CAS driver, the WASM sandbox, a read-through CAS cache per session CAS, mirrors of the topic states it was last sent |

Two lanes, each its own worker (spawned lazily): **consensus** (`reduce`, `authorize`, `verify`,
`admit`, `onConflict`, assumption queries, `derive`, `verifyReplayStep`) and **local**
(`local: true` UI `query()` / `describe()`). A long consensus call never delays a query, and a
query never delays replay.

## Message protocol (plain structured clone; no SharedArrayBuffer, no COOP/COEP)

Session to worker:

- `init { quickjs?: WebAssembly.Module }` once per worker; `sqlite { module?: WebAssembly.Module }`
  when a kernel first needs `chronolog:sqlite` (a compiled module, posted, never recompiled). The
  session's `BuiltinRuntime` loads it once and hands the same module to the worker
  (`ReducerHost.useSqliteWasm`), so it is never downloaded or compiled twice.
- `open { sid, options }` / `close { sid }`: one sandbox per kernel (engine options only).
- `invoke { id, sid, cid, input, topics, capTopics }`: the invocation input without its `cas`
  object and callbacks; `cid` names the session CAS it reads and writes. Topic states are sent as a
  delta against what this sandbox was last sent, compared by reference (kernel topic values are
  immutable, so an unchanged topic is the same object); `state` that is one of the topics is sent
  as a reference to it. Live execution-state partitions are sent as a portable view (below).
- `verify { id, cid, args }`: `verifyReplayStep`.
- `cas { rid, values }`: the reply to a worker CAS read.

Worker to session:

- `get { rid, cid, keys }`: CAS keys the worker's cache misses (a fault, or its read-ahead).
- `done { id, value | error, puts, reads, perf }`: the result, every node the call `putSync`'d
  (in order), the hashes `onCasRead` observed, and the worker's perf-counter deltas (merged into
  the session's `perfCounters()`, so boot budgets keep seeing `vm.*` and `reducer.*`).

A worker announces itself with `ready` once it listens (a browser Worker drops messages delivered
before that), and nothing waits for it: until a lane is ready its calls run in process, so a worker
still loading its module graph (seconds on a slow or failing network) never delays a session's
first materialization (a new device's key and enrolment, a cold boot). The worker takes over at its
first call after `ready`. A worker that fails to load, or is not ready within 20 s, is given up and
every call runs in process. With `deferStart` no worker starts before `host.start()`: a browser page Worker
starts its reducer workers shortly after its session opens, so their module loads (each worker
evaluates the page Worker's module graph again) never compete with the page's boot.

Each lane runs one invocation at a time, in arrival order. Errors cross by kind:
`MissingDependencyError` (hash, kind, parent), `CasMissingNodeError`,
`ReducerStuckError`, `OperationalTimeoutError`, otherwise `Error` with its message and name.

## CAS, missing data and writes

The worker's CAS is a `ContentAddressedStore` over a remote `BytesStore` whose reads are answered
by the session CAS (`getRaw`: staged, cached or persisted), so every node the session can read the
worker can fault in, and nothing else. The sandbox's existing demand-paging loop is unchanged: a
synchronous miss ends the attempt, `ensureLoaded` fetches the node (and its read-ahead) from the
session, and the call restarts with a fresh budget. A node the session does not hold either ends
the call `MissingDependencyError`, which suspends the operation exactly as before; the session
pulls it from peers or mirrors and rematerializes.

Writes (`putSync` from reducers, SQLite pages, `chronolog:cas.put`) are recorded and replayed into
the invocation's session CAS with `putSync` before the result is returned, so they land in the
caller's staged batch as they did in process, and the worker keeps them cached for the next call.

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

## Queries, writes, receiving and persistence during a long call

- **Queries** run on the local lane against the kernel's committed state (`TopicKernel` commits
  atomically at the end of a pass), so they answer from the last committed snapshot, never from
  half-applied state. Reads (`query`, `readView`, `describe`) still wait for pending
  materialization as before (read-your-writes), except while one consensus call has been running
  for 250 ms on a worker host (`ReducerHost.callRunningFor`): then they answer at once from the
  committed state, and `onChange` reports the revision that follows.
- **Local writes** never touched the materialization lane: signing, the outbox and durable storage
  run at once; the operation's outcome stays pending until the kernel reaches it.
- **Receiving**: facts used to be merged inside the session's serial lane, behind a running
  rematerialization. Merging now takes a facts lock that the rematerialization releases while its
  kernels materialize (the kernels only read facts then, and merging only adds), so a link stores
  and acknowledges incoming operations while a reducer runs, and the next pass folds them.
  `mergeFacts` still resolves after they are materialized; links use `ingestFacts`, which resolves
  once they are durable (and hands back the materialization promise). The peer link receipts and
  finishes rounds on ingestion; the HTTP sync link ends a round on ingestion too, and
  `synchronize()` then waits for the materialization and its `casWant` follow-ups outside the
  coalesced round, so local writes keep reaching the host meanwhile. It waits for the
  materialization of every fact the link has merged, including what an earlier, background or
  failed round merged, so `revision()` reflects all of them when it resolves.
- **Persistence and GC** stay on the session thread under the serial lane, as before.

## Runtimes

- Browser: `createBrowserReducerHost()` spawns nested dedicated Workers from the owner Worker's own
  script (`self.location.href`, type `module`, a reserved `name`); `serveTabWorkerOwner` serves the
  reducer protocol when it finds itself started under that name. Nested dedicated workers work in
  Chrome, Firefox and Safari (15.5+); no extra asset or bundle entry is needed.
- Node: `createNodeReducerHost()` (`@chronolog/peer-session/native`) runs
  `@chronolog/peer-session/reducer-worker` in `worker_threads` (idle workers are unref'd). One host
  may serve many sessions (an agent's pages share its two lanes).
- Cloudflare Workers (blind host, hosted MCP): no host option, so reducer calls stay in process
  (`hosted_cpu_budget` still bounds them).

## Risks

- Per-invocation message overhead (one round trip, small payloads; topic deltas by reference).
  Boot workloads are tens to hundreds of calls; a large replay pays ~tens of microseconds per call.
  Watched by the Tendriller bench gate.
- Cold worker CAS: the first calls fault in modules and state pages from the session (batched
  read-ahead, one round trip per level).
- Memory: one QuickJS and SQLite instance per lane plus their CAS caches (byte-bounded).
- A topic value mutated in place after being sent would leave a stale mirror; kernel topic values
  are immutable and the determinism test guards it.
- `simulate()` uses the consensus lane and waits behind a long call.
