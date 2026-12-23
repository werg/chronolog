# Performance: page-log peer protocol, kernel cost model and benchmarks

> The measurements below name their date and machine. Run the benchmarks on the current runtime before making capacity claims.

## Measure

```sh
pnpm bench                                   # kv + sql reducers, N = 100,500,1000
pnpm bench --sizes 400,2000 --reducers sql --json bench/results/run.json
BENCH_DEBUG=1 pnpm bench --sizes 50          # phase logging
pnpm tsx bench/pagelog.bench.ts              # crypto, service time per submit call, cold readers
pnpm tsx bench/vm.bench.ts                   # cost breakdown of one QuickJS reducer call
pnpm tsx bench/replay-ci.mjs memory 128 5    # a late-authored fact: time to a query that includes it
node --import tsx bench/ordered-replay.mjs   # the same, appended vs authored halfway
pnpm tsx bench/page-load.bench.ts --facts 2400 --gap 300 --json out.json [--profile dir]  # page load phases
pnpm tsx bench/worker-memory.bench.ts        # RSS of a worker with QuickJS + SQLite-wasm loaded
```

`bench/sync.bench.ts` runs two devices of one owner on a page log, over the HTTP wire of an
in-process `LogService`. It reports, per log size N: local write ms/op (first and last decile, so
per-op growth with N is visible), reopen, cold sync of a device with an empty store (wall time,
wire bytes each way and calls), steady-state live latency A→B, and reopening B with nothing new. Each phase also records
`perfCounters()` from `@chronolog/canonical`: SHA-256 calls and bytes, CBOR encode/decode,
ML-DSA-65 sign/verify, QuickJS contexts and calls by method, kernel/session timings and wire
messages by kind. Counters are deterministic, so compare them when wall time is noisy.

## Page-log peer protocol

Two members of a page log exchange facts over a link's reliable `facts` lane
(`packages/peer-session/src/log-peer-facts.ts`, one `PeerFactLink` per link; the mesh in
`log-peer-mesh.ts` decides who links whom). Links are WebRTC data channels (DTLS), and every frame
on them is also an AES-256-GCM record under the link's own ML-KEM-768 key (`log-link.ts`; see
[page peers](PAGE_PEERS.md)). That key hides the lane and authenticates the linked device; it does
not vouch for what the lane carries: public facts carry their authors' ML-DSA-65 signatures,
private facts travel only as the envelopes the service holds (ciphertext under the group's key),
statements carry their signers' signatures, and checkpoint nodes are checked by hash. Messages are
`encodeLogWire` JSON, at most 1 MiB each.

1. **Reconciliation:** on open, for each domain both sides may read (the authority domain
   included), Negentropy finds the exact difference of two sets in O(difference · log n): the
   facts each holds, keyed `(authorTime, fact id)`, and the anchor statements, keyed
   `(atMs, statement hash)`. They leave out the past that both have for certain
   ([page peers](PAGE_PEERS.md)), so linking costs the same however long the log is. Each side sends what the other lacks (`facts`, `envelopes`,
   `anchors`, ≤ 256 items or 512 KiB a batch) and asks for what it lacks (`want`).
2. **Live push:** new facts and statements go to every link at most once per link and item.
3. **Program bodies:** a member asks a peer for a body its registry names (`body-want`); the peer
   serves only bodies it holds, within 32 MiB a minute per link; the asker checks the bytes against
   the ref.
4. **Checkpoints from peers:** a device the service does not answer asks a linked peer for the
   checkpoint it offers of an empty domain (`ckpt-want`); the peer sends the signed claim and the
   bundle's content nodes (`ckpt`, `ckpt-nodes`, ≤ 128 MiB, within 128 MiB a minute per link) or
   `ckpt-none`. The device installs it through the same checks as one from the service and folds
   only the tail ([FINALITY.md](FINALITY.md), "Checkpoints from peers"). Other content (reducer
   writes, blobs) is pulled from the service by hash (`fetchContent`); links do not carry it.
5. **Presence:** a link opens with the signed presence frames each side holds (on the `facts`
   lane); later presence frames and signals ride the link's unreliable `live` lane.

Finality comes from the domain's signers' statements wherever they travel, so a link delivers a
fact before or after its statement; a fact that arrives first folds provisionally and again once
final. The service answers boots, cursor pulls and content `GET`s over plain HTTP and relays
signals and rendezvous for members no link reaches (one hibernating socket per page).

## Kernel cost model

Per operation the kernel does O(changed state) work: copy-on-write topic record, per-topic content
hashes (`stateRoot` over topic hashes), append-only idempotency/outcome logs truncated on rewind,
lazy `ctx.topic()` host calls instead of serializing all state into the VM,
positional snapshots (shallow copies), and query/describe caches keyed by the exact state they
observe. Session rematerialize reuses stable kernel inputs and diffs only the replayed suffix.

## Reducer calls: O(change), not O(state)

- **JSON views** (`vm-json-bridge.ts`, CRDT contract §3): inputs enter as lazily filled frozen
  views (object views answer single-key reads one key at a time); results leave by reference, so
  untouched subtrees are never sent, validated or hashed again.
- **Merkle topic hashes** (`json-tree.ts`, CRDT contract §4): per-container memoized hash, canonical
  size and normalize limits, so a new state costs its new containers only.
- **Text-size gates**: a container is inlined into a view message only when it is small in values
  *and* in text (`VIEW_INLINE_SIZE`, `VIEW_FILL_INLINE_SIZE`, measured by `jsonShape(v).size`), so
  filling a map of large records sends keys and links, not every record.
- **Canonical CBOR** encodes ASCII text and small heads without TextEncoder or BigInt round trips.

**Signature verification.** Every runtime signs and verifies ML-DSA-65 with one module, `packages/protocol/wasm/mldsa65.wasm` (RustCrypto `ml-dsa` 0.1.2, built by `tools/build-mldsa-wasm.mjs`), synchronously, with a bounded digest-keyed memo shared by asynchronous entrypoints and synchronous reducers. It holds expanded signing keys and verifying keys (the matrix Â) in bounded caches. `mldsa65-noble.test.ts` checks it against noble and `pnpm test:mldsa65-differential` against native OpenSSL. Costs and the signature census of a page are in [PQC at scale](PQC_AT_SCALE.md); `bench/mldsa.bench.ts` re-measures them.

**Host bridges are synchronous; `handleAsyncify` is the callback wrapper.** Chronolog loads the
sync QuickJS-NG build (`@jitl/quickjs-ng-wasmfile-release-sync`), so every host function (`ctx`
members, `chronolog:*` builtins, view reads, the interrupt handler) is a plain synchronous call.
`quickjs-emscripten-core` routes every C→host callback through `handleAsyncify(asyncify, fn)`,
which without asyncify just calls `fn()`: its inclusive time in a profile is the host work beneath
it, not unwinding. `vm.bridge.{host,member,view}`
count the calls. Three host-side reductions:

- **Verify memo.** `chronolog:crypto` `verifyMLDSA65`/`verifyP256` results are remembered
  process-wide (LRU, 8,192 entries) by algorithm, key, signature and the message's SHA-256; a
  check is pure, and fuel is charged before the lookup, so results and fuel never depend on a
  hit (`vm.verify.run` / `vm.verify.memo`). The same checkpoint evidence or attestation checked
  by several kernels, by `admit` on every pass and by nested queries is verified once.
- **Batched view reads.** The first key a reducer looks up on an object view small enough to
  have been inlined (`VIEW_INLINE_NODES` / `VIEW_INLINE_SIZE`; it is lazy only because its parent
  is large, e.g. one lockbox or member record in a bucketed map) returns the whole object, and the
  fourth distinct key on a somewhat larger one (`VIEW_FILL_INLINE_NODES` / `VIEW_FILL_INLINE_SIZE`)
  does too, filled and frozen, instead of one single-key reply per key.
- **Counters exported.** `perfCounters()` / `resetPerfCounters()` are exported from
  `@chronolog/peer-session` for hosts to emit (read them in the session's Worker).

## Content transfer (lazy blob pipe)

- **Raw bytes end to end.** An encrypted chunk is stored and sent as
  `[format u8][epoch u64][nonce 12][AES-GCM ciphertext+tag]` (plaintext + 37 bytes). Public blob leaves are sent as their CAS bytes.
- **Windowed multi-peer pull** (`content-pull.ts`): up to 4 MiB in flight ahead of the consumer,
  8-chunk batches spread over all attached sources; a chunk a source lacks or mis-delivers is
  retried on the next one. Streaming reads slow-start (window 1, doubling per chunk taken) so a
  reader that stops early fetches about what it read; retention and public blobs open the full
  window. Cancellation aborts every in-flight request (`cancel` frames).
- **Verify once.** A received chunk is hashed exactly once, inside `cas.putVerified` (stored with
  `cache: false`, so bulk content does not evict reducer pages from the CAS LRU). Locally stored
  chunks are not rehashed when served or read; a local blob read does not hash the whole blob,
  and serving a blob leaf does not assemble it.

## Shared content: one copy per host

A page that pins a large public graph many pages share (an OS image: about 10,000 nodes, 137 MB)
stores only its own nodes. Two pieces make that so:

- **The service reads through to shared content.** `LogServiceOptions.sharedContent` is a
  read-only CAS store of public nodes held for every log of a host (an operator admits whole image
  roots into it; `holdsWhole(hash)` answers from the operator's index, never by a walk).
  `getContent` serves its nodes to any log after the log's own, a declared root under a shared root
  counts as held (`#absentContent` does not walk it), and `putContent` accepts a shared root. The
  service never writes or sweeps it.
- **Content goes with the last that names it.** The service counts for each node of a log what names it:
  the genesis, entries, the current checkpoints and the nodes that link it. When the last one goes, so do
  the node and what only it linked, in the same commit, at the cost of what goes, however much the log
  holds. Old entries whose bodies the history let go still count. An upload without an entry stays if it
  was put as a root; nodes that no root took in go after a day (`sweepContent`, which a host calls now and
  then). `deleteLog` deletes the log's content. Another log in the same store keeps what it holds itself.
- **One service at a time writes a store**, or each call runs in `ObjectLog.transact`, which repeats it if
  another came first. Content sent again at the moment its last entry is withdrawn is there for the new entry.
- **A writer asks before it sends** (`log-content-probe.ts`). `publishContent` walks the new part of
  its roots breadth first. When that part reaches `CONTENT_PROBE_MIN_NODES` (64) nodes, or a node
  the device does not hold, it asks once, `holdsContent(logId, hashes)`, about the interior nodes it
  read (at most `LOG_SERVICE_HOLDS_CONTENT_HASHES`, 256). The service answers from records only: a
  root the log was found to hold whole (`contentComplete`) or a shared one. What it holds joins the
  session's `hostHolds`, with everything the device holds under it, and nothing under it is sent.
  A node the device lacks past the first read gets one more probe. A smaller publication costs no
  round trip, and a host that cannot answer gets everything new.

The probe only shortens the walk. A wrong answer makes a reader miss a node, which it takes from
another source, checked against its hash. `log-shared-content.test.ts` gates it: a page binding a
shared image uploads only its descriptor and module, a second page (on a device without the image)
none of the image, and a reader running one package fetches that package's nodes only.

**When the host fails a read.** `fetchContent` checks each node the host sends against its name. A
node that does not hash, one the host lacks, or every node of a request the host fails (it is
down) is asked next of the page's linked peers, all at once, and then of
`LogSessionOptions.contentSources` in order (another host's shared store of the image, a mirror;
`ContentFallback.getNodes`). Each answer is checked node by node; a wrong node is dropped and the
next source asked. Only what no source gives fails the read, with the host's own error. A peer
answers a `node-want` (at most 64 hashes) from its own store only, never fetching for it, within
the link's byte budget for bodies (`PEER_BODY_BUDGET_BYTES` a minute), and names at once what it
does not give (`node-none`); a node it sends that does not hash to its name, or that was not asked
for, closes the link. Without a peer or source, a read fails as before
(`CAS_NODE_HASH_MISMATCH`, `CONTENT_MISSING` or the host's error). A read that succeeds at the host
costs nothing more: the hash check is the one the store makes anyway (its memo of verified bytes).

## A log in a bucket

`ObjectLog` (`object-bytes-store.ts`) keeps a log's records and content in one bucket: R2, S3, GCS,
MinIO or a disk behind the same calls. Whoever runs their own needs four things of it: a put of one
object that succeeds only if the object is still the one that was read, reads that see every finished
write, a range read, and plain put, delete and list. No database and no lock service.

- **One object decides.** `manifest` is the only object that ever changes. It holds the root of a tree,
  the newest changes (the tail, 64 KiB) and the names of what was retired. A small commit writes only
  the manifest. When the tail is full, a commit moves it into the tree and writes the nodes that
  changed into one pack. Values over 64 KiB are objects of their own, written before the manifest that
  names them. A record and the content it names therefore come into force together or not at all.
- **Bytes are stored as they are.** Records, the tree's nodes and the manifest have one form
  (`encodeLogValue`): JSON for the structure, and behind it the keys, signatures and content it holds. A
  leaf of the tree with 64 signed entries takes 394 KB where base64 took 671 KB, and is decoded in about a
  tenth of the time.
- **Commits share a put.** R2 takes one put of an object a second and answers 429 above that. What
  arrives through one `ObjectLog` while a put is under way goes together into the next one. So a busy log
  commits once a second, with everything that arrived in that second; content uploads need no puts
  of the manifest of their own. A 429 is waited out, up to `patienceMs` (30 seconds). Several processes
  that write one log take turns at the same put, so with N of them each gets about one in N seconds: a
  host sends a log's writes through one process where it can (on Cloudflare, one Durable Object).
- **A lost answer is no lost commit.** Each manifest has an id. A process that did not hear whether its
  put took looks whether the manifest in force is its own.
- **Deleting.** Commits delete what was retired longer ago than the grace for readers
  (`readerGraceMs`, 10 minutes). `ObjectLog.sweep()` does the rest: it writes packs anew without what
  the log dropped, and with `all` finds what a process left that ended in the middle of a commit. After
  the last write of a log, sweep until it answers `done`; there is one grace period between two sweeps.
- **No transaction inside another** on the same `ObjectLog`: the inner one would wait for the outer.

Small commits stay small as the log grows. One 1 KB piece of content with its record, per commit:

| Pieces in the log | Written per commit | Puts per commit | Reads to find one piece, cold |
|---:|---:|---:|---:|
| 1,000 | 32 KB | 1.02 | 3 |
| 100,000 | 46 KB | 1.05 | 4 |
| 1,000,000 | 58 KB | 1.05 | 4 |

What a service without anything cached reads until a new device shows the page (measured with a bucket in
memory, one `ObjectLog` per request; "before" is the store of 0.3):

| Page | Reads before | of them one after another | KB | Reads now | one after another | KB |
|---|---:|---:|---:|---:|---:|---:|
| 200 notes of 300 bytes | 23 | 11 | 3,867 | 18 | 7 | 2,177 |
| 2,000 operations | 76 | 61 | 7,449 | 36 | 18 | 3,094 |

A service that has the page's packs in memory reads the manifest once per request and nothing else that did
not change.

## What a page loads

A page's tab starts with 39 KB of Chronolog and its worker with 698 KB (gzip). `page-size.check.ts` holds
both to a limit and fails when something meant for later is in them:

- **Standard programs.** Their texts (417 KB) are modules of their own. A program a log binds comes from
  the log's content, by hash. Only a page that binds one itself loads its text
  (`seedStandardModules(cas, names)`), and the import map it gets names no others, so a new device fetches
  no program that nothing reaches.
- **What runs processes** (345 KB): the WASI runtime, its compiler and the derivation table load with the first
  process. A page that shows a machine calls `preloadProcesses()` at its start, beside everything else.
- **The server's side of a log** is no part of a page.
- **What few pages do**: the check of P-256 signatures in a program, page observations, release checks and direct
  connections. The first program call that checks such a signature runs again once the check has loaded.

Each loads through an `import()` with a fixed name, so a page's service worker can store them all ahead
for use offline. When a part arrives never changes a result.

## Lazy builtins

Small builtins (`chronolog:crypto`, `cas`, `wasm`, `pages`, `prolly`) are part of the sandbox.
Heavy ones come from a provider and load only when needed. `chronolog:sqlite` is about 1.3 MB of
WebAssembly. `chronolog:machine` is a small bridge, but its emulator, device host and images are
content of 0.4 MB to tens of MB. A device holds them in one `BuiltinRuntime`
(`@chronolog/materializer/builtin-runtime`); one runtime can serve every session of a page's
worker.

- **One load, on demand.** `QuickJsSandbox({ builtins })` loads a provided builtin before the first
  run of a program whose modules import it (`builtin-need.ts` reads that from the module graph), so
  no run is started and thrown away for it. A builtin the graph does not show, as in a nested
  query, is found by the import itself: it latches an uncatchable interruption
  (`UnsupportedReducerRuntimeError`), and the sandbox loads the builtin once (`load` is single flight
  and is tried again after a failure), takes its driver, and runs the call again from the start.
  Only the final attempt's meter, usage and result are reported, and `vm.<method>` counts the call
  once. A failed or aborted load leaves the interruption in place. A fold treats that as a fault
  of this device, never a program outcome (`DERIVATION_RUN_FAILED` for a derivation), and tries
  the call again on its next pass.
- **Same bytes for workers.** A reducer worker host posts a compiled SQLite-CAS module to each
  worker once (`sqliteWasmModule`, or `useSqliteWasm` after the host was made); a worker given one
  never downloads or compiles it again. A page-log session's workers take the module its builtin
  runtime compiled: a worker that needs SQLite asks the session (a `builtin` host read), which
  loads it once per device and posts the module before answering; a worker opened after that gets
  it with its open.
- **Providers.** `sqliteProvider()` reads the installed file (Node, Deno, Bun) or lets the glue
  fetch it. The other sources are:
  - `{ url }`: fetched with byte progress, then compiled;
  - `{ module }`: a module the host injected statically (Cloudflare Workers, no fetch);
  - `{ load }`: the caller compiles it.

  `machineProvider({ load?, content? })` returns the bridge id and names images to prefetch.
  Neither changes replay: outcomes, usage and state roots are identical whether a builtin was
  preloaded, prefetched, loaded lazily mid-replay or loaded after a failed attempt
  (`packages/verify/src/lazy-builtins.property.test.ts`).
- **State and progress.** `session.builtins.state()` lists each builtin's code and every content
  prefetch. Each entry has a phase (`idle | fetching | compiling | ready | failed`), loaded and
  total bytes, the reason it started and its error. `progress(builtin)` sums code and content
  ("Loading the Linux machine (34 of 52 MB)"), and `subscribe(listener)` reports every change.

### Programs started early

The first call of a program on a thread compiles and evaluates its modules, loads what it imports
and opens its first SQLite database. The second takes the warm image (`quickjs-images.ts`).
`startOnly` does the first part without calling anything (`program-start.ts`), so it can happen
while nobody waits:

- **While the log is still being asked for:** `startPrograms(programs, { cas, sandbox, signal })`
  takes the programs an app expects its log to bind, for the topics of the first view and no
  others. Abort `signal` when the log answers with other programs. Images are found by the
  program's modules, import map, builtins and limits, so a log that binds another version never
  runs what was started for this one.
- **On a reducer worker that comes up later:** a page's first calls run on its own thread while the
  worker loads. A worker that becomes ready with nothing to do starts the last eight programs that
  ran, newest first.

A start decides nothing: a program that does not start is reported by its first call.
`vm.start` counts them; `vm.image.capture` counts what was compiled.

### Hints (page logs, `log-builtin-hints.ts`)

A hint only starts a load early. No fold waits on one. Prefetches run at low priority (idle time,
`fetch` priority `low`), one content item at a time. They never block boot. They are skipped when
`navigator.connection.saveData` is set or when the page passes `prefetch: false`, and are aborted
when the session closes. Content is deduplicated by hash across every log the runtime serves.

From strongest to weakest:

1. **Declared.** As soon as the session knows the log's bindings (restored at open, from a
   checkpoint's authority, or pulled before the domains fold), it scans each binding:
   - A builtin a bound program imports (its module closure, among the builtins the binding grants)
     has its code prefetched.
   - A binding with a `riscv-linux-v1` descriptor (`config.derive.descriptors`) declares the machine.
     Descriptor metadata is read before its closure: machine code (emulator reactor, device-host
     package and imports) is fetched at high priority under the `execute` derive policy, low under
     `trust`, and never under `claims-only`. A `wasi-proc-v3` command does not load the machine or
     SQLite provider; its accepted evaluator loads when that derivation first executes.
2. **Explicit.** These name builtins whose code is prefetched at boot:
   - the page's `prefetch: ['chronolog:sqlite', ...]` option;
   - the hosting service's boot answer (`BootResponse.prefetch`, set by `LogService({ prefetch })`).

   A service that knows a page is a SQL page or a VM page also sends an HTTP
   `Link: <…/sqlite-cas.wasm>; rel=preload; as=fetch; crossorigin` header, so the browser fetches
   the module beside the boot.
3. **Recent activity.** The session remembers, per log on the device (`chronolog-log-builtins/<logId>`
   in its store), which builtins programs used and which vm topics this device wrote to.
   `RECENT_USE_MS` is 14 days.
   - **Code:** a builtin used on this log within 14 days is prefetched at the next open.
   - **Machine images:** images are prefetched only for a vm topic this device will run soon. That
     holds when this device authored a command on the topic within 14 days, or when its policy
     runs machines (`execute`, or `attest` on) and the boot answer's tail holds a command on the
     topic (public domains: facts after the checkpoints, not yet folded here). Images are never
     prefetched because the topic is merely bound, or because someone else ran it (a claim).
     Priority is high under `execute` and low otherwise.

     Which images: the provider's `content(use)` decides, from the topic's current state and the
     sessions this device's commands named (`input.session`). The default `machineImageContent`
     takes the topic's `image` and the `machine` record of each session this device ran. A
     record's `hotPages` working set (page hashes, or one manifest node that links them) comes
     first, each page alone (`closure: false`) at high priority, and later pages are left to
     on-demand faults. Without `hotPages` it fetches the roots with everything they link.

## CAS body compression

Node bodies are stored, and public ones sent, as `deflate-raw` frames when that saves at least 1/8
(see [`@chronolog/records`](../packages/records/README.md#compressed-bodies)); hashes stay over the
plain bytes. `bench/cas-compression.bench.ts` writes 1024 nodes of 4 KiB (MerklePageFile pages:
guest RAM, SQLite-CAS) per workload as one reducer batch, then reads every node back through a
fresh store (cold) and collects them for transfer. Loaded 16-core machine (load average 12 to 24),
two runs; throughputs vary by up to 2x between runs, sizes do not. Raw results:
`bench/results/cas-compression.json`.

| 4 KiB workload | stored / plain | write MB/s, memory: off → on | write MB/s, node:sqlite: off → on | cold read MB/s, memory: off → on |
|---|---|---|---|---|
| `ram` (sparse words in zero pages) | 0.752 → 0.029 | 39–63 → 20–28 | 20–21 → 13–16 | 49–102 → 38–70 |
| `heap` (small ints, pointers) | 1.00 → 0.128 | 73–74 → 14–16 | 22 → 10 | 123–220 → 84–100 |
| `text` (TypeScript sources) | 1.00 → 0.353 | 76–160 → 9–15 | 16–20 → 8–10 | 73–157 → 30–61 |
| `code` (x86-64 libc) | 1.00 → 0.543 | 56–81 → 6–11 | 12–22 → 4–6 | 76–77 → 22–44 |
| `cipher` (random) | 1.00 → 1.00 | 60–95 → 66–107 | 17–18 → 18–20 | 57–100 → 116–142 |
| `mix` (RAM-like proportions) | 0.852 → 0.182 | 57–77 → 18–21 | 16–23 → 8–11 | 58–102 → 66–85 |
| 64 KiB ciphertext chunks | 1.00 → 1.00 | 183–186 → 149–504 | 42–58 → 38–53 | 157–231 → 139–212 |

- **Size:** RAM-like 4 KiB pages shrink about 5x (`mix` 0.182 of plain, transfer bytes alike); the
  kept-session `true` command's 1236 KiB of new RAM pages measured about 254 KiB deflated. Zero-heavy
  pages shrink 30x, text 3x, machine code 2x.
- **Writes** pay deflate, which runs at roughly 10–30 MB/s per core for compressible 4 KiB pages
  under this load (fflate is about 1.5–2x slower than native zlib, which Tier 1 code cannot use):
  about 0.15–0.4 ms a page, 50–120 ms for 300 pages. Level 1 and level 6 cost the same at 4 KiB
  (per-call setup dominates), so level 6 is used.
- **Ciphertext costs nothing:** a byte-entropy check over at most 4 KiB (about 400 MB/s) skips
  bodies above 7 bits/byte, where Huffman coding cannot save 1/8, so encrypted content and packed
  media are never deflated. Before the check, 4 KiB random pages wrote at 18 MB/s instead of 107.
- **Reads:** the in-memory cache holds plain bytes, so `getSync` and every hot read never inflate.
  A cold read inflates at 40–180 MB/s per core; zero-heavy pages read about as fast as plain ones,
  since there are 30x fewer bytes to load.
- **Transfer:** a node goes out as its stored frame (never deflated again), only to a receiver that
  asked for frames. Batches stay large for small nodes: peer `cas-want` replies and mirror subgraphs
  carry up to 2048 nodes (8 MiB of plain 4 KiB pages) per round trip, and a log-service content batch
  is bounded by 2 MiB of sent bytes and 16 MiB of plain bytes (up to 4096 nodes), so 4096 compressed
  RAM pages fit one `getContent` or `putContent` call where 512 plain ones did.

## Cold open and snapshot bootstrap

**Page logs start from checkpoints.** A cold page-log reader installs the newest owner- or
admin-claimed checkpoint of each domain and folds only the facts after it. Its signature
verifications and reducer calls are O(tail), not O(history), and `log-checkpoint.test.ts`
counts them.

## Page-log reducer pool (`page-log-reducer-pool.test.ts`)

Page logs run reducer calls on a `WorkerReducerHost` pool (docs/KERNEL_WORKER.md). Measured
2026-12-14 on the shared 16-thread machine (Node, workers loaded from source through tsx, load
high; wall times are indicative, the test pins counters only):

| What | In process | Worker pool |
| --- | ---: | ---: |
| Ordinary reduce (counter, one 256 B readable topic), per call, 300 warm calls | 0.28 ms | 0.91 ms (+0.63 ms round trip, structured clone both ways) |
| Same through the in-process endpoint (no worker: the same protocol on the calling thread) | 0.29 ms | – |
| Write to visible (`authorCommand` to its provisional outcome), idle | 3–13 ms | 7–17 ms |
| Write to visible in another domain while a 6.6 s derivation runs | blocked until it ends | 8–19 ms |
| Peer fact ingested and query answered while that derivation runs | after it ends | 0.52 s (waits for the spare's module load), query 5 ms |
| Memory | – | ≈ 43 MiB RSS for the first worker |
| Write to visible in another domain while a `wasi-proc-v3` derivation job runs (2·10⁹ loops, ≈ 4 s on a worker) | blocked until it ends | 12–23 ms (idle 10–18 ms) |
| Peer fact ingested / query answered during that job | after it ends | 0.18 s / 6 ms |

- The added cost of a worker call is one message each way plus cloning the invocation (the
  readable topics are resent each call: `ctx.readableTopics()` clones state) and the result; it
  stays under 1 ms for ordinary reduces.
- Workers start on demand: the first when a page log opens its sandbox (calls run in process until
  it listens), more only while every worker is busy (one per waiting call, one spare after 100 ms
  of all-busy), and a worker beyond the first stops after 30 s idle. Sequential warm calls never
  start a second worker (pinned: `workerCalls` +N, `spawned` and `waited` unchanged).
- WASI derivations (`wasi-proc-v3`, `wasi-process`) run as derivation jobs on the pool
  (`ReducerSandbox.runJob`); a worker runs them with the session's live worker-safe jets
  (docs/KERNEL_WORKER.md "Jets on workers"). Not measured here: no jet ships in this repository;
  Chronolog OS's wasmtime WASI jet on a worker is the case to measure (queued).
- A derivation holds two workers (the suspended reduce and its run) and the pool adds a spare, so
  the long-call scenario ran on 3 workers; a call that finds them all busy waits for the next one to
  load (≈ 0.5 s from source in Node).

## QuickJS reducer invocation fixed cost

Every `reduce`/`query`/`describe`/`derive` call runs in a fresh `QuickJSContext` (pristine globals
and module instances, see the CRDT contract). The work around that context is kept small:

- **No per-call JS stub.** `ctx` is built from host functions plus two one-line helpers returned by
  the prelude eval (`makeCtx` freezes the members, `finish` is `JSON.stringify({ __ok: true, value })`).
  The entry module only re-exports the target export, and the reducer is called with `callFunction`.
  `ctx.mount()` keeps a JS body, compiled only on first use.
- **Determinism prelude (preserving `BigInt`).** Contexts use `runtime.newContext()` (preserving `BigInt`) and strip `Date`, `performance`, `Math.random`, `Intl`, `WeakRef`, and `FinalizationRegistry` in the prelude.
- **Builtin bridges on demand.** `globalThis.__chronologHost` methods for `chronolog:crypto`,
  `chronolog:cas`, `chronolog:wasm` and `chronolog:sqlite` are created only when that builtin's shim
  module is loaded (module loading finishes before any module body runs).

`pnpm tsx bench/vm.bench.ts` (min-of-rounds) breaks the cost down. At load ~8: context creation
0.30 ms, determinism prelude +0.05–0.07 ms, import of a small module +0.04 ms. A trivial KV reduce
takes 0.70–0.79 ms, an SQL reduce on a fresh database 1.9–3.5 ms. Compiling a large module's source
costs more than everything else (2.9 ms for the largest one measured).

Ideas evaluated and not done:

- **Reusing a context, or batching one op's updates into one context.** Module instances and
  globals are per context, so state left by one call (module `let`s, `globalThis`, prototype
  pollution, mutated `ctx.topic()` objects) would be visible to the next. That breaks the
  fresh-context invariant and the leakage tests, so it is not done.
- **Bytecode caching (the real win for std modules).** A module compiled in one context cannot be
  run in another: bytecode keeps its realm and would resolve globals in the old context. Caching
  therefore means serializing bytecode once per module hash and reading it into each fresh context.
  The stock `@jitl/quickjs-ng-wasmfile-release-sync` build cannot do this. `QTS_bjson_encode` and
  `QTS_bjson_decode` call `JS_WriteObject`/`JS_ReadObject` with flags `0`, and reading bytecode fails
  with "no bytecode allowed". The FFI also has no call to run a read module. A custom wasm build would
  need:
  1. `QTS_bjson_encode(ctx, val, JS_WRITE_OBJ_BYTECODE)` on a `compileOnly` module.
  2. `QTS_bjson_decode(ctx, data, JS_READ_OBJ_BYTECODE)`.
  3. A new `QTS_EvalModuleBytecode(ctx, val)` doing `JS_ResolveModule` + `JS_EvalFunction` and
     registering the module under its canonical name.

  Bytecode would be cached per CAS hash in `#moduleCache`, and the bytecode format would be pinned
  with `QUICKJS_RUNTIME_ID`. Expected gain: most of the compile time, leaving deserialization, estimated at 0.2–0.4 ms for a
  large module.

## QuickJS stack budget

`QUICKJS_STACK_BYTES` (48 KiB top level; a nested `ctx.query()` runtime gets one byte per 8
characters of its entry module's source, 8–32 KiB, within the 80 KiB the whole chain may hold,
`quickjsNestedStackBytes`) is
QuickJS's own shadow-stack limit, so the trap depth is deterministic: 276 plain JS frames at the
top level (176 B/frame), identical on Node, Chromium, Firefox, WebKit and workerd
(`pnpm test:quickjs-stack`; pinned in `quickjs-stack.test.ts`). The budget is bounded by
the host's native stack, which C-recursive builtins consume 5–15x faster than plain frames.
Measured largest safe single-runtime budgets (Node 22/Chromium · Firefox · WebKit):

| path | V8 | SpiderMonkey | JSC |
| --- | --- | --- | --- |
| plain recursion | 412 KiB | 878 KiB | 630 KiB |
| `JSON.stringify` | 89 KiB | 154 KiB | 230 KiB |
| `JSON.parse` | 134 KiB | 309 KiB | 125 KiB |
| `eval` parser | 65 KiB | 107 KiB | 45 KiB |

~2000 frames would need 352 KiB, which deep `JSON.stringify` overflows natively on V8 first: not
portable with the stock `quickjs-ng` binary. `eval` / `Function` / generator constructors are
disabled (`EvalError: DYNAMIC_CODE_DISABLED`); the full nested chain (80 KiB) stays under the V8
`JSON.stringify` limit. Raising it further needs a QuickJS build with an explicit native-stack
check per C recursion (or a larger host stack in every environment).

## Finality verifiers: calls and the authority-cut latency

The finality runtime (docs/SOVEREIGN_DOMAINS.md §3) counts `finality.verifierCalls`,
`finality.evaluations`, `finality.jetHits`, `finality.fuel`, `finality.violations` and
`programs.loads`. `finality-budget.test.ts` asserts exact numbers on a real session:

| Workload | verifier calls | evaluations | jet hits | program loads |
|---|---|---|---|---|
| 1,000 local writes | 0 | 0 | 0 | 0 |
| 20 anchor statements | 20 | ≤ 20 | 20 | 0 |
| 10 writes and statements in a domain bound to `'none'` | 0 | 0 | 0 | 0 |

A write dated above every quiet bound costs no call, because no statement can list it yet. The
anchor-quorum program compiles once per process in the background (`WebAssembly.compile`), from
the first binding on. Meanwhile its jet answers. A session's open costs that one load, and later
work costs none.

**The authority-cut latency.** An application domain's cut never passes the authority domain's
final cut (§7), and its signer sets and bindings are known only that far. A fact a committee
domain's quorum lists in time is therefore accepted only once the authority domain is final past
it. That takes the authority signers' first statement at least a slack after the fact. The added
latency is the authority policy's `slackMs` plus at most one authority `intervalMs`.

- **Measured.** In `log-finality.test.ts` ("finalizes with a committee quorum"), slack is 1,000 ms
  and the owner signs every 100 ms. The quorum listed the fact as it was written, and it was
  accepted 1,000 ms later. The test bounds the added time to [slack, slack + one interval] =
  [1,000, 1,100] ms.
- **Defaults.** With `DEFAULT_SETTLEMENT` on the authority domain (slack 600 s, interval 60 s), the
  added latency is 10 to 11 minutes of wall time. It affects only `factStatus` and `whenFinal`:
  writes and reads never wait for finality.

## Ordered SQLite insertion

A public in-memory log held one schema migration and either 32 or 128 signed, materialized single-row inserts. A fresh observer loaded the same history before each measurement. The timed interval covered merging one previously signed insert through local materialization. A SQL query checked the final row count after the timer stopped. The benchmark alternates measurement order and excludes key generation, signing, bootstrap, query, and networking.

| Prior inserts | Position of incoming operation | Existing inserts after it | Median of five | Range |
| ---: | --- | ---: | ---: | ---: |
| 32 | End | 0 | 16.1 ms | 13.9–16.6 ms |
| 32 | Middle | 16 | 76.7 ms | 69.6–88.7 ms |
| 128 | End | 0 | 20.6 ms | 17.0–29.5 ms |
| 128 | Middle | 64 | 265.5 ms | 250.6–319.5 ms |

Measured on a shared Linux development machine, Node 22.22.1, Intel Core i7-1360P. These are local latencies for this schema and machine. A reducer doing more work per operation, a different history length, or durable storage can change both figures. Reproduce with `pnpm tsx bench/ordered-replay.mjs 32 5`; the arguments select the number of prior inserts and repetitions. [Benchmark source](../bench/ordered-replay.mjs) · [Individual observations](../bench/results/ordered-replay.json)

## CI replay-distance study

The **Ordered replay performance** workflow runs a common signed SQLite insertion workload against fresh observers on GitHub-hosted Ubuntu. Its matrix uses an in-memory store, Node's durable SQLite store, and IndexedDB in headless Chromium. At history lengths 32, 128 and 512, it delivers one insert with zero, half or all existing inserts after it. Five repetitions rotate case order. Each measurement begins immediately before fact ingestion and ends after the corrected SQL row count returns. Key generation, signing, network transfer and observer bootstrap are outside the timer.

The job summary shows median query-ready latency, median logical write volume and the largest sampled RSS for each distance. Download the nine `replay-<backend>-<length>-<commit>` artifacts for individual observations. `logicalBytesWritten` counts successful store value writes during the merge and query, including repeated writes. Filesystem journals, metadata and write amplification are outside that metric. Baseline and sampled peak RSS (KiB) cover the Node worker process tree or the entire isolated Chromium tree, including existing fixture memory. Linux samples at the boundaries and about every 50 ms; short spikes can fall between samples and shared mappings can appear in more than one Chromium process. Compare like runners and retain the commit, CPU, browser and Node versions with results. [Hosted runs and measurements](https://github.com/werg/chronolog/actions/workflows/replay-performance.yml) · [Workflow](../.github/workflows/replay-performance.yml) · [Workload](../bench/replay-workload.mjs)


### Hosted results for `b88213f7`

Median time from receiving one signed insert until the corrected SQL query returned, in milliseconds. Each cell has five observations.

| Observer | Prior inserts | Append | Replay half | Replay all |
| --- | ---: | ---: | ---: | ---: |
| Node memory | 32 | 9.9 | 39.7 | 80.0 |
| Node memory | 128 | 11.5 | 169.6 | 325.1 |
| Node memory | 512 | 17.5 | 876.7 | 1,700.1 |
| Node SQLite | 32 | 22.3 | 80.4 | 125.2 |
| Node SQLite | 128 | 73.0 | 338.4 | 537.3 |
| Node SQLite | 512 | 61.3 | 592.5 | 1,150.9 |
| Chromium IndexedDB | 32 | 57.1 | 87.9 | 138.4 |
| Chromium IndexedDB | 128 | 126.9 | 267.7 | 373.5 |
| Chromium IndexedDB | 512 | 293.1 | 1,021.2 | 1,736.9 |

At 512 prior inserts, moving the incoming operation from the end to the beginning raised median logical write volume from 221 to 1,051 KiB with Node SQLite and from 219 to 1,064 KiB with IndexedDB. The largest sampled process-tree RSS across the 15 cases at that length was 856 MiB for Node SQLite and 1,559 MiB for Chromium. These totals include the authoring and observer fixtures in the same process tree. The JSON includes each sample’s baseline for interpreting its peak.

The nine GitHub-hosted jobs used four CPU models, Node 24.22.3 and Chromium 158.0.8127.18. Position comparisons within each job share its runner. Cross-row differences also reflect runner allocation. [All 135 observations and machine metadata](../bench/results/replay-b88213f7.json) · [Hosted run](https://github.com/werg/chronolog/actions/runs/47351254660)

## 2026-12-13 Track Q findings (page logs, peer mesh, no finality waits)

Measured on branch `perf-harness` (base `2207779f`) on the shared development machine: Node 22.22.1, Intel Core i7-1360P, 30 GiB. The machine ran other agents' builds and provers throughout, with a load average between 19 and 50 on 16 threads and 5–12 GiB available. **Every wall time below is a heavily loaded measurement, not a quiet-machine number.** Benches ran pinned with `taskset -c 2`. The findings rest on deterministic counters: requests, bytes, signatures, verifications, store reads and simulated time.

### New counter checks (`pnpm bench:check`)

`pnpm bench:check` now runs `tools/check-bench-regression.ts` and then `tools/run-bench-checks.mjs`, which runs `bench/checks/*.check.ts` with `vitest.bench.config.ts` and fails when a check file is missing, empty, skipped or below its test floor. Their ceilings are in `bench/checks/budgets.ts`. A counter above its ceiling fails the check.

- **Signature trace.** `vitest.bench.config.ts` instruments `@chronolog/protocol/primitives` for these runs only; the source is unchanged. Both signing paths and every verification request are reported to `bench/checks/sig-trace.ts`, which attributes each to a call site and an actor (service or member). It reports arithmetic verifications, memo hits, the verifications a deployment does (one per actor and signature) and same-actor repeats. The `perfCounters()` key `mldsa65.sign` counts only `signMLDSA65` with a key handle. It misses `signMLDSA65Sync`, which signs every fact, anchor, signal frame and signed request. Use the trace for sign counts.
- **`op-costs.check.ts`.** Per operation, it counts signatures, signed bytes, verifications, service requests, HTTP-wire bytes, pushed bytes, link frames and bytes, device and service store writes and reads, SHA-256 bytes and QuickJS calls. It runs on a three-member page with a public and a private domain. The operations are: author a public or private fact, upload it, receive it through the service, a presence update, a signal frame, an admission at 5 and at 50 members, and receiving a fact over a peer link, with and without the receiver's pulls. Set `BENCH_TABLES=1` for call-site tables and `BENCH_JSON=<file>` for the numbers.
- **`server-load.check.ts`.** It measures 2, 6 and 12 members (`BENCH_LOAD_SIZES`; add 30 for a large page) with the peer mesh on and one pushed stream per member. Each phase runs five simulated minutes (`BENCH_LOAD_MINUTES`). The idle phase has no writes, and starts once the setup window has closed: the owner's closing statement, due `slackMs` (600 s) after the setup facts, and each member's one sync after it. That window's cost is reported apart as `setup` (requests per member, service store reads and writes), not gated. Above nine members the mesh counts as formed once every member is reached, since some wanted ring pairs never link. The active phase has one write a minute and one signal per member a minute. Per member-minute it reports requests, wire bytes, pushes, service store reads and writes, link frames and bytes, held sockets and held plain calls. It also reports mesh connection time and link count, the simulated time until a write is visible everywhere, and Track R's Cloudflare cost model.
- **`no-finality-wait.check.ts`.** The settlement policy names one signer key that nobody holds, so the log never becomes final. These flows must finish within a time bound with zero `whenFinal` calls: author to own view, upload, receipt over a link, receipt through the service, a private write reaching a key holder, presence, the operation handle, and reopen. Flows that still wait are listed in `KNOWN_FINALITY_WAITS`. The check fails when a new flow starts waiting and when a listed flow stops waiting.
- **`page-log.check.ts`** (added 2026-12-14, see "Cold boot: checked shortcuts" below). A reader's new device opens a page whose owner published a checkpoint after 24 or 48 facts, with 6 final facts after it. Gated: on a cold join, reducer calls per fact after the checkpoint (1), fact and signature verifications and service requests, the same at both sizes; the cold read's wall time to its first answer (a coarse ceiling); on a warm open of the unchanged log, reducer calls, verifications and requests (all 0) and the reopen time (a coarse ceiling). CI runs `pnpm bench:check` in its own job (`Performance budgets`), each of its two commands as a step that runs even if the other failed.
- `tools/check-bench-regression.ts`'s key-delivery check counts the sync that delivers the keys: 6 requests at 1,000 members, 4 at 100, and 3 lockbox uploads either way. `bench/pagelog.bench.ts` uses the host notary with a 120 s window, and its writer waits for finality before the cold readers start, since checkpoints are published only from the final prefix.
- The `logSessionBatchedCatchup` check authors at current times, expects a boot to fold each entry once, and caps the next sync at N reducer calls (finding 5).

### Per-operation costs (three-member page, per operation or per fact carried)

| Operation | Signs | Verifications (deployed) | Requests | Wire up / down bytes | Link bytes | SHA bytes |
|---|---:|---:|---:|---:|---:|---:|
| Author a public fact (local only) | 1 | 0 | 0 | 0 / 0 | 0 | 20.6 K |
| Upload it (per fact, 4 per sync) | 0.25 | 2.25 | 1 | 7.3 K / 11.1 K | 0 | 56 K |
| Receive it through the service | 0.5 | 1.5 | 1 | 5.7 K / 5.6 K | 0 | 31 K |
| Author a private fact | 1 | 0 | 0 | 0 / 0 | 0 | 24.7 K |
| Upload it (per fact) | 1.25 | 3.25 | 1 | 14.8 K / 26.3 K | 0 | 194 K |
| Receive it through the service | 0.5 | 4 | 1 | 4.1 K / 20.9 K | 0 | 118 K |
| Presence update (relay, 2 receivers) | 1 | 2 | 1 | 7.4 K / 22.8 K pushed | 0 | 55 K |
| Signal frame (relay, 2 receivers) | 1 | 2 | 1 | 7.3 K / 22.5 K pushed | 0 | 54 K |
| Admission, 5 members (before → after fix) | 1 | 30.5 → 3 requests | 2 | 11.5 K / 23.1 K | 0 | 654 K → 112 K |
| Admission, 50 members (before → after fix) | 1 | 164.5 → 3 requests | 2 | 11.5 K / 23.1 K | 0 | 3.88 M → 285 K |
| Receive over a link (receiver also pulls) | 3.25 | 4.75 | 7.25 | 24.9 K / 27.4 K | 19.2 K | 232 K |
| Receive over a link (pulls refused) | 2 | 3.25 | 5 | 15.1 K / 15.3 K | 14.8 K | 132 K |

A service request carrying a signed `reader` or host request is about 5.3 KB larger: a 3,309-byte signature and a 1,952-byte key, both base64 in JSON. Signed requests cover private-domain pulls, lockbox fetches and presence checks, signal polls and content puts.

### Server cost per page-minute (simulated time, mesh on)

| Members | Idle requests / member-min | Idle link frames / member-min (before → after) | Active requests / member-min | Active store reads / member-min | Active link frames / member-min (before → after) | Mesh connected after | Write visible everywhere after | Cost model, active, $/month |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 0 | 6 → 6 | 5.6 | 5.2 | 12 → 12 | 51–81 s | 10 ms | 0.16 |
| 6 | 0 | 150 → 30 | 4.27 | 3.33 | 200 → 60 | 1.25 s | 10 ms | 0.35 |
| 12 | 0 | — → 210 | 3.93 | 2.63 | — → 277 | 1.0 s | 10 ms | 0.63 |

Idle pages make no service requests at all, because presence goes over the links. Active pages still make 23.6 `pullAfter` per minute at 6 members (45 at 12), although the links already carry every write. Each write's change notice makes every member pull from the service. Track R's `mailbox-rendezvous` branch reports at most one background request per member-minute. Main's equivalent, without the mesh, is in `log-server-load.test.ts` on that branch: an idle one-member page sends 6 `relaySignalFrame` a minute (its presence refresh, with nobody to receive it), and an active 6-member page makes 4.47 requests per member-minute.

### Ranked findings

1. **The service folded the whole authority again for every authority fact.** Fixed. `LogService#submitAuthorityFact` (`log-service-runtime.ts`) replayed every authority fact (`evaluateLogAuthority`) and then dropped the fold, so the next call rebuilt it the same way. That was two full replays per admission, each verifying every authority signature and evaluating the Datalog program once per fact. Signature checks per admission were 10 at 5 members and 92 at 45. Admission at 50 members made 164.5 verification requests and 111 service store reads, hashed 3.9 MB of SHA-256 and took 1.37 s under load. A fact dated after every held fact now extends the fold: 3 requests, 4 store reads, 285 KB and 120 ms under load. A fact dated inside the history is still folded from the start. Test: `log-service.test.ts` "takes an authority fact at the tip without folding the authority again". It counts the same checks at 5 and 45 members and compares the registers with a fresh service over a copy of the store.
2. **Every replica refolded its whole authority view for each new authority fact.** Fixed. `LogAuthorityView.ingest` called `#refold`, which ran `evaluateLogAuthority` over all facts, so 41.5 same-actor repeat verifications per admission at 50 members. Facts dated after the view's last fact now extend the timeline. Test: `log-authority-view.test.ts`. It counts 1 signature check per ingested fact at both 5 and 45 facts, and compares registers, `atTime` and `signerSegments` with a full fold, including a fact dated inside the history. Together, items 1 and 2 make an admission O(1) in signature checks. The remaining O(N) work is finding 10 below.
3. **Signal and presence frames were forwarded inside a full mesh.** Fixed. `LogSignals#route` (`log-signals.ts`) forwarded every frame from a link to every other link. In a full mesh, which is every pair up to nine members, each member received each frame N−1 times. At 6 members, idle link traffic was 150 frames and 837 KB per member-minute, and active traffic was 200 frames and 1.08 MB. A frame now skips a peer when both its author's presence and the peer's presence declare their link. At 6 members, idle traffic is 30 frames and 167 KB per member-minute (5x less), and active traffic is 60 frames and 302 KB. Tests: `log-signals.test.ts` "forwards nothing in a full mesh" fails before the fix with 6 forwards. "forwards along a chain" guards the case the old rule served. At 12 members, idle traffic is still 210 frames and 1.18 MB per member-minute, because the mesh is partial and floods. Proposal: forward along a spanning tree derived from the declared links, or send a frame's digest first and the frame only on request. Estimated gain is another 3–5x at 12 members. Frames carry a 3,309-byte signature. The 1,952-byte author key could be replaced by a digest on links, where the peer already knows the member list: about 35% of each frame.
4. **A device waiting for a group key pulled the locked domain again on every sync.** Fixed (Track Q lead's lead from the Tendriller cold join). `#pullDomain` (`log-session.ts`) stopped at the first entry it held no key for, without moving its cursor. That was correct, but every sync then downloaded the same page again (up to `PULL_PAGE_ENTRIES`; about 127 KB in the browser cold join) and stopped at the same entry. While `awaitingKeys` names the domain, the pull now asks only for that key's lockbox. It pulls the page again once the key opens, or once the authority changed (a withdrawal can strip that entry's body). Over 5 syncs before the key came, locked-domain pulls went from 5 to 0 (`log-session-robustness.test.ts` "does not pull a domain again while it waits for the key"). In `no-finality-wait.check.ts`, 5 syncs went from 15 pulls and 76.7 KB to 11 pulls and 16.1 KB.
4a. **When no link can open, every pair ping-ponged rendezvous hellos through the relay.** Fixed (found by Tendriller's mesh bench with `--no-links`). An answer to a hello is itself a dial, and its hello is answered in turn. `LogPeerMesh#heardDial` (`log-peer-mesh.ts`) answered every hello without checking `#holds`, so a pair whose links always fail exchanged hellos as fast as the relay carried them. In-process, 3 members on an unlinkable page sent 1,200–1,300 rendezvous signals in 20 s, about 1,300 per member-minute. In the browser bench, 6 members with `RTCPeerConnection` removed made 260 signed `sendSignal` POSTs per member-minute while idle; the page object was awake 100 % of the time (an estimated $35.50 per idle page-month, against $0.05 with links); and a write took 7.8 s to reach the others. A peer held after a failure is now answered once per hold window. The first answer stays immediate, since both ends must dial, and the redial backoff bounds the rest: 54 signals in 20 s. Test: `log-peer-mesh-unlinkable.test.ts` (new fixture option `meshPage(n, { unlinkable })`). Proposal on top: a page that has no WebRTC at all should neither send nor answer hellos (Tendriller's tab knows whether it has `RTCPeerConnection`).
4b. **A device never kept its own fold across a reopen.** Fixed on `perf-fold`. In Tendriller's bench a fresh device opened a 2,000-operation notes page, then reopened it. The reopen ran `worker:log-open` for 24.8 s, against 2.8 s to ready on the cold visit. It made 2,000 reducer calls with 1,999 QuickJS image restores, 6,020 ML-DSA verifications (3 per fact, all inside the fold) and hashed 202 MB, against 18 verifications cold. The only fold base a store persisted was an installed published checkpoint (`cb` keys), and `#settledEngines` is in memory only. A page has no fresh published checkpoint when its owner has not published one yet or nothing is final, so every reopen folded again from the genesis. Combined with the tab's 30 s worker boot timeout and Tendriller's retry on `BOOT_TIMEOUT`, a reopen past 30 s looped forever (8 boots in 300 s on the candidate build). Now each rebuild of a domain captures its settled engine and, when it holds provisional facts, its live engine (state, outcomes, effects). The capture is written about 1 s later, or on `flush()`/close, under `fs/<domain>` (`log-session-fold-snapshot.ts`). The record carries a digest of exactly what went into the fold: the ordered fact ids, how many were final, the authority facts dated up to the last of them, the latest withdrawals and the published base. A capture made under an authority that has since changed is not written. On reopen the first fold of the domain restores the kept engines when the facts held begin with exactly those facts, then folds only the facts after them. Any other difference (a missing or earlier fact, an authority fact inside the range, a newly final fact under a live fold, a damaged state) discards the record, and the domain folds from the start as before. Since the live fold goes on from itself (finding 5), a write saves the fold too, so a reopen after authored writes folds nothing either. In process, a 2,000-fact counter page reopens in 474 to 735 ms with 0 reducer calls, against 2,600 ms and 2,000 calls when folded again. `log-fold-snapshot.test.ts` checks that state, outcomes, effects and history equal a refold of the same store. The minimum is 1 fact (first set to 32 facts, which left every page shorter than that refolding on each warm reload). Tendriller's side, a boot deadline that the Worker's heartbeat extends, is on Tendriller `boot-liveness`.
5. **A sync that brings nothing new folds every provisional fact again.** Fixed on `perf-batch5`. `#pullDomain` (`log-session.ts`) called `#rebuildDomainEngine` after every pull, and `#rebuildDomainEngineNow` kept only the settled prefix (`#settledEngines`). It folded the whole provisional suffix again from a clone, one reducer call per fact, on every change notice, timer sync and reconnect. On a Tendriller page with the host's debounced notary, everything written in the last 5 minutes (the slack) is provisional, and while a page is being seeded that is the whole history. Tendriller's large-page bench measured 711.6 ms per write on N2. Now the session keeps its live fold per domain (`#liveFolds`): the engine, the facts it folded in authored order, the authority it folded them under, and a copy of the engine every 64 facts (the last 8 copies; since 3c626e60 every 8 facts, so the copies span the last 64, and since e67cf6a7 also one every 128 facts over the last 512, so a fact dated up to 512 back folds again from a copy at most 128 before it). A fact authored after the fold's tip folds onto it directly (`#appendLive`), the way a rebuild would fold it there: authority and bindings as of its author time, not the latest. A rebuild goes on from the furthest engine that folded exactly the start of what is now held (`#resumeLive`): the live engine itself when all of it stands, else the kept copy before the first fact that changed. A fact can change by an insertion, a refusal or an authority fact added at or before it. A change in the latest withdrawals, an authority checker, a derivation overturn or an exclusion keeps nothing. A fact folded live stays folded when it turns final: no program sees `settled`, so the settled engine only takes the final facts once each. The fold snapshot (finding 4b) is now saved from the kept live fold and the settled engine at save time, never while a fold is part way. In process (counter page, slack 300 s, nothing final, a sync every 10 writes): on a 2,000-fact page a write costs 4.1 ms median and 1 reducer call, and a sync 19 ms. On a 10-fact page those are 4.6 ms, 1 call and 13 ms. Before, the 2,000-fact page took 1,653 ms per sync, about 204 reducer calls per write. `log-live-fold.test.ts` checks that the incremental, refolded and restored folds are the same (state, outcomes, effects, history), provisional and final. It covers an out-of-order fact authored here and one arriving from another member (folded again from a kept copy at most 64 facts back), a role change dated inside the fold, and a topic first bound after a write behind its binding.
6. **Key delivery waits for finality** (`log-application.ts` `#recipients`: `authority.atTime(finalThroughMs)`). This is a known finality wait. A newly admitted member gets no epoch keys until its admission is final: one closing anchor statement at least `slackMs` after the admission. The default `slackMs` is 600 s. A member therefore cannot read private domains for about 10 minutes after `admitMember` or `approveJoin`, unless the admin calls `enrollKeyring`, which delivers to an explicit recipient. This wait is deliberate, so that a provisional role never discloses a key. Proposals: deliver at once to recipients admitted by an owner or admin fact. Such a fact cannot be refused as late unless a quorum of signers withholds it, and a later rotation re-keys anyway. Or deliver provisionally and rotate the epoch if the admission is refused. The second option costs one rotation in the rare refusal case and removes a 10-minute wait from every join.
7. **`history()` lists final commands only** (`log-application.ts` `history` → `session.finalCommands`). This is a known finality wait. A page's history view does not show the user's own write, or anyone else's, until it is final. `withdrawBy` scans only final commands too. Proposal: list provisional commands after the final ones, marked as provisional.
8. **Every signed service request costs one ML-DSA signature and adds about 5.3 KB.** This is for Track P, because it is signing code. `LogSession#request` (`log-session.ts:1783`) and `signHostRequest` (`datalog-authority.ts:3780`) sign each private-domain pull, lockbox fetch, lockbox presence check, signal poll, content put and lockbox store. The service verifies each one (`log-service-runtime.ts:609 #checkRequest`). Signed requests are 25–60% of all signatures in the operation table. When a link delivers a fact, the receiver still makes 2 signed pulls for it. Proposal: one signed session handshake per connection, then a MAC'd token or short-lived capability. Estimated gain: 1–2 signatures, 1–2 service verifications and about 5 KB per sync.
9. **A member that receives a write over a link still pulls it from the service.** The change notice for each commit makes every member pull. That is 23.6 `pullAfter` per minute at 6 members and 45 at 12, about 75% of active requests. Track R's branch addresses this. Proposal: skip the pull when the notice names facts already held. It needs a fact id or digest in the notice.
10. **The service hashes the whole authority registers on every authority change** (`log-service-runtime.ts` `#saveAuthorityRoot`: `sha256(encodeLogWire(log.authority.toRecord()))`). With the authority fold fixed, this is the remaining O(N) cost of an admission: SHA-256 bytes rise from 112 KB at 5 members to 285 KB at 50. Proposal: a Merkle (prolly) root over the registers, updated by change.
11. **A device verifies the same fact signature more than once** (Track P table below). A writer verifies its own fact again when it pulls the fact back after uploading (`log-entries.ts:56 validLogEntry`). A private fact's inner signature is verified in `decryptFactFromGroup` (`log-session-identity.ts:364`) and again right after it in `#ingestStoredEntry` (`log-session.ts:2257`). In one process the memo answers the repeats. Each memo lookup still hashes the whole message, and its 4,096-entry memo is per process. Proposal: skip `validLogEntry` for fact ids the device already holds, and drop the second inner check. Estimated gain: 1–2 SHA passes of each fact and 25–50% of the client's verification requests.
12. **A member that only reaches others through the relay sees their presence up to 10 s late after it joins.** `LogSignals#route` relays an author's own frame only to recipients that its presence list already shows as online. A newcomer is in no one's list, so it learns of existing members at their next refresh, every `ttlMs / 3`. Over a link, presence arrives in 142 ms. Through the relay it arrives in 10.1 s (`no-finality-wait.check.ts`). Proposal: republish presence once, debounced, when a device first sees a new member's presence.
13. **The first link of a two-member page takes 51–81 s of simulated time.** At 6 and 12 members the mesh connects in 1–1.3 s (`server-load.check.ts`, `connectedAfterMs`). This looks like negotiation timeouts or retries at 30 s each, probably glare between two dialers. Needs investigation by the mesh owners. Reproduce with `BENCH_LOAD_SIZES=2 pnpm vitest run --config vitest.bench.config.ts bench/checks/server-load.check.ts`.
14. **Cold replay hot spots** (`bench/pagelog.bench.ts`, 1,000 public facts, `--profile`, under load). A cold reader that replays from the genesis (`trust: 'none'`) took 4.1 s. A reader starting from a checkpoint took 336 ms, with 6 verifications and 251 KB on the wire. In the replay profile, ML-DSA verification takes 51% inclusive (`verifyMLDSA65Cached`, 1,005 verifications, inside `validLogEntry`), the QuickJS fold takes 27% (`domain-fold.ts #applyBatch` → `log-programs.ts reduce`), and the authority checks per fact take 8.7% (`authorityAllows`, `log-authority-view.ts:23`). `authorityAllows` builds the tuple key by encoding the 3,904-character hex principal and hex-encoding the result (`datalog/src/values.ts:600 tupleKeyHex`), and `grants()` walks every principal times every action. The service's JSON wire takes 7% (`encodeLogWire`, `bytesToBase64`). Proposals: cache `authorityAllows` per (principal, action, authority version); key Datalog tuples by a digest of the principal; serve pulls in CBOR, which is already negotiated for content; verify a page's signatures in a Worker, or batch them.

### Signature profile for Track P

Per operation, from `BENCH_TABLES=1 pnpm vitest run --config vitest.bench.config.ts bench/checks/op-costs.check.ts`. "Repeat" is a verification by the same actor of a signature it had already checked. All members run in one process and count as one "client" actor, so a repeat in the receive and peer rows can be two devices checking the same fact. In the upload rows, the only member involved is the writer.

| Where | Kind | Call site | Caller | Per op | Repeat |
|---|---|---|---|---:|---:|
| author fact | sign | `kernel/src/codec.ts:445 signFact` | `log-session-authoring.ts:212 commitAuthored` | 1 | |
| private upload | sign | `log-session-identity.ts:340 encryptFactForGroup` (envelope outer) | `log-session-sync.ts:115 syncWithHostOnce` | 1 | |
| any signed request | sign | `datalog-authority.ts:3780 signHostRequest` | `log-session.ts:1783 #request`, `:1730 fetchLockbox` | 0.25–2 | |
| any signed request | verify (service) | `datalog-authority.ts:3785 verifyHostRequestSignature` | `log-service-runtime.ts:609 #checkRequest` | 0.25–2 | |
| upload | verify (service) | `kernel/src/codec.ts:462 verifySignedFact` / `:733 verifyEnvelopeOuter` | `log-service-runtime.ts:1416 / 1448 #admitEntry` | 1 | |
| upload (writer pulls back its own fact) | verify | `codec.ts:462` / `:733` | `log-entries.ts:56 validLogEntry` | 2 | 1 |
| private ingest | verify inner | `codec.ts:462` | `log-session-identity.ts:364 decryptFactFromGroup` | 1–2 | 1 |
| private ingest | verify inner again | `codec.ts:462` | `log-session.ts:2257 #ingestStoredEntry` | 1–2 | 1–2 |
| peer receive | verify | `codec.ts:462` | `log-session.ts:2850 ingestPeerFacts` | 2 | 0.75 |
| anchors | sign | `log-anchors.ts:159 signAnchorStatement` | `log-session.ts:2618 publishAnchors` | 0.25 | |
| anchors | verify | `log-anchors.ts:167 verifyAnchorStatement` | `log-anchors.ts:222 add`, `log-session.ts:2485 ingestPeerAnchors`, service `:1729 #putAnchor` | 0.25–1.25 | 0.5–1 |
| signal / presence | sign | `log-signal-frame.ts:74 signLogSignalFrame` | `log-signals.ts:242 #sign` | 1 | |
| signal / presence | verify (relay) | `log-signal-frame.ts:117 verifyLogSignalFrame` | `log-service-runtime.ts:2738` | 1 | |
| signal / presence | verify (each receiver) | `log-signal-frame.ts:117` | `log-signals.ts:364 #receive` | 1 per receiver | |
| admission | sign | `codec.ts:445` | `datalog-authority.ts:1630 createAuthorityFact` | 1 | |
| admission (before fix, 50 members) | verify | `codec.ts:462` | `datalog-authority.ts:2880 applyAuthorityFact` (service full replay ×2, view refold) | 164.5 | 136.5 |
| admission (after fix) | verify | same | same | 2 | 1 |

### Quick reference: existing benches on this run (wall times under load 19–50)

| Bench | Result |
|---|---|
| `pagelog` crypto (`taskset -c 2`, load about 20) | ML-DSA-65 sign 11.1 ms, verify 3.2 ms, keygen 3.2 ms; ML-KEM seal 2.4 ms, open 3.4 ms. At load 38: sign 35 ms, verify 14.8 ms |
| `pagelog` notary | 1 fact per call: 3.7 ms service median (272 calls/s). 256 facts per call: 761 ms (2.97 ms per fact, 336 facts/s); 2,989 ms at load 50 |
| `pagelog` cold reader, 1,000 facts | checkpoint 336 ms, 6 verifications, 251 KB, 6 HTTP calls; replay 4.1 s, 1,005 verifications, 5.2 MB |
| `pagelog` cold reader, 5,000 facts | checkpoint 714 ms, 11 verifications, 1.0 MB, 6 HTTP calls; replay 19.2 s, 5,010 verifications, 25.7 MB, 22 HTTP calls. The profile splits as at 1,000 facts: verification 52%, QuickJS fold 28% |
| `sync` (older `ApplicationSession` stack) | kv N=500: submit 35–42 ms per op, cold sync 5.0 s and 4.97 MB, live p50 126 ms and 7.4 KB per op |
| `coldopen` (older stack, SQL, private) | N=2000: reopen 11.6 s reading 65 MB (18,810 values); a fresh peer's first state 28.8 s (replay) and 23.0 s (snapshot) |
| `http-catchup` | 3,000 facts: catch-up 37 s, 28 requests, `session.rematerialize` 35 s |
| `admission` (older stack) | per-op merge cost 105 ms at N=1, 32 ms at N=60 |
| `members` (older stack) | admission mean 232, 579 and 2,156 ms at 100, 250 and 500 members. It grows with the roster; stopped at the 25-minute limit before 1,000 |
| `content` | 16 MiB public pull 0.97–1.09 s, private 1.36–1.40 s |
| `coldmerge` | N=200: merge 2.05 s (memory), 3.03 s (native) |

## Where page load time goes (compute-pool phase 1, 2026-12-14)

Measured before building one compute pool for deterministic work (verification, folds,
derivations). Chronolog main `a20f857a` plus phase timers (`b4b2e02c`). The machine was shared
(16 cores, load average 20-40), so read the wall times as noisy and compare counts.

`bench/page-load.bench.ts`: a page log served over HTTP by a separate host process
(`bench/page-load-host.ts`, `LogService` on `node:sqlite`). An owner and three members write
2,400 facts across three domains: `notes` (public, `chronolog/sql`), `chat` (public, a ring
module), and `team` (the private group, a ring module). The bench counts the facts the log held:
notes 960, chat 840, team 600. A measured member opens each phase in a fresh process
(`bench/page-load-device.ts`, `NativeBytesStore`) and syncs until it holds every final fact.
Phase timers come from `perfCounters` (`*.ms`). Async timers overlap concurrent work, so they
overstate CPU time. Per-call hot paths (CBOR encode and decode, SHA-256) are counted only, unless
the bench runs with `--fine-timers` (`setFinePerfTimers`): timing them costs two clock reads per call. CPU time comes from the `--profile` CPU profiles, one category per sample by
the nearest named frame.

### In-process phases (Node 24, one process per open)

| Phase | Ready | Busy CPU | Network | ML-DSA verify | Reduces | Notes |
| --- | ---: | ---: | --- | ---: | ---: | --- |
| cold, checkpoints (admins) | 3.4 s | 0.9 s | 13 calls, 7.6 MB, 0.26 s outstanding | 402 / 176 ms (391 anchor statements) | 0 | install 51 ms, lockbox 19 ms |
| warm reopen | 0.34-0.42 s | | 5 calls, 3.6 MB | 0 | 0 | authority refold 22-24 ms |
| cold replay (trust none) | 49.3 s | 25.7 s | 15 calls, 24.1 MB, 2.7 s outstanding | 3,400 / 2.2 s | 2,401 | see below |
| catch-up, 300 new facts | 9.1 s | 4.8 s | 9 calls, 6.4 MB, 1.2 s outstanding | 418 / 311 ms | 300 | |
| warm after catch-up | 5.4 s | 5.5 s | 0 | 0 | 300 | main has no device fold snapshot: refolds the tail |

CPU by kind of work (ms, profile samples):

| Phase | QuickJS | domain fold (JS) | ML-DSA | SQLite | CBOR | authority | hashing | decryption | GC | other/root |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cold, checkpoints | 83 | 9 | 199 | 31 | 70 | 23 | 21 | 16 | 51 | 339 |
| cold replay | 10,076 | 5,948 | 2,297 | 1,321 | 1,127 | 411 | 573 | 525 | 554 | 2,134 |
| catch-up 300 | 1,588 | 708 | 389 | 318 | 480 | 147 | 135 | 91 | 92 | 760 |
| warm after catch-up | 2,533 | 993 | 21 | 471 | 552 | 196 | 139 | 52 | 107 | 344 |

What the numbers say:

- **A checkpointed cold open does almost no compute.** 0.9 s of the 3.4 s is CPU, and 391 of the
  402 signature checks are the service's anchor statements. The rest of the time is waiting for
  the host and the device's storage worker (`NativeBytesStore` answers each request in a
  `postMessage` round trip; the profile shows ~100 ms gaps after `request@native.ts`). A pool
  can't speed this path up. Fewer round trips, and verifying the anchor statements off the main
  thread, can.
- **Replay is reducer-bound.** Of 25.7 s busy, QuickJS takes 10.1 s and the fold's own JS 5.9 s.
  4.7 s of the 16.4 s inside `reduce` is `LogAuthorityView.grants(cut)`. Its cache is keyed by
  the exact cut, and each fact has its own cut, so 2,400 facts evaluate the authority 2,440 times
  (`fold.authority.at`, 420 ms) and rebuild the grants table 2,400 times. Its inner loop is
  `authorityAllows` → `ReferenceResult.has` → `tupleKeyHex`; encoding the values takes 1.3 s.
  Grants only change at an authority fact or at a time rule's boundary. Caching them per register
  snapshot and validity interval saves about a fifth of replay CPU without a pool.
- **Signature checks are 2.3 s of replay** (3,400 checks, about 0.65 ms each). They're independent
  per fact, so they're the first thing to spread over workers.
- **The per-domain folds overlap.** `fold.rebuild:notes` 14.5 s, `chat` 12.3 s and `team` 4.3 s
  run concurrently on one thread (async). A pool with one worker per domain (authority first)
  runs them in parallel; each domain's fold stays sequential.
- CAS body compression (`encodeCasBody` → zlib) takes 0.9 s of replay on the main thread.
- No jets were registered on these pages: `jet.resolve` 0, `jet.hit` 0, `jet.audit` 0.

### Memory per worker (`bench/worker-memory.bench.ts`, Node 24)

| Workers | RSS increase, empty workers | RSS increase, QuickJS + SQLite-wasm loaded (2,000-row table) |
| ---: | ---: | ---: |
| 1 | 27 MB | 223 MB |
| 2 | 33 MB | 297 MB |
| 4 | 77 MB | 543 MB |

The slope is about 17 MB per empty worker and about 107 MB per loaded worker. QuickJS plus
SQLite-wasm with a 2,000-row table adds about 90 MB, of which about 43 MB is JS heap and 135-152 MB
is external (wasm memory) in the first worker. At `hardwareConcurrency - 1` workers on an 8-core
laptop, a loaded pool costs about 750 MB. So the pool keeps domain engines warm only in workers
that fold that domain, and verification workers load neither QuickJS nor SQLite.

## One worker pool (phase 2, 2026-12-14)

A device runs reducer calls, derivation jobs and **compute tasks** on one pool: the reducer
host's (`WorkerReducerHost`, docs/KERNEL_WORKER.md "Scheduling" and "Compute tasks"). A compute
task (`@chronolog/kernel` `compute-pool.ts`) is a pure function of its input, named by `kind`, with
no sandbox, CAS or host reads, so a worker that ran only tasks never loads QuickJS or SQLite.
Where any of them runs never changes its answer: on a worker, or on the calling thread through the
in-process endpoint, which serves the same protocol.

- **Size.** At most `computePoolCap()` active workers: `hardwareConcurrency - 1`, at least 1, and 1
  on a phone. A worker waiting on a nested run (a `derive` or `topicQuery` host read) does not
  count, up to a ceiling of the cap plus `nestedWorkers` (8). Past the ceiling, a nested run runs in
  process instead of waiting for a worker it may itself hold.
- **Priority.** `own` (this device's writes and queries) > `ingest` > `verify` (backlog) > `long`
  (derivation jobs, Linux boots). A freed worker takes the most urgent waiting call, first come
  first served within one. When every worker the cap allows runs long work, `own` and `ingest`
  work runs in process rather than wait (on a phone, the only worker booting Linux). Priority is
  scheduling only: it is never posted, keyed or hashed.
- **Order.** Tasks with the same `chain` run one after another, so one domain's fold stays
  sequential at any pool size. `runBatch` returns results in input order.
- **Jets.** One dispatch wherever a run happens (`worker-jets.ts`): the session registry sends a
  worker its live worker-safe jets and audit rate; the worker resolves and audits as the session
  would, and reports hits, audits and quarantines back.
- **Messages.** Structured clones; a `transfer` list moves buffers. No SharedArrayBuffer.

**Signature checks run on the pool first.** A worker checks signatures with the one acceptance
rule (`verifyMLDSA65Sync`) and returns a receipt for each signature it accepted
(`collectMLDSA65Receipts`). The session adds the receipts to its verification memo
(`acceptMLDSA65Receipts`), and its unchanged checks then find them there.

The pool never decides what is accepted. A signature without a receipt, such as a forgery or one
past the batch limit (half the 4,096-entry memo), is checked on the session thread as before. A page
log uses its reducer host for this (`OpenLogApplicationOptions.reducerHost`, the default host
otherwise; `LogSessionOptions.computePool` for a bare session), for these sources:
- a service page of entries;
- its anchor statements;
- a peer's facts, envelopes (outer signature) and anchor statements.

A pool whose workers don't listen yet is skipped, because the session thread would only do the
same work earlier while the caller waits. A pool without workers runs the same path in process.

`reducer-pool-scheduling.test.ts` checks that a reader's peer ingest of the authority, 12 notes with
one forged fact, and the anchors with one forged statement comes out identical in four setups: no
pool, in process, one worker and two workers. The comparison covers accepted, added and rejected
facts, state, final commands and statuses. With workers, the session thread checks exactly the
two forgeries (`mldsa65.verify` 2). Without workers, it checks every signature once.

Not yet on the pool:
- **Per-domain folds and pinned programs** as compute tasks (`chain` gives per-domain order).
- **The inner signature of a private fact.** It is checked after decryption.

Measure with `pnpm tsx bench/page-load.bench.ts --facts 2400 --gap 300 --pool N --json out.json`.
Here `N` is the most workers (a `createSourceReducerHost({ maxWorkers: N })` as the reader's
`reducerHost`); 0, or leaving it out, runs the default host in process, with no prewarm. The
summary line reports these counters per phase:
- session-thread `verifies`;
- `poolVerifies` (`pool.worker:mldsa65.verify`);
- `receipts`;
- `jetHits` and `jetAudits`;
- `rssMB`.

Numbers on the unified pool: queued (CHECK REQUEST, page-load `--pool 0/1/4`).

## Cold boot: checked shortcuts (2026-12-14)

Ported from the uncommitted 2026-12-12 work (`wip/main-checkout-2026-12-12`, `535d24b5`) onto the
current checkpoint and boot path. Each one spares work on a trusted path and keeps the check that
makes it safe.

- **A checkpoint brings its programs along.** `exportCheckpoint` puts the modules, imports and
  configuration the domain's bindings name at the cut (and every node they link) into the bundle, up
  to 2 MiB; a derivation descriptor goes without the program, image or packages it links, which a
  trusting reader never runs. *Trusted:* nothing. A reader takes a node only when a binding it checked
  names its hash; it passes over any other and fetches what it lacks.
- **Bindings wait for the checked checkpoint.** On a boot that offers an empty public domain a
  checkpoint bundle, `bootFromHost` binds none of that domain's topics during the authority pull,
  and the builtin hints do not read its programs. It binds them once the checkpoint is installed or
  refused, so a cold device fetches no program from the service that the bundle carries.
  After a refused bundle the bindings fetch what they lack.
- **Read-ahead of 64 nodes in parallel requests.** A content fault in a public fold reads up to 64
  sibling nodes ahead, in parallel requests of 24 (one request's limit), each charged to the fold's
  budget of 16 requests. A scratchpad branch reads ahead into its own overlay, never the session's
  store, and closing it cancels the requests still out; a tree its run reads whole comes the same
  way as on the session (closure answers, each to the host's byte budget), into that overlay. Each
  round of a whole-tree fetch asks for the next level in up to 6 parallel requests of at least 64
  nodes each (`CONTENT_FETCH_PARALLEL`), so a tree of N budgets comes in about N / 6 round trips:
  a Desktop Python run's 25 MB library tree took 13 serial answers of 2 MB (9 s in the browser).
  A node two answers of a round carry is admitted once. A node a reader
  reads alone (a package root, an image node) is fetched alone even past a failed request for the
  nodes named with it, never with what it links. *Trusted:* nothing; every node is hash
  checked as it arrives (`fetchBoundedContent`).
- **A continuation program hashed once.** `runWasmContinuationQuantum` checks a program's bytes
  against its `moduleHash` the first time it sees them. It keeps them (64 MiB at most), and a later
  quantum compares the bytes it is given with them instead of hashing them again. A resident
  CPython hashed 10-15 MB at every quantum and restart: 2 s of JavaScript SHA-256 in a browser's
  first Python run. Other bytes under the same hash are still refused (`PROGRAM_IDENTITY`).
  `equalBytes` compares four bytes at a time where both inputs are aligned, still in time that
  depends on the length only. It was 1.2 s of the same run, mostly the canonical checks of
  arriving CAS nodes. *Trusted:* nothing.
- **Arriving nodes hashed in batches by WebCrypto.** A bounded fetch (`fetchBoundedContent`) and
  the session's own (`fetchContent`) check an answer's structure and budget node by node. They then
  hash all its nodes in one batch (`hashCasNodes`, `hashDomainMany`) before any node is stored,
  followed or reported. In a browser, with no native synchronous SHA-256, the batch runs on
  WebCrypto, 256 digests at a time. Before, each node was hashed one after another by JavaScript
  SHA-256 (noble). Each node hashed is remembered as verified, so `putManyVerified` and the checks
  after it compare bytes instead of hashing again. The hashes are the same bytes either way. In
  Node, measured on 25 MB: noble takes 330, 220 and 210 ms for 1, 4 and 16 KB nodes; WebCrypto in
  parallel takes 230, 44 and 19 ms; OpenSSL takes 135, 46 and 23 ms. Node keeps OpenSSL
  (`hasNativeSha256`), so its time is unchanged. A browser's first Python run hashed its arriving
  nodes for about 0.85 s, which should now take about a fifth of that. *Trusted:* nothing.
- **A host reads an answer's nodes once each, 16 at a time.** `getContent` reads ahead of the
  node it takes next, LOG_SERVICE_CONTENT_READ_AHEAD (16) reads at a time. It still makes the
  answer one node after another: the same nodes, in the same order, cut off at the same node. A
  read past the cut-off is dropped, and so is its failure. A stored plain body is checked as read
  (`getTransferBody`); shared image content is
  always stored plain. Measured in a Node harness of a Tendriller host's own code: 1,535 nodes,
  19.6 MB, an in-memory R2 that waits on each call. At 1 ms per call, an answer went from
  359 ms to 25 ms; at 10 ms, from 3.2 s to 164 ms, and the whole tree from 32 s to 1.6 s.
  The reads go out as batches (`ContentAddressedStore.getTransferBodies`) through a store's
  `getMany` where it has one, so a host can serve a batch in a few ranged reads of its packs. Once
  the answer has taken 16 nodes, a batch is about what its budget has left, plus half as much
  (LOG_SERVICE_CONTENT_READ_AHEAD_MAX, 1,024, at most): a 2 MiB answer is mostly two batches. Each
  node still has its own outcome. A batch call that fails is read again key by key.
  *Trusted:* nothing; every node is checked as before.
- **A 32 MiB read cache in the browser store.** `IndexedDbBytesStore` keeps the content-addressed
  bodies (`cas/pub/<hash>`, `cas/priv/<hash>`) it read, least recently read first out. A cached body
  is served while the handle holds the store's shared Web Lock; taking it reads the latest change
  seq in the same transaction as the read, and any write since (every writer, in any tab, takes the
  exclusive lock) empties the cache. The database version is 5, so a tab on version 4, whose writers
  take no lock, is closed. *Trusted:* nothing; the content store checks each body against its hash
  on read. Other records (heads, cursors, facts) are never cached.
- **A warm open of an unchanged page calls no reducer** (landed separately in `db769e26`). A device's
  own fold is kept for any domain with a folded fact (`FOLD_SNAPSHOT_MIN_FACTS`, was 32). Before, a device
  that had folded a short tail past its checkpoint folded it again on every reopen. *Trusted:* the
  device's own record; its digest of the facts, authority and base it folded is checked on reopen,
  and any difference discards it.

Not ported: the WIP's default of `strict` durability for every write that is not a content body
(a write-latency policy change unrelated to the cache, left to an owner decision); its retained
`wasi-proc-v3` quantum continuations (other work,
not cold boot).

Measured on the shared development machine (16 threads, load average 20-90 during the runs: wall
times are noise; compare counts).

| Measure | Before (`cdd7d2c4`) | After |
| --- | ---: | ---: |
| `page-log.check.ts` cold join (24 or 48 + 6 facts): requests | 8 (3 `getContent`) | 6 (1 `getContent`) |
| `page-log.check.ts` warm open of the unchanged log: reducer calls | 6 | 0 |
| In process, cold join of a SQL page (22 standard imports) with a public and a private ring domain, 80 facts each: `getContent` response size | 2.09 M chars (the 22 modules fetched twice) | 1.15 M chars (from the bundle) |
| `page-load.bench.ts --facts 200 --gap 40 --slack-ms 3000`, warm open after the catch-up: reducer calls | 40 | 0 (3 kept folds restored) |
| Same, warm open after the catch-up: ready | 1,006 / 1,357 ms | 658 / 731 ms |
| Same, cold open: ready | 1,475 / 2,055 ms | 2,928 / 1,874 ms |

Two runs each. Each run seeds its own page: the after runs held 77-83 anchor statements against 49-67, so
their cold opens verified and downloaded more. In the bench's cold open, the private `team` domain's program is
still fetched by the session and the builtin hints at once. That double fetch predates this change and remains.


### Topic concurrency and live public writes

Facts of one domain run at the same time and commit in log order. What a fact read decides
whether its run stands, so nothing declares which topics it touches, and derivation hosts take
part. See [parallel folds](PARALLEL_FOLDS.md).

A live service notice can carry a complete group of public facts from one
domain, up to 48 KiB of encoded facts. A reader without mesh links checks them
via the same path as public peer delivery. This is provisional. No cursor or
settlement advances from the hint. Missing tags, anchors, reconnect and
oversized groups use ordinary synchronization. Authority and private entries
never ride along. Count socket traffic separately from HTTP body sizes.

### Live content on peer links

A linked member sends its locally stored public fact over the reliable facts
lane independently of service publication. A fact can carry up to 64 cached
public content nodes totaling 64 KiB before wire encoding. The sender includes
declared roots and then immediate links within the link's existing byte budget.
There is no disk or network lookup to prepare this attachment. Private envelopes
carry no plaintext attachment. The bytes are an optimization and change neither
the signed operation nor the derivation policy.

The receiver checks the fact first. Only new admitted facts can name nodes.
The receiver validates node hashes and reachability before folding. A warm
reader with all its dependencies in that message makes no content request.
For missing evidence, the first demand read can include the other execution
claims of the same public fact. It does not recursively fetch a memory image.
An unrelated missing result cannot prevent a required read. Service notices
to unlinked guests carry facts alone. Measure that route separately.

An author using inline attestation executes before signing. Deferred
attestation can send an intent ahead of its evidence and currently depends on
online settlement for deferred execution. Neither a live fact nor attached
bytes advance settlement. Historical publication overlaps up to three
independent immutable uploads and waits for them before claiming roots.

### Topic snapshots, commitments and local storage

A domain keeps its topics in balanced trees by name (`packages/kernel/src/shared-map.ts`): values,
programs, last writes, results. A copy shares the whole tree, and a change makes new nodes only
on the way to its topic. So a copy costs the same with 100 and 100,000 topics, and what differs
between two of them is found without going through the rest (`changedSince`). The count
`kernel.shared-map.visited` shows it. A pinned query obtains private copies on access.
A worker sends changed values to its client and reuses the captured client
mirror for a read view only when the complete state root matches. A past view
or a race gets its own values. The last write alone cannot identify a value
after a replay with different preceding operations.

The domain commitment is the root of its state tree ([state tree](STATE_TREE.md)). A new root costs what changed.

A device keeps its own fold of a domain: a record `ls/<log>/fs/<domain>` that names a state and groups
of up to 64 outcomes. Their parts lie under `state-parts/<log>/<domain>/`, each under its hash and once,
whoever names it: the settled state, the one shown, and the checkpoint the device started from share what
is the same. The record also names the state that the device
starts from next time, with what became of the facts before it ([the fold contract](CRDT_CONTRACT.md#a-device-starts-from-its-own-state)). Parts are written before the record that names them. When as much was written as is needed,
the parts nobody names any more are removed (`KeptParts.keep`), so storage stays within about twice the
state. Opening checks what went into the fold, then reads the top parts only. A part that is missing
or damaged is fetched from the service; if it is not there either, the domain is folded again.

Use `residentTopics: []` when an application uses `query` and `readView().query`.
The worker sends topic names and heads, and only the topic values explicitly
listed for synchronous access. Omission requests a complete synchronous
mirror. Synchronous raw reads outside the list can throw `TOPIC_NOT_RESIDENT`; without a list so can those of a topic that is not on the device yet.
Outcome history is restored in batches even on a query-only device. A cold
topic keeps its place in the tree, so a new root, a view and a
later save need none of its body. A reducer worker requests a cold
value on access through the invocation's own host read channel. Concurrent
accesses to the same page share one checked read. Retiring a page that a
pinned cut still references first brings that page into memory.

A binding of `account/*` stands for every topic of that name, however many there are
([topics that a command makes](PARALLEL_FOLDS.md#topics-that-a-command-makes)). A binding
or a domain that names a topic itself takes precedence. The right to write is asked for
the topic as for any other, and it is encrypted as the rest of its domain is.

An attesting public writer can send a bounded intent to directly connected
peers before it starts a derivation. An intent carries commands and assumptions.
It can warm the recipient's own working set. It cannot change durable state,
supply a replayable signature or authorize guest execution. Cancellable and
private writes stay off this path. When the evidence is ready, the writer
checks the final signed fact on an isolated engine. A matching live prefix,
authority version, fact ID and locally executed answers let the writer promote
that engine under the same domain lock. A reordered write goes through replay.

Idle working-set advice supersedes older advice for the same topic. Foreground
reads preempt it. The idle scheduler also enforces visibility, data saver and
byte limits. Advisory reads never authorize a transition.

A relay forwards admitted signed facts before its own fold finishes. Local
materialization notifications still follow the fold. A suspended WASI process
passes its freshly captured fields directly to paged storage. The standalone
continuation API still encodes and hashes its portable checkpoint.

## Facts that turn final under newer ones (2026-12-23)

While writes went on, a fact that turned final was folded a second time, for the final state. The
final fold now takes over what the live fold came to ([Folding again](PARALLEL_FOLDS.md#folding-again-only-what-reads-something-else)).
A device also no longer checks the closings and votes it signed itself.

| | Folds a write, each device | CPU a write |
| --- | --- | --- |
| Page of 20 notes, a write every 100 ms, `slackMs` 1,500 | 1.8 → 1.0 | 44.4 and 45.1 → 37.1 and 41.3 ms |
| Page of 300 notes (30 KB), every 200 ms, the same slack | 1.8 → 1.0 | 68.9 and 81.8 → 69.7 and 67.8 ms |
| Page of 20 notes, every 400 ms, `slackMs` 150 | 1.5 → 1.0 | 61.5 and 67.8 → 57.2 and 63.0 ms |
| chronolog-ledger, 4 members, 3 payments a second: a member | 2.0 → 1.1 | 160 and 198 → 136 and 165 ms |
| The same, a replica that only reads | 2.0 → 1.1 | 119 and 141 → 97 and 113 ms |

Two runs each, taken in turns on a busy machine (load 20 to 30 on 16 threads). A page's CPU is the
writer, one reader and the service together, in one process, where a signature one of them made is
known to all; with 300 notes the difference is within the noise. The remaining 0.1 folds are facts
that settled in another order than they were shown in.

**A single signature is not worth another thread.** Handing one check to a worker cost this thread
0.68 ms of CPU, as much as the check itself (copying, waking up, hashing the receipt); two cost 0.83
instead of 1.26 ms, four 0.69 instead of 2.98, eight 0.90 instead of 5.95. The answer came later in every
case (1 check: 0.95 ms here, 3.75 ms by a worker, medians under load). So `PREWARM_MIN_CHECKS` stays at 8. Votes
of a small committee come one by one and are checked where they arrive.

## What a new device loads: the plan to measure against (2026-12-23)

**Calculated before it was built**, so that the measured numbers can be put beside it. Only what is marked (m) was measured. "Today" is 0.3.6.

The plan: a vote names the one before it, and so does an entry, so one signature under an author's last one stands for all before it. Voters sign the root of the
state about once a minute while something happens. A new device takes the state at the last root that enough have signed, and the entries after it. There
are no separate checkpoints.

**After the state: a busy page**, 10 members, one entry a minute from each, one public domain and the authority:

| | Today | Root every minute |
|---|---|---|
| All 10 vote: entries to fold | 174 | 140 |
| signatures to check | 466 | 30 |
| bytes | 3.3 MB | 0.3 MB |
| The host closes alone: entries to fold | 366 | 140 |
| signatures to check | 422 | 12 |
| bytes | 2.5 MB | 0.1 MB |

- The window is 10 minutes, a signer signs once a minute, and today's last checkpoint was made just before the next one was due (256 entries, or 64
  statements). 140 entries are the window, 2 to 3 minutes until it is closed, and one more until the root is signed.
- **How long closing takes depends on the rounds.** With L voters that may lie, a window closes 2 (L + 1) rounds after its end, and each voter votes in each round. So for ten
  voters it is entries against votes:

  | A round lasts | 1 may lie: entries | votes | 3 may lie: entries | votes |
  |---|---|---|---|---|
  | 60 s | 160 | 86 KB | 200 | 108 KB |
  | 30 s | 130 | 140 KB | 150 | 162 KB |
  | 5 s | 105 | 680 KB | 109 | 706 KB |

  **30 s is the default for pages,** a setting of the policy (`roundMs`). Signers vote only while something is undecided. An entry then waits, with a window of 10 minutes:

  | Voters that may lie | Rounds | Counts for sure, if it came in time | Final, and its place fixed |
  |---|---|---|---|
  | one voter alone | 1 | within 30 s | 10.5 to 11 min |
  | several, none may lie | 2 | within 30 s | 11 to 11.5 min |
  | 1 | 4 | within 30 s | 12 to 12.5 min |
  | 3 | 8 | within 30 s | 14 to 14.5 min |

  Everything but the window itself is 0.5 to 4.5 minutes. A page that sets a shorter window gets its entries final that much sooner.

- Sizes: an entry 218 bytes without its signature (public, one part, no input), a vote 270 and 51 for each listing, a signature 3,309, a key 1,952. Today an
  entry has 5,495 and an empty statement 7,421 (m).
- Folding costs more than checking: 4 to 16 ms an entry, 0.45 ms a signature (m). So the state at the root is shown first, and the entries are folded beside that.

**The state itself**, notes page of Tendriller, a new device in CI (`bench-036-production`):

| | 200 notes today | then | 2,000 operations today | then |
|---|---|---|---|---|
| Bytes of state read | 1.03 MB (m) | 0.25 MB for the first view, 0.46 MB for all | 7.83 MB (m) | 0.28 MB for the first view |
| Requests for it, one after the other | 2 or more | 0: it comes with the first answer | 2 or more | 0, if the first view was foreseen; else up to 1 a level |
| Reading and installing it | 0.45 s and 0.24 s (m) | not known | 1.2 s and 1.7 s (m) | not known |

- What the first view needs: 54 parts were opened (m), 28 of them unpacked to 509 KB and 29 to 572 KB (m). Packed they take about half, as for the pages in
  [STATE_TREE.md §7](STATE_TREE.md#7-measured).
- Whoever uploads the state says which parts its own page opened first, and the host puts those into the first answer. A small state comes whole.
  **What this tells the host of a private page:** which of the sealed parts belong to the first view, not what is in them. The hint is the same for all readers and never names one
  of them. A false one costs time and nothing else.
- Parts that no kept root needs are dropped after ten minutes. A device that is still loading then goes over to the newer root and keeps every part that both have.

**What it costs the page:** one upload a minute at most, and none when nothing changed. One write to a chat of 300 messages makes 14 KB of new parts (m); ten a
minute make 8.4 MB an hour at most, and probably 1 to 2.5 MB since they share most parts. Today a private chat of that size uploads 700 KB for each checkpoint.

**When nobody who may sign a root is there.** On a private page that only the host closes, an owner's or administrator's device signs roots, since the host cannot read. While none is
open the root stands still. A new device shows the state at the last one, says that it is catching up, and folds the rest in the background, as today.

| Page without a new root for two weeks | Entries | To load | To fold, laptop | To fold, a phone four times slower |
|---|---|---|---|---|
| Ten entries a minute, day and night | 201,600 | 85 MB | 13 to 54 min | 1 to 3.6 h |
| The same, 8 hours on 10 working days | 48,000 | 20 MB | 3 to 13 min | 13 to 51 min |

- Meanwhile the older state can be read and new entries can be written. What was written in those two weeks shows up only when it is folded.
- One signed root ends this for every device that comes after. An owner can let somebody else sign: `anchor` on that domain can be granted to a device, an account or a named
  group ([AUTHORITY_MODEL.md](AUTHORITY_MODEL.md)). Whoever has it is trusted with the whole state that new devices see, so it is not given to every member by itself.
