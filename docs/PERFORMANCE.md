# Performance: page-log peer protocol, kernel cost model and benchmarks

> The dated measurements below describe the versions tested, including runs before the ML-DSA-65 / mandatory ML-KEM-768 cutover and before the current original-fact replay requirement for snapshot and serialized-cache restoration. Treat those runs as historical baselines, not qualification of current cryptographic performance or verified bootstrap latency. Re-run the checked-in benchmarks on the current runtime before making capacity claims; see [post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md).

## Measure

```sh
pnpm bench                                   # kv + sql reducers, N = 100,500,1000
pnpm bench --sizes 400,2000 --reducers sql --json bench/results/run.json
BENCH_DEBUG=1 pnpm bench --sizes 50          # phase logging
pnpm tsx bench/pagelog.bench.ts              # crypto, service time per submit call, cold readers
pnpm tsx bench/vm.bench.ts                   # cost breakdown of one QuickJS reducer call
pnpm tsx bench/replay-ci.mjs memory 128 5    # a late-authored fact: time to a query that includes it
node --import tsx bench/ordered-replay.mjs   # the same, appended vs authored halfway

pnpm tsx bench/content.bench.ts              # blob/content pull: 1 and 16 MiB, 0 and 50 ms RTT
pnpm tsx bench/coldopen.bench.ts --sizes 400,2000,5000 --json bench/results/coldopen-after.json
pnpm tsx bench/coldopen.bench.ts --sizes 2000 --stores memory --scenarios reopen --reps 1 --profile /tmp/prof
pnpm tsx bench/admission.bench.ts --sizes 1,10,30,60,120  # control-op cost as the roster grows
pnpm tsx bench/page-load.bench.ts --facts 2400 --gap 300 --json out.json [--profile dir]  # page load phases
pnpm tsx bench/worker-memory.bench.ts        # RSS of a worker with QuickJS + SQLite-wasm loaded
```

The v2 session benchmarks (`coldopen`, `coldmerge`, `admission`, `admission-calls`,
`admission-memo`, `members`, `content`, `http-catchup` and `no-consensus`) were removed with the
v2 runtime. The sections below that cite them, and their files in `bench/results/`, are
historical baselines of that runtime.

`bench/sync.bench.ts` runs two devices of one owner on a page log, over the HTTP wire of an
in-process `LogService`. It reports, per log size N: local write ms/op (first and last decile, so
per-op growth with N is visible), reopen, cold sync of a device with an empty store (wall time,
wire bytes each way and calls), steady-state live latency A→B, and reopening B with nothing new. Each phase also records
`perfCounters()` from `@chronolog/canonical`: SHA-256 calls and bytes, CBOR encode/decode,
ML-DSA-65 sign/verify, QuickJS contexts and calls by method, kernel/session timings and wire
messages by kind. Counters are deterministic, so compare them when wall time is noisy.

## Page-log peer protocol (current)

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
   `(atMs, statement hash)`. Each side sends what the other lacks (`facts`, `envelopes`,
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

## Sync v3 wire protocol (historical: the v2 runtime, removed in `eb972c8e`)

Everything in this section described `ApplicationSession`'s replication, deleted with the v2
stack when page logs (`LogSession`) became the only application path. None of it runs today: no
HPKE hello or secure-channel handshake, no XOR range fingerprints (Negentropy replaced them), no
retention receipts, and no `snapshot-want`. Its peer snapshot bootstrap lives on as checkpoints
from peers (above), with the claim and bundle checks of a page log's checkpoint instead of a v6
snapshot bundle.

1. **Hello** carries only identity, nonce and the HPKE key share (no facts, no CAS). Proof completes
   the secure channel as before.
2. **Reconciliation rounds** (`recon`) compare fact-id sets per scope (`public` = public ops +
   admission evidence, `private` = encrypted envelopes) with range fingerprints over hex-prefix
   ranges (XOR of the first 16 id bytes plus count, `reconcile.ts`). Equal sets settle in one
   message each way; small ranges are exchanged as id lists, large differing ranges split 16-way.
   The owner ends a round with `recon-end`; the peer acks after merging everything sent before it.
3. Missing facts move as raw signed bytes in binary `facts` batches (≤ 512 KiB, canonical time
   order so receivers append at the tip). `want` requests specific ids.
4. **Live push**: every link pushes newly stored facts as they arrive, except to the link that
   delivered them.
5. **CAS is pulled, never pushed**: derived nodes (SQLite pages, reducer writes, execution-state maps) are
   regenerated by deterministic replay; modules and other referenced nodes are requested with
   `cas-want` only when replay reports them missing. Standard modules are seeded by every replica.
6. **Retention receipts** are one signed statement per debounced batch (`items` = `opId`s),
   sent point-to-point to the peer that delivered the facts.
7. Membership is verified after the first public round (so in-flight admissions apply); private
   facts and content flow only after that.
8. **Snapshot bootstrap**: a replica with no history (`wantsSnapshotBootstrap()`: no private
   envelopes on a private log, no public ops on a public log, no frontier, no pending own ops)
   sends `snapshot-want`; the peer answers `snapshot` with its v6 bundle or null. Private logs ask
   right after membership is verified (posted before the public-round ack), public logs before
   the public round; the server posts the reply before handling anything after the request, so
   the candidate may arrive before its history facts. Those facts still reconcile, authenticate
   and independently replay. Candidate application data may support explicit provisional UI
   presentation; it never replaces the original-fact computation required for verified state.

Messages use a compact binary CBOR codec (`wire-codec.ts`) with a 13-byte fragment header; there is
no JSON or hex on the hot path.

## Kernel cost model

Per operation the kernel does O(changed state) work: copy-on-write topic record, per-topic content
hashes (`stateRoot` over topic hashes), append-only idempotency/outcome logs truncated on rewind,
lazy `ctx.topic()` / `ctx.opOutcome()` host calls instead of serializing all state into the VM,
positional snapshots (shallow copies), and query/describe caches keyed by the exact state they
observe. Session rematerialize reuses stable kernel inputs and diffs only the replayed suffix.

## Control-op cost: O(change), not O(state)

`bench/admission.bench.ts` admits N members (`session.admitMember`: one public op updating
`$admission` and `$keys`) and times a fresh session merging those N ops. Every control op used to
cost O(roster): each `authorize`/`reduce`/nested `ctx.can()` call stringified the whole topic state
into QuickJS, deep-froze it, re-stringified the result, and the kernel re-encoded and hashed the
whole new state; `$keys` read the full roster per grant and `$admission` scanned a member array.
Now:

- **JSON views** (`vm-json-bridge.ts`, CRDT contract §3): inputs enter as lazily filled frozen
  views (object views answer single-key reads one key at a time); results leave by reference, so
  untouched subtrees are never re-sent, re-validated or re-hashed.
- **Merkle topic hashes** (`json-tree.ts`, CRDT contract §4): per-container memoized hash, canonical
  size and normalize limits, so a new state costs its new containers only.
- **Keyed rosters**: `$admission.members` is `{ [publicKey]: record }` in every preset, every
  per-op check is a key lookup, and `$keys` asks `{ kind: 'members', publicKeys }` for just the
  keys an op names instead of the whole roster.
- **Text-size gates**: a container is inlined into a view message only when it is small in values
  *and* in text (`VIEW_INLINE_SIZE`, `VIEW_FILL_INLINE_SIZE`, measured by `jsonShape(v).size`), so
  filling a map of PQ member records or ML-KEM-768 lockboxes (~2.4 K hex each) sends keys and links,
  not every entry's ciphertext.
- **Host-side constants**: `$reducers` is validated once per state object (not per op), `$seals`
  comparisons use the memoized Merkle hash, and canonical CBOR encodes ASCII text and small heads
  without TextEncoder/BigInt round trips.

Median per-op merge time (Node 22, load ≈ 3; `bench/results/admission-{before,after}.json`):

| N | 1 | 10 | 30 | 60 | 120 |
|---|---|---|---|---|---|
| before (ms/op) | 12.5 | 6.9 | 7.6 | 9.1 | 14.0 |
| after (ms/op) | 9.9 | 6.1 | 5.9 | 5.8 | 6.4 |
| + size gates, host constants (ms/op) | 8.7 | 5.3 | 4.7 | 4.2 | 4.8 |
| same, `--pq` members (ms/op) | 12.7 | 5.4 | 4.4 | 4.8 | 5.3 |
| SHA-256 bytes/op before → after | 6.8 K → 7.7 K | 7.5 K → 8.7 K | 12.9 K → 9.4 K | 21.2 K → 11.7 K | 38.0 K → 17.4 K |

With `--pq` (members carry ML-KEM-768 wrap keys, so records and lockboxes are ~2.5 K of text each),
interleaved A/B runs before the size gates measured 7.3–7.7 ms/op at N = 60 against 6.4 after,
and the VM-bound message text per op fell from ≈ 95 K to ≈ 11 K characters (`bench/results/admission-pq-after.json`).

About 2 ms of each op was the pure-JS Ed25519 verification of the incoming op (≈ 0.1 ms on the platform verifier since the rule change below), and
≈ 3 ms is five warm-image QuickJS invocations. What still grows with N, with a small constant, is
copying the keyed maps an op extends (`{ ...members, [pk]: record }`, a group epoch's `boxes`):
the VM copies N references and the host hashes one N-entry node (≈ 100 B per entry). Bucketed maps
removed most of that term (below).

**Signature verification after the PQ cutover.** Every runtime signs and verifies ML-DSA-65 with one module, `packages/protocol/wasm/mldsa65.wasm` (RustCrypto `ml-dsa` 0.1.2, built by `tools/build-mldsa-wasm.mjs`), synchronously, with a bounded digest-keyed memo shared by asynchronous entrypoints and synchronous reducers. It holds expanded signing keys and verifying keys (the matrix Â) in bounded caches. `mldsa65-noble.test.ts` checks it against noble and `pnpm test:mldsa65-differential` against native OpenSSL. Costs and the signature census of a page are in [PQC at scale](PQC_AT_SCALE.md); `bench/mldsa.bench.ts` re-measures them.

**Bucketed keyed maps.** Each flat epoch's `boxes` is stored as
`{ [pk.slice(0, 2)]: { [pk]: record } }` (one implementation, `protocol/src/keyed-map.ts`, used by
host code and bundled into `chronolog/groups` so no extra module loads). A one-member change copies and re-hashes one bucket (about N/256 entries) plus the bucket
index (at most 256 entries) instead of the N-entry map. Lookups try the bucket and then the flat
key, both O(1). The write path reads only the bucket index's keys to decide whether a map still
holds flat keys. `admission.bench.ts --pq` (fresh device merging N admissions, each with its
lockbox grants), SHA-256 bytes per op before → after: N = 30 28.0 K → 26.5 K, N = 120 36.7 K →
29.7 K, N = 300 55.3 K → 35.2 K; VM view crossings rose 0–13 % (one more level to descend). Wall
time could not be compared: the machine ran at load 7–9 during every A/B pair.

**Host bridges are synchronous; `handleAsyncify` is the callback wrapper.** Chronolog loads the
sync QuickJS-NG build (`@jitl/quickjs-ng-wasmfile-release-sync`), so every host function (`ctx`
members, `chronolog:*` builtins, view reads, the interrupt handler) is a plain synchronous call.
`quickjs-emscripten-core` routes every C→host callback through `handleAsyncify(asyncify, fn)`,
which without asyncify just calls `fn()`: its inclusive time in a profile is the host work beneath
it, not unwinding (a profile of the attested `admission.bench.ts --attested` merge: 96 ms inclusive
`handleAsyncify`, 0 ms `handleSleep`, 107 ms `verifyMLDSA65Sync`). `vm.bridge.{host,member,view}`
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

## Bounded rollback state and snapshot size

A long-lived replica used to export far more than a restarted one: `exportMaterializedSnapshot`
shipped the CAS closure of `kernel.gcRoots()`, which includes every retained rollback snapshot
(one per 16 suffix ops), each pinning the SQLite pages of a superseded state. Now:

- **Bundles carry the state alone** (`TopicKernel.exportRoots()`: current topics, the committed
  idempotency root, `$reducers` code). A long-lived replica's bundle is byte-for-byte the size of a
  restarted one's. What still grows with history is the covered-op lists (op ids, envelope
  digests, idempotency keys: about 0.2 KB per op).
- **Rollback snapshots are O(log suffix)**: dense within 128 ops of the tip, then thinned with a
  spacing that doubles with the distance (kept positions are archive positions, so the set only
  shrinks). Fold checkpoints keep the newest two and thin older ones exponentially. A late op
  older than a dropped point rewinds to an earlier one (or replays everything): slower, never
  different.
- **Automatic CAS GC** (`autoGc`, default on): after 32 MiB of CAS writes (or the live node
  count x 4 KiB when larger) the session collects right after persisting its cache, sparing
  nodes written since the previous collection (dependencies pulled for a pending op). GC also
  keeps the idempotency buckets the seen set will not store again; before, an explicit
  `collectGarbage()` could delete them and later bundles and caches missed them.

Measured (Node 22, private log, SQL reducer; scratch harnesses mirroring Tendriller's scale run):

| scenario | before | after |
|---|---|---|
| 4 authors interleaved, FTS5 notes, 5,000 ops: bundle (restart: 5.20 MB) | 7.59 MB (9.67 MB at 4,000) | 5.20 MB |
| 1 author, 50-key kv, 3,000 ops: bundle (restart: 0.69 MB) | 1.27 MB | 0.69 MB |
| same FTS5 run, store before an explicit GC, 1k / 3k / 5k ops | 104 / 125 / 137 MB | 72 / 54 / 62 MB (auto GC) |
| kernel, 3,000-op unfolded suffix: retained rollback states | 188 | 26 (test bound 40) |
| kernel, 3,000 folded ops, checkpoint every 64: kept checkpoints | 45 | 6 (test bound 15) |

## Large key groups (`bench/members.bench.ts`)

One administrator admits pure-PQ members (ML-KEM-768 lockboxes, ~2.46 KB each) up to each count
and removes one (a default-group rotation). Before, the rotation carried every lockbox inline and
each grant stored its box in `$keys`, so rotations passed `MAX_CONTROL_OP_BYTES` above ~105
members and `$keys` hit the 4 MiB topic-state limit (`limit:max_topic_state_bytes`) before 1,000
members. Now rotations name a CAS lockbox set and grants a CAS grant node (CRDT contract,
"Control-op size and CAS lockboxes"). Node 22, load average ~14 throughout (times noisy):

| members | admit op (before → after) | removal op (before → after) | removal ms (before → after) | rotation CAS | `$keys` JSON after |
|---|---|---|---|---|---|
| 100 | 5,417 → 3,098 B | 246,764 → 640 B | 341 → 761 | 261 KB | 28 KB |
| 250 | 7,815 → 3,098 B | 616,064 (over bound) → 640 B | 909 → 2,084 | 672 KB | 93 KB |
| 500 | 10,213 → 3,098 B | 1,231,565 (over bound, rejected) → 640 B | 1,641 → 3,721 | 1.30 MB | 244 KB |
| 1,000 | admission rejected before 1,000 → 3,098 B | n/a → 640 B | n/a → 14,822 | 2.54 MB | 620 KB |

The admit op no longer grows with the number of retained epochs (one grant node per admission).
Mean admitMember time grew with N in both runs (8/24/58 ms before at 100/250/500; 21/47/77/158 ms
after at 100/250/500/1,000).

## Kernel lifetime

`TopicKernel.dispose()` releases the kernel's QuickJS runtimes, snapshots, logs and caches; it is
idempotent, keeps the committed revision and topics readable, and makes later
`materialize`/`query`/`describe` calls throw `SANDBOX_DISPOSED`. Hosts that build a kernel per
request (blind control replay) should dispose it when done. Sandboxes given a precompiled
`wasmModule` share one QuickJS WASM instance per module instead of instantiating one (16 MiB initial
heap) per kernel; isolation is unchanged because every call still runs in a fresh context.
`ApplicationSession` disposes swapped-out, ephemeral and closed kernels itself.

## Baseline vs sync v3 (2026-11-28, loaded 16-core machine, wall times noisy)

| N=400 | KV baseline | KV v3 | SQL baseline | SQL v3 |
|---|---|---|---|---|
| submit ms/op | 22 | 3.5–6 | 26 | 4.6–5.4 |
| cold sync | 4.8 s, 18.7 MB | 0.6 s, 154 KB | 9.0 s, 27.5 MB | 1.1 s, 154 KB |
| live op A→B | 90 ms, 90 KB | 7–25 ms, 0.5 KB | 254 ms, 113 KB | 17 ms, 0.5 KB |
| reconnect, nothing new | 7.8 s, 41.6 MB | 12–48 ms, 4.9 KB | 18.6 s, 60 MB | 29 ms, 4.9 KB |

Submit cost no longer grows with N (N=2000: ~6 ms/op flat). The largest remaining per-op cost is
the fresh QuickJS context and module evaluation per reducer call (~1 ms).

## Content transfer (lazy blob pipe)

- **Raw bytes end to end.** An encrypted chunk is stored and sent as
  `[format u8][epoch u64][nonce 12][AES-GCM ciphertext+tag]` (plaintext + 37 bytes); the binary
  wire codec carries it as a CBOR byte string. Public blob leaves are sent as their CAS bytes.
- **Streamed range requests.** `chunks-request` / `blob-chunks-request` name `start` + `count`
  (≤ 16) and are answered by one `chunk-response` / `blob-chunk-response` per chunk, in order, each
  sent only after the previous one was handed to the transport (per-request backpressure).
  `blob-info-response` also carries the blob DAG's interior nodes, so every leaf is verified by its
  own hash as it arrives. Up to 16 requests per peer each way; a busy peer answers `CONTENT_BUSY`.
  Content has its own ordered lane into the peer wire, so pipelining never overflows its queue.
- **Windowed multi-peer pull** (`content-pull.ts`): up to 4 MiB in flight ahead of the consumer,
  8-chunk batches spread over all attached sources; a chunk a source lacks or mis-delivers is
  retried on the next one. Streaming reads slow-start (window 1, doubling per chunk taken) so a
  reader that stops early fetches about what it read; retention and public blobs open the full
  window. Cancellation aborts every in-flight request (`cancel` frames).
- **Verify once.** A received chunk is hashed exactly once, inside `cas.putVerified` (stored with
  `cache: false`, so bulk content does not evict reducer pages from the CAS LRU). Locally stored
  chunks are not rehashed when served or read; local blob reads no longer rehash the whole blob,
  and serving a blob leaf no longer reassembles the whole blob per chunk.

`bench/content.bench.ts`, in-memory framed pair, pull on a synchronized fresh peer (loaded machine;
SHA-256 counters cover both peers in one process):

| blob | before | after | A→B wire bytes before → after |
|---|---|---|---|
| public 1 MiB, 0 / 50 ms RTT | 400 / 1190 ms | 75 / 170 ms | 1.34 MiB → 1.00 MiB |
| public 16 MiB, 0 / 50 ms RTT | 7.7 / 22.7 s | 0.70 / 0.82 s | 21.4 MiB → 16.06 MiB |
| private 1 MiB, 0 / 50 ms RTT | 1258 / 2125 ms | 50 / 293 ms | 2.67 MiB → 1.00 MiB |
| private 16 MiB, 0 / 50 ms RTT | 23.2 / 41.5 s | 0.85 / 1.76 s | 42.8 MiB → 16.07 MiB |

SHA-256 for a private 16 MiB pull fell from 128 MiB hashed to 32 MiB (one hash on the sender's
store read, one on receipt); private 16 MiB `put` fell from ~3–4.8 s to ~0.5 s. Raw results:
`bench/results/content-before.json`, `bench/results/content-after.json`.

## Shared content: one copy per host

A page that pins a large public graph many pages share (an OS image: about 10,000 nodes, 137 MB)
stores only its own nodes. Two pieces make that so:

- **The service reads through to shared content.** `LogServiceOptions.sharedContent` is a
  read-only CAS store of public nodes held for every log of a host (an operator admits whole image
  roots into it; `holdsWhole(hash)` answers from the operator's index, never by a walk).
  `getContent` serves its nodes to any log after the log's own, a declared root under a shared root
  counts as held (`#absentContent` does not walk it), and `putContent` accepts a shared root. The
  service never writes or sweeps it.
- **A writer asks before it sends** (`log-content-probe.ts`). `publishContent` walks the new part of
  its roots breadth first. When that part reaches `CONTENT_PROBE_MIN_NODES` (64) nodes, or a node
  the device does not hold, it asks once, `holdsContent(logId, hashes)`, about the interior nodes it
  read (at most `LOG_SERVICE_HOLDS_CONTENT_HASHES`, 256). The service answers from records only: a
  root the log was found to hold whole (`contentComplete`) or a shared one. What it holds joins the
  session's `hostHolds`, with everything the device holds under it, and nothing under it is sent.
  A node the device lacks past the first read gets one more probe. A smaller publication costs no
  round trip, and a host that cannot answer gets everything new, as before.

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

## Lazy builtins

Small builtins (`chronolog:crypto`, `cas`, `wasm`, `pages`, `prolly`) are part of the sandbox.
Heavy ones come from a provider and load only when needed. `chronolog:sqlite` is about 1.3 MB of
WebAssembly. `chronolog:machine` is a small bridge, but its emulator, device host and images are
content of 0.4 MB to tens of MB. A device holds them in one `BuiltinRuntime`
(`@chronolog/materializer/builtin-runtime`); one runtime can serve every session of a page's
worker.

- **One load, on demand.** `QuickJsSandbox({ builtins })` loads a provided builtin the first time
  an invocation imports it. The import latches an uncatchable interruption
  (`UnsupportedReducerRuntimeError`). The sandbox loads the builtin once (`load` is single flight
  and is tried again after a failure), takes its driver, and runs the call again from the start.
  Only the final attempt's meter, usage and result are reported, and `vm.<method>` counts the call
  once. A failed or aborted load leaves the interruption in place. A fold treats that as a fault
  of this device, never a program outcome (`DERIVATION_RUN_FAILED` for a derivation), and tries
  the call again on its next pass.
- **Same bytes for workers.** `TopicKernel` owners (`ReplicaKernels`) load through the same
  runtime. They forward the compiled module to a reducer worker host (`useSqliteWasm`), so a
  worker never downloads or compiles it again.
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
     `trust`, and never under `claims-only`. A `wasi-proc-v2` command does not load the machine or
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
counts them. The rest of this section describes the `TopicKernel` engine.

**Local storage provenance and snapshot verification.** Physical storage fast paths may reuse
locally authenticated records; they do not let a snapshot authorize computed state. Current
cold restoration independently replays retained originals before accepting a serialized cache
or foreign candidate. An opaque, process-local verified frontier can reuse computation already
established in the same execution context.

- *Own-store records on cold open.* Public ops are keyed by the op id verified at ingress, so
  reopen uses the key and a structural decode (`decodeTrusted*` in `@chronolog/protocol`: no
  canonical re-encode, no SHA-256). Encrypted envelopes are keyed by their digest. An envelope
  re-read from the store whose op id is in a persisted materialized cache, or is a pending op this
  device authored, is bound to that id by hashing its core bytes but not ML-DSA-65-verified again;
  own pending ops reuse the plaintext kept in their `local-pending` record and are not decrypted.
  Envelopes received from peers are always decrypted and fully verified.
- *Own-store records of a `LogSession`.* Entries, facts and anchor statements are written to the
  session store only after they verified, so `LogSession.open` and `syncFromStore` (sibling tabs
  over one store) check their shape and their binding to their key (an entry's body hashes to its
  id; a fact record's id is `computeFactId` of the fact, signature included), never a signature:
  a reopen makes no ML-DSA-65 verification (`log-session-robustness.test.ts`). The authority view
  folds facts it took as verified without checking them again on each refold. Whoever can write
  the store can replace its keys, cursors and facts anyway.
- *CAS preload* indexes nodes by key and decodes them on first read (hash = key).
- *IndexedDB record envelope v2* is `u8 2 | u16 keyLen | key | u32 CRC-32 | value`: key binding
  plus a corruption check, no SHA-256 or canonical CBOR per record.
- *Device open* batches its metadata reads into one `getMany` and runs the signer sign/verify
  self-test once per key per process instead of on every activation.
- *Snapshot candidates.* A fresh replica checks the seal (ML-DSA-65, domain
  `chronolog/snapshot-bundle/v6`), header/body consistency and transferred CAS bytes, then stages
  the candidate. These checks authenticate its source and bytes, not its execution. Every covered
  original fact must be available and independently replayed before the candidate can supply
  verified state. Embedded admission evidence selects eligible history; it cannot prove the
  resulting computation. Explicit provisional UI presentation uses verified code and controls
  while replay proceeds (CRDT contract §4, "Independently verified snapshots").
- *Own local cache.* The local materialized cache is a v6 bundle sealed by this device. A local
  provenance fast path may avoid repeating its seal check, but its computed state is still checked
  by replaying retained originals on reopen. This differs from in-process reuse of an already
  verified frontier; a serialized cache cannot recreate that process-local capability.

**Materialized cache** (`materialized-cache` key, `encodeMaterializedCache` in
`@chronolog/materializer`): binary header JSON (topics, execution-state roots and history digests)
plus raw 32-byte frontier and suffix op ids and positional outcome tuples. These structures retain
ordering and outcomes efficiently; decoding them does not establish a verified execution. Cold
restore checks the cache against independent replay of original facts. It is written right after
the first materialization of a replica, debounced (1.5 s) afterwards, on close, on page hide
(`visibilitychange`/`pagehide` where a document exists) and via `flushMaterializedCache()`; an
unchanged cache is not rewritten after open.

**Snapshot bundle v6** (`snapshot-codec.ts`):
`[6, logId, sealing, epoch|null, sealer, signature, header, body]`. The header is plaintext on
every log: roots, per-partition roots, covered op ids and envelope digests (32 bytes each, plus a
count and `computeIncludedSetDigest`), its computation-result descriptor and the attesting admission evidence. The body is
`[cache, casNodes, replayBase]`, AES-GCM-sealed under the epoch key on private logs. Its wire cache carries no suffix outcomes or
events: size includes reachable state (SQLite pages and persistent execution maps) plus 32 bytes per covered op (and per
covered envelope). The same bytes serve the wire `snapshot` message, the host path
(`exportMaterializedSnapshot()` / `importMaterializedSnapshot()` / `materializedSnapshot` open
option), checkpoint bootstrap, and (with its suffix) the local cache. A wire bundle does not supply
historical diagnostic outcomes or events that it omits. A locally verified folded frontier may
expose only suffix diagnostics, with `eventsFrom` recording that boundary; state-backed receipt
lookups retain their committed basis. Replaying retained history can restore earlier diagnostics
without changing the state digest, so views also track this metadata. Candidate presentation
remains explicitly provisional. Exports use the live kernel's independently computed state,
optionally with a replay derivation; a pending foreign candidate supplies no export authority.

**HTTP sync, one new op = one request.** `connectHttpSync` pushes locally created facts that the
host has not acknowledged in the first request (optimistic push), and the host replies with
its root summary; a range that differs by exactly one id is resolved from the XOR fingerprint
(`soleSurplus`) and sent in the first reply instead of being split. One new op on either side
converges in exactly one request (`http-sync-and-hosted.test.ts`).

**HTTP sync, small sets = one round trip.** A local set of at most `ROOT_ID_LIST_MAX` (512) ids
opens each pass with the ids themselves when that list fits the request byte budget: an `ids`
range at prefix `''`. Otherwise it starts with the root summary.
The host answers with every fact the client lacks (up to its reply limits, else `more`) and wants
every fact it lacks, so a host superset settles in one request and a host subset in two (the
second pushes what was wanted), with no range descent; larger sets keep the summary path
(`http-sync-root-list.test.ts`). A fresh device reconciling its retained mailbox envelopes during
snapshot recovery is one case this serves; candidate coverage cannot substitute for held envelopes.

**HTTP sync, bounded whole messages.** Requests count exact encoded CBOR bytes, including ids,
ranges, fact and CAS pairs, and their container headers, against `maxRequestBytes` (8 MiB by
default). Existing fact-byte and item-count quotas still apply. Replies use `maxResponseBytes`
(at most the existing 16 MiB decoder limit); `more` restarts fact reconciliation and `casMore`
explicitly continues requested CAS hashes omitted from a page. An unavailable CAS hash stops
being requested when the available nodes are exhausted. Oversized individual entries fail
explicitly, while unsent entries and retryable refusals stay queued. A call that exhausts
`maxRounds` is not converged and does not clear the link's unsent delivery count. Received CAS
bytes also count toward the session stage's 32 MiB flush threshold. The Layer 3 byte-budget suite
checks generated limits/refusals/loss, range pagination and a real 256-leaf 16 MiB CAS DAG in both
directions (`packages/verify/src/http-sync-byte-budget.test.ts`).

**Frontier rewinds.** A folding kernel keeps a fold checkpoint every 1024 folded ops: topic values
and complete partitioned execution roots, stored in CAS with the local outcome archive. Receipts,
scoped handles, applied effects, topic revisions, author heads, epoch counters and coverage all
rewind together. An op that sorts
before folded history, a folded op that leaves the eligible set, or a rewind below a restored
suffix rewinds to the nearest checkpoint before it and replays from there (`result.unfolded`), so a
late op at depth d replays about d + 1024 ops, not every op held. Without such a checkpoint (an
adopted snapshot frontier, or a late op before the first checkpoint) the kernel throws
`KERNEL_FRONTIER_REWIND`; a full replay requires the preceding signed operations. Execution maps
load only the persistent trie paths a guard or operation actually reads. Local archive pages retain
diagnostic outcomes and events, including each operation's original signed target; they are not
reducer inputs and are omitted from wire checkpoints. The local materialized cache is version 5
(binary format 6), and outcome pages use `chronolog-outcome-page/v2`; caches missing complete
execution roots, signed targets or valid retained-resource metadata are rejected. Local caches
also retain input resource and read-dependency roots, so warm-open garbage collection preserves
CAS data needed by later replay even when no current topic names it. These roots govern local
availability only: they grant no authority and are empty in canonical frontier-only replay output.
Their graphs remain lazy. The sealed local cache's
coverage (covered op ids and envelope digests) is not hex-decoded or rehashed on a warm open (it
is this device's own bundle), and each persist merges new ids into the previous sorted coverage
(`CoverageTracker`) instead of re-sorting every id.

Folding bounds the active replay suffix, not all warm-open work: the current implementation still
loads archived outcome metadata. Different local fold thresholds preserve the exact state and
history commitments. Replay derivations omit local archive and fold-checkpoint layout from their
output; a recipe that reuses an already materialized state may have different declared dependencies
from a fresh replay recipe, and both must evaluate to the same committed output.

### Before / after (2026-11-28, SQL reducer, private log)

These historical runs used the former snapshot/bootstrap implementation. Their first-state,
reducer-call and cold-open figures do not qualify the current independently verified bootstrap
path or permit skipping original-fact replay. The storage and lazy-loading mechanisms below
remain useful distinctions, but the measured work must be reassessed under the current contract.

The machine was shared with other agents (load average noted per run), so wall times are noisy;
the deterministic counters are the comparison to trust.

Wall times (median of 3 for reopen; before load avg ≈ 6–9, after ≈ 8):

| | N=400 before → after | N=2000 before → after | N=5000 before → after |
|---|---|---|---|
| reopen, MemoryBytesStore | 163 → 112 ms | 1399 → 305 ms | 3190 → 1001 ms |
| reopen, NativeBytesStore | 203 → 177 ms | 1022 → 667 ms | 4616 → 841 ms |
| fresh peer, first state (replay → snapshot) | 815 → 67 ms | 5183 → 73 ms | 12409 → 266 ms |
| fresh peer, full sync (replay → snapshot) | 822 → 312 ms | 5217 → 738 ms | 12475 → 1776 ms |
| fresh peer bytes A→B (replay → snapshot) | 155 → 230 KiB | 763 → 1066 KiB | 1906 → 2633 KiB |

Reopen counters per open (deterministic; identical for both stores):

| N | cbor.encode | cbor.decode bytes | sha256Sync | ed25519.verify |
|---|---|---|---|---|
| 2000 before → after | 22,202 → 89 | 14.4 MB → 2.7 MB | 6,057 → 57 | 2,000 → 0 |
| 5000 before → after | 49,202 → 90 | 20.3 MB → 6.6 MB | 15,057 → 58 | 5,000 → 0 |

In that historical N=5000 run, replay used 5,003 reducer calls; the former snapshot path used
zero before first state and checked one bundle signature, then verified all 5,000 received ops
by full sync. That first-state result is not current verified snapshot adoption. The bundle added
the reachable SQLite pages and execution-state maps to the history facts, increasing total bytes
about 38%. The recorded no-cache reopen remained full replay: ≈ 6 s at N=2000, 10–15 s at N=5000.
Raw results: `bench/results/coldopen-before.json`, `bench/results/coldopen-after.json`.

**Deferred cores (warm open).** Envelopes this device re-reads from its own store whose ops the
sealed local cache folded stay encrypted and undecoded (`FactStore.deferCovered`): the cache's
outcomes give the kernel each op's order fields (`KernelOperationInput.order`), and the kernel
awaits `KernelOperationInput.load()` (decrypt, or the `local-pending` plaintext for own ops, then
a check against the cached order fields) only when it evaluates the op: a late earlier op, a
rebuild, a settlement replay. `local-pending` records decode their op on first use and rewrapping
reads the group from the envelope header. Own-op idempotency comes from the cached operation ids.
`envelope.decrypt` counts decryptions (0 on a warm open, `warm-open.test.ts`).

Warm reopen (`coldopen.bench.ts --scenarios reopen --reps 5`, median, load ≈ 3;
`bench/results/warm-open-{before,after}.json`):

| N | 0 | 78 | 200 | 1000 |
|---|---|---|---|---|
| MemoryBytesStore before → after (ms) | 15 → 15 | 22 → 19 | 37 → 28 | 102 → 79 |
| NativeBytesStore before → after (ms) | 13 → 12 | 20 → 17 | 41 → 30 | 131 → 105 |
| cbor.decode calls before → after | 11 → 11 | 328 → 172 | 816 → 416 | 4,016 → 2,016 |

The fixture's ops are this device's own pending ops, which were never decrypted, so in Node the gain
is the skipped decodes; envelopes synced from other members also skip their WebCrypto decryption.

**Keys-only warm open.** Opening lists the store's keys (`BytesStore.keys(prefix)`: a key-range
`getAllKeys` in IndexedDB, a key-only page query in `NativeBytesStore`) and reads values only for
the sealed local cache, `fact-heads`, genesis, device and key records, retention receipts,
evidence, `local-pending` own ops and facts that arrived after the cache. CAS nodes are indexed
from their keys (`ContentAddressedStore.indexPersistedKey`) and paged in when a synchronous reader
faults (`ensureLoaded` also reads up to 512 on-disk descendants of the faulted node, so walking an
SQLite tree costs a few faults, not one per page). Public ops and envelopes whose ops the cache
folded are held from their keys (`FactStore.holdStoredPublicOp` / `holdStoredEnvelope`): the
cache gives their order fields and operation id, and `fact-heads` (written with every cache: op
id, key group and epoch per envelope digest, 70 bytes each) gives what an envelope key does not.
Their bytes are read on use: export (`exportFacts`, `exportFactsById`, now async), a replay that
evaluates them (`KernelOperationInput.load`), a decryption. A head is a function of the envelope
bytes, so `fact-heads` never goes stale; a store written before it reads its envelopes once and
writes the heads. Inspection, `operations.get`/`retry` and idempotency see held ops as stored.

**Log keys only, and fact packs.** A device whose sealed local cache is listed under `v2/<logId>/`
lists only that prefix: the CAS index is partial (`ContentAddressedStore.markPartial`), nodes are
read from the store on first use, and GC, `deleteNodes` and full exports list the CAS keys once
(`indexAll`). On private logs the envelopes of folded, settled encrypted ops move into immutable
journal fact packs of 256 ops (`chronolog-fact-pack/v1`, fold option `pack`) after each cache persist; one
version-3 `fact-packs` index (86 bytes per envelope, with tables for authors, groups and original
signed log targets) indexes them, and their `enc-env/` keys and in-memory entries go. Preserving
the signed target keeps a followed parent's operation IDs out of the child's retry namespace.
A warm open reads that record and lists unpacked facts, so the listing does not grow with packed
history. Packed ops are not
kernel inputs while the main kernel has folded them (`materialize(inputs, { folded })`): a rewind
into packed history asks for the ops it replays, which are unpacked and stored under their own keys
again until they fold again; a history policy, a provisional snapshot or a cache older than the packs
makes every op an input (`unpackAll`). Lookups, exports, reconciliation (the packed digests are a
sorted base of the private `FactIdSet`) and serving peers read packs on demand. Checkpoint, fork
and audit enumeration includes packed inputs with lazy signed-body loads. A store written
without packs compacts on its first open (its envelopes are read once). Local-pending own ops and
public ops (inputs of the control kernel) stay individual.

Pack bodies live at global `fact-pack/<sha256>` journal keys outside collectible CAS and the
per-log warm listing. The hash commits the exact tagged canonical body and is checked on read.
A strict body write precedes atomic index publication, which precedes deleting individual
envelope keys. Concurrent tabs publish a monotonic union through `BytesStore.compareAndSwap`;
equal digests must agree on all metadata, and losing writers retry against the current index.
Stores without this capability retain individual facts. A bounded retry failure also retains
them. Stale-tab GC cannot collect these authoritative journal bodies. Newly adopted sibling
indexes announce missing facts and register lazy execution inputs, including when their raw
keys have already disappeared. Warm caches check coverage for every packed operation, since
an earlier missing fact can precede an already-covered latest packed operation. Reducer input
resources remain in CAS and use the local cache's `retainedRoots` availability metadata.
This journal publication contract does not add cross-tab retention leases for those other CAS
resources; each session's collector still starts from its own retained roots.

A store without a sealed local cache (a never-opened device) skips all of this: it reads the
log's few keys and nothing else (`session.open.cold` counts it, `session.open.warm` the probe).
A demand-page fault reads ahead the faulted node's descendants and, for an SQLite page, its
siblings (the Merkle parent's links): at most 512 nodes and half the cache per fault, evicting
colder entries. While an invocation runs, the nodes it faulted in are retained (`retainReads`, up
to the cache's byte capacity), so a full-table query whose pages exceed the LRU cache still
completes; first faults are free and only re-faults of a node already loaded count against the
invocation's 256-fault bound. Attempts never share fuel, so the outcome is the same on every
replica however many restarts it took. Cold first visit,
`bench/coldmerge.bench.ts` (fresh device of the only, PQ member merging a notes page; median of 7,
`bench/results/coldmerge-*.json`): merge 226/545 ms (80/200 notes, private, memory) at 1966d8c
against 229–254/571–603 ms now across runs, and 234/543 → 231/494 ms for the public page-worker
shape (`--public --genesis`): unchanged within noise.

Warm reopen, settled profile (`coldopen.bench.ts --scenarios reopen --reps 5 --settled`: a peer
retained every op, so none is `local-pending`; median, load ≈ 3;
`bench/results/warm-open-keys-{before,after}.json`):

| N | 0 | 78 | 200 | 1000 | 5000 |
|---|---|---|---|---|---|
| MemoryBytesStore before → after (ms) | 14 → 17 | 16 → 17 | 24 → 19 | 74 → 47 | 355 → 224 |
| NativeBytesStore before → after (ms) | 11 → 12 | 18 → 14 | 27 → 18 | 88 → 49 | 489 → 195 |
| values read before → after | 36 → 13 | 508 → 17 | 1,240 → 17 | 5,242 → 17 | 25,271 → 21 |
| bytes read before → after | 288 K → 128 K | 1.5 M → 165 K | 3.3 M → 214 K | 12.2 M → 536 K | 66 M → 2.1 M |

The first read after open (a `count(*)` over the SQLite topic) takes 1–4 ms either way. With every
op still `local-pending` (the default fixture, never synced) the open also reads those records:
1,016 values / 777 K at N=1000 and 5,016 / 3.3 M at N=5000 (was 6,241 / 12.5 M and 30,268 /
67 M), 54/65 ms and 255/284 ms memory/native (was 79/95 and 361/530;
`bench/results/warm-open-keys-pending-{before,after}.json`); without `fact-heads` the first open
reads the envelopes too (10,015 values at N=5000). What still grows with N is in memory and
linear with a small constant (≈ 40 µs per op): decoding the O(N) cache and `fact-heads`, listing
and indexing O(N) keys, and building the held-fact and kernel-input maps. An O(1) open would need
the cache's outcomes and the key index to be paged as well.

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

Every `reduce`/`query`/`describe`/`onConflict`/`derive` call still runs in a fresh
`QuickJSContext` (pristine globals and module instances, see the CRDT contract). What changed is the
work done around that context:

- **No per-call JS stub.** The `ctx` argument and the run step used to be an entry-module string
  (~10 closures) compiled in every context; compiling it was the largest cost after context creation.
  `ctx` is now built from host functions plus two one-line helpers returned by the prelude eval
  (`makeCtx` freezes the members, `finish` is `JSON.stringify({ __ok: true, value })`). The entry
  module only re-exports the target export, and the reducer is called with `callFunction`, so the
  separate run eval and the env global are gone. Semantics are kept member for member (order,
  freezing, `String()` coercion, topic-object identity, `toJSON(key)`, argument positions, error
  codes); `ctx.mount()` keeps its JS body, compiled only on first use. The `ctx` tests in
  `quickjs-sandbox.test.ts` pass against both the old and the new implementation.
- **Determinism prelude (preserving `BigInt`).** Contexts use `runtime.newContext()` (preserving `BigInt`) and strip `Date`, `performance`, `Math.random`, `Intl`, `WeakRef`, and `FinalizationRegistry` in the prelude.
- **Builtin bridges on demand.** `globalThis.__chronologHost` methods for `chronolog:crypto`,
  `chronolog:cas`, `chronolog:wasm` and `chronolog:sqlite` are created only when that builtin's shim
  module is loaded (module loading finishes before any module body runs). They used to be created
  for every call, whether the builtin was enabled or not. `readTopic`/`opOutcome`/`queryTopic`/
  `queryMount` are no longer exposed on it, because `ctx` calls the host directly.

Measured in one process, old and new interleaved, minimum over 20 rounds (machine load average
16–26, so the absolute figures are inflated; the ratios are what to compare):

| per call | before | after | change |
|---|---|---|---|
| trivial KV reduce | 0.93–1.14 ms | 0.70–0.79 ms | −25 to −31% |
| SQL reduce (`chronolog:sqlite`, fresh db) | 2.2–5.2 ms | 1.9–3.5 ms | −4 to −32% (SQLite-dominated) |
| `chronolog/admission` query (std control module) | 5.0–5.6 ms | 4.8–5.5 ms | −3% (compile-dominated) |

`pnpm tsx bench/vm.bench.ts` (min-of-rounds) breaks it down. At load ~8: context creation 0.30 ms
(0.25 ms without Date), determinism prelude +0.05–0.07 ms, kv module import +0.04 ms. The
permissions module import is +2.9 ms, nearly all of it compiling the source. The end-to-end
`pnpm bench --sizes 400,2000 --reducers kv,sql` runs (before/after JSON in
`bench/results/vm-{before,after}-kv-sql.json`, A/B in `bench/results/vm-invoke-ab.json`) could not resolve a ~0.3 ms/op gain under that load: submit ms/op varied
by 2× between identical runs. Their deterministic counters (`vm.*`, `vm.newContext`) are identical
before and after.

Ideas evaluated and not done:

- **Reusing a context, or batching one op's updates into one context.** Module instances and
  globals are per context, so state left by one call (module `let`s, `globalThis`, prototype
  pollution, mutated `ctx.topic()` objects) would be visible to the next. That breaks the
  fresh-context invariant and the leakage tests, so it is not done.
- **Folding the old stub into one global script with bound dispatchers.** Measured slower: the cost
  is compiling the closures, not the number of evals.
- **Bypassing the entry module** by evaluating the target module under its canonical name. That
  would save one tiny module, but module-load error details (which can end up in rejected outcomes)
  would differ from older replicas.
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
  with `QUICKJS_RUNTIME_ID`. Expected gain: most of the 2.9 ms compile of `chronolog/admission` (and
  ~0.04 ms for small reducers), leaving deserialization, estimated at 0.2–0.4 ms for that module.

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

## Fuel tiers (single QuickJS-NG WASM engine + warm images + nested-query memoization)

> **Update:** Host-JS native jets (`native-jets.ts` / `jets.generated.ts` / `tools/build-std-jets.ts`, ~6,247 LOC / 375 KB) were removed after empirical benchmarking showed that warm QuickJS memory images (`quickjs-images.ts`, 340 LOC) combined with nested-query memoization (time-independent standard `ctx.can()`) match or beat native-jet performance on application and SQL workloads while eliminating the AST-compilation and fuel-slack bailout tier. Every JS reducer now runs in the single QuickJS-NG WASM engine (with optional `WasmSandbox` for `chronolog-wasm/v1` / `chronolog:wasm` and `sqlite-cas.wasm` for SQL). Memoizing top-level `$admission.authorize` / `authorizeLogTarget` was tried and removed: its key could not cover every input (update order decides the rejection code, `antiSpam.maxPayloadBytes` reads the payload, fuel and memory at a tight budget depend on the transaction), so warm and restarted replicas could disagree. It saved ~0.5 ms of ~1.5 ms per op at 5k-10k members (`bench/admission-memo.bench.ts`).

Historical native-jet notes below are retained as measurement context. Each `$reducers` binding has a fuel policy (CRDT contract §3):

- **native:** a standard control module (`chronolog/admission`, `groups`, `keybox`, `seals`,
  `publications`, `mounts`, `builders`) whose pinned hash has a jet runs as host JavaScript
  (`native-jets.ts`, generated by `tools/build-std-jets.ts`), with no QuickJS context, prelude,
  module evaluation or view bridge. Calls a jet cannot reproduce exactly fall back to the VM
  (`vm.native.call`, `vm.native.bail`, `vm.native.bail.<reason>`).
- **trusted:** allowlisted QuickJS code, unmetered, with the deterministic memory and stack limits
  and a local watchdog (`unmeteredWatchdogMs`).
- **metered:** everything else, as before.

Per-binding counters: `reducer.<metered|unmetered>.<module8>:<export>.{calls,fuel,ms}`.

Before / after (2026-11-29, load 1.5–1.9, memory store; `--fuel trusted` makes the std control
bindings unmetered, so they run as jets; the default genesis is unchanged):

| bench | default (QuickJS) | `--fuel trusted` (jets) |
|---|---|---|
| `admission.bench.ts --pq`, N = 30 / 120, ms per op | 8.29 / 9.28 | 2.64 / 2.29 |
| `admission.bench.ts --attested`, N = 30 / 77, ms per op | 9.86 / 7.43 | 2.69 / 2.47 |
| `coldmerge.bench.ts`, 80 / 200 notes, merge ms | 324 / 729 | 250 / 551 |
| `coldmerge.bench.ts --control` replay, N = 30 / 77 / 200, ms | 427 / 1015 / 3312 | 113 / 273 / 714 |
| `coldmerge.bench.ts --control` bundle, N = 30 / 77 / 200, ms | 82 / 144 / 230 | 35 / 67 / 122 |

Verification: `native-jets.test.ts` (generated control-op streams of every std control module,
folded in arrival-order batches through a jets-off and a jets-on kernel: identical outcomes,
rejection details, events, state roots, history digests and queries) and the full peer-session
suite under `CHRONOLOG_GENESIS_FUEL=trusted CHRONOLOG_NATIVE_JETS=shadow` (every jet call re-run
in QuickJS, any difference throws `NATIVE_JET_MISMATCH`): no mismatch.

### Optimistic native under metering

A metered invocation runs jets too. Each jet call runs against a probe meter holding the caller's
remaining fuel (nested VM calls charge it exactly; a bailout discards it) and reports sound bounds
`[L, U]` on what QuickJS would have charged: `L` is the exact host-bridge and signature charges,
nested calls' lower bounds and the module graph's phase-1 fuel (learned once per call shape from a
VM run); `U` adds the interrupt ticks the generator's static poll weights allow and the JSON
transfer meter as if every input occurrence were filled whole, twice, with escapes. `L` is charged
to the caller's meter and `U - L` accumulates as `slack`. With `C` the exact VM fuel of the metered
parts, the invocation's fuel lies in `[C + ΣL, C + ΣU]`: when `used + slack` fits the budget the
result is accepted (`vm.native.accept`); a charge that empties the meter is a certain exhaustion
(invocations are atomic and exhaustion uncatchable, `vm.native.exhaust`); otherwise the whole
invocation re-runs in the VM (`vm.native.fallback`). Bounds only decide which path runs, never an
outcome, so they may differ between replicas. Shadow mode asserts QuickJS's fuel lies in `[L, U]`
for every jet call (`NATIVE_JET_BOUNDS`); the full peer-session and materializer suites pass under
`CHRONOLOG_NATIVE_JETS=shadow` with the default (metered) genesis.

Default (metered) genesis after this change, same machine at load 2.7–3.1 (compare the table
above): `admission --pq` N = 30 / 120 3.12 / 2.88 ms per op; `--attested` N = 30 / 77 3.09 / 2.54;
coldmerge 80 / 200 notes 279 / 633 ms; control replay N = 30 / 77 / 200 146 / 416 / 959 ms,
bundle 56 / 97 / 150 ms.

## Cold merge of an admitted private page (VM path, jets off)

A never-opened member device merging a private page with 30 PQ admissions and 80 notes
(`bench/coldmerge.bench.ts --sizes 80 --members 30 --as-member [--rotate]`,
`CHRONOLOG_NATIVE_JETS=off`, memory store, median of 3, load ≈ 6). `--rotate` adds a key rotation
after every admission, so every epoch boxes every member, as on a page whose devices joined one by
one.

| Case | Merge before | Merge after | `vm.reduce` | `vm.bridge.view` |
|---|---|---|---|---|
| 30 admissions + 80 notes | 2394 ms | 561 ms | 200 → 140 | 2051 → 1058 |
| + rotation per admission | 3482 ms | 1617 ms | 260 → 170 | 17,393 → 6745 |

Two causes, both fixed:

- **Control evaluations were replayed by the SQLite kernel.** A replica folds the public control
  history in its control kernel first and, once `$reducers` asks for `chronolog:sqlite`, rebuilds
  its main kernel with SQLite. The shared public-evaluation key included the SQLite builtin id, so
  the rebuilt kernel shared nothing and re-ran every admission, rotation and grant. The id is now
  part of the key only when some control binding (or the op itself, by rebinding `$reducers`)
  could load SQLite (`controlMayUseSqlite`: every `$*` binding and every standard module it imports
  through the import map is a SQLite-free standard module).
- **One host call per key of each lockbox.** Lockboxes and member records live in bucketed maps
  too large to inline, so each box (suite, encapsulated key, ciphertext) was answered key by key.
  A record small enough to inline now fills on its first key read.

Each VM invocation (authorize, reduce, and every nested `ctx.query` such as `$keys` asking
`$admission` for members) restores one phase-1 image, so `vm.image.restore` tracks invocations,
not reduces. The hashed bytes (`sha256Sync.bytes`) are operation ids of large PQ rotation and
grant ops (computed at ingest and again at signature verification), CAS node ids and the Merkle
digests of new containers; no bucket is re-hashed whole per op.


## Incremental writes (per-write cost)

An interactive write (`command` → materialized) re-ran whole-history host work on every pass:
the admission refs of every op, the fact store's kernel-input map, a full canonical sort of every
eligible input, and the pending-rewrap check of every own pending op. Now:

- `admissionOpRef` is memoized per (immutable) kernel input.
- `FactStore.kernelInputs()` is maintained incrementally: every change that can alter an op's
  input touches its op id and the next call recomputes only touched ops (immutable snapshots).
- The kernel keeps a running canonical order (`sorted-inputs.ts`): new ops are inserted by binary
  search when every previous op is still eligible, otherwise it sorts in full. Both give exactly
  the full sort (randomized differential tests, kernel and session level).
- An own pending op found current against a `$keys`/`$reducers` state is not re-examined until
  either changes; `FactStore.lookup` finds envelopes by op id through an index, not a scan.

`bench/coldopen.bench.ts --scenarios write` (30 writes after a warm open, memory store, median;
before ran at load ≈ 7–12, after at ≈ 3–5):

| N | before | after | before (`--settled`) | after (`--settled`) |
|---|---|---|---|---|
| 1,000 | 19.6 ms | 8.8 ms | 9.8 ms | 6.1 ms |
| 5,000 | 38.8 ms | 11.8 ms | 31.4 ms | 10.5 ms |

The debounced local-cache persist still re-encodes the cache. Folding bounds active reducer
replay, while persisted coverage, retained-resource roots and audit metadata can grow with history.

## Authority jet: measured and deleted

The Rust authority jet (`authority-jet.wasm`, `WasmAuthorityJet`) was measured against the incremental path
(`IncrementalDatalogViews.syncBaseFactsSync`), the engine the page-log authority fold runs, before deciding
whether to register it in the kernel `JetRegistry`. It was deleted, together with its loader, the `CDLG`
compiler, `tools/build-authority-jet.mjs` and the `rust/authority-jet` crate. This is the measurement.

Setup: Node 24, shared 16-core machine under load, with medians over repeated runs. The workloads were the
attested and open admission presets, at 1k, 5k and 10k members. Answers were equal in every case. The
"new member" column is the cost of one more admit: one incremental sync, against a full jet evaluation
(the jet has no incremental mode).

| Preset, members | cold incremental | cold reference | cold jet | new member, incremental | new member, jet | revoke, incremental |
|---|---|---|---|---|---|---|
| attested 1k | 1777 ms | 1990 ms | 2837 ms | 5.5 ms | 2124 ms | 8.3 ms |
| attested 5k | 8901 ms | 8601 ms | 11933 ms | 26.6 ms | 11174 ms | 39.4 ms |
| attested 10k | 21108 ms | 16745 ms | 19932 ms | 48.5 ms | 13825 ms | 58.0 ms |
| open 1k | 473 ms | 437 ms | 354 ms | 1.2 ms | 319 ms | 2.0 ms |
| open 5k | 2052 ms | 2228 ms | 2585 ms | 9.8 ms | 3049 ms | 12.1 ms |
| open 10k | 4684 ms | 4587 ms | 5989 ms | 16.5 ms | 5932 ms | 29.0 ms |

A cold fold of 2,000 attested facts applied one at a time takes 13.2 s incrementally. The jet took
27.2 s for its first 200 facts.

The decision rule was: delete the jet if it never wins, and dispatch it only on cold evaluation if it
wins only there.

- **Incremental.** The jet never wins: a new member costs 266 to 420 times more through it.
- **Cold.** It wins once, on open at 1k, by 119 ms. Elsewhere it loses to the incremental path or to the
  reference interpreter.
- **Rotations** are incremental deltas under the authority model (`docs/AUTHORITY_MODEL.md` §10), so a
  full re-evaluation is the wrong shape for them too.

The measurement also shows that the incremental per-write cost grows with members, from 5.5 ms to 48.5 ms
between 1k and 10k (attested). This is not jet-related. `config("authority_time")` changes on every fact,
so every attestation's freshness is re-derived, and `LogAuthorityView.grants()` rebuilds a
members × capabilities table on every authority change. The authority model removes both, and asserts
equal per-write deltas at 1k and 10k (`docs/AUTHORITY_MODEL.md` §10).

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

`pnpm bench:check` now runs `tools/check-bench-regression.ts` and then `vitest run --config vitest.bench.config.ts`. The second command runs `bench/checks/*.check.ts`. Their ceilings are in `bench/checks/budgets.ts`. A counter above its ceiling fails the check.

- **Signature trace.** `vitest.bench.config.ts` instruments `@chronolog/protocol/primitives` for these runs only; the source is unchanged. Both signing paths and every verification request are reported to `bench/checks/sig-trace.ts`, which attributes each to a call site and an actor (service or member). It reports arithmetic verifications, memo hits, the verifications a deployment does (one per actor and signature) and same-actor repeats. The `perfCounters()` key `mldsa65.sign` counts only `signMLDSA65` with a key handle. It misses `signMLDSA65Sync`, which signs every fact, anchor, signal frame and signed request. Use the trace for sign counts.
- **`op-costs.check.ts`.** Per operation, it counts signatures, signed bytes, verifications, service requests, HTTP-wire bytes, pushed bytes, link frames and bytes, device and service store writes and reads, SHA-256 bytes and QuickJS calls. It runs on a three-member page with a public and a private domain. The operations are: author a public or private fact, upload it, receive it through the service, a presence update, a signal frame, an admission at 5 and at 50 members, and receiving a fact over a peer link, with and without the receiver's pulls. Set `BENCH_TABLES=1` for call-site tables and `BENCH_JSON=<file>` for the numbers.
- **`server-load.check.ts`.** This ports Track R's `log-server-load.test.ts` from branch `mailbox-rendezvous` to main, where it runs unchanged. It measures 2, 6 and 12 members (`BENCH_LOAD_SIZES`; add 30 for a large page) with the peer mesh on and one pushed stream per member. Each phase runs five simulated minutes (`BENCH_LOAD_MINUTES`). The idle phase has no writes, and starts once the setup window has closed: the owner's closing statement, due `slackMs` (600 s) after the setup facts, and each member's one sync after it. That window's cost is reported apart as `setup` (requests per member, service store reads and writes), not gated. Above nine members the mesh counts as formed once every member is reached, since some wanted ring pairs never link. The active phase has one write a minute and one signal per member a minute. Per member-minute it reports requests, wire bytes, pushes, service store reads and writes, link frames and bytes, held sockets and held plain calls. It also reports mesh connection time and link count, the simulated time until a write is visible everywhere, and Track R's Cloudflare cost model.
- **`no-finality-wait.check.ts`.** The settlement policy names one signer key that nobody holds, so the log never becomes final. These flows must finish within a time bound with zero `whenFinal` calls: author to own view, upload, receipt over a link, receipt through the service, a private write reaching a key holder, presence, the operation handle, and reopen. Flows that still wait are listed in `KNOWN_FINALITY_WAITS`. The check fails when a new flow starts waiting and when a listed flow stops waiting.
- **`page-log.check.ts`** (added 2026-12-14, see "Cold boot: checked shortcuts" below). A reader's new device opens a page whose owner published a checkpoint after 24 or 48 facts, with 6 final facts after it. Gated: on a cold join, reducer calls per fact after the checkpoint (1), fact and signature verifications and service requests, the same at both sizes; the cold read's wall time to its first answer (a coarse ceiling); on a warm open of the unchanged log, reducer calls, verifications and requests (all 0) and the reopen time (a coarse ceiling). CI runs `pnpm bench:check` in its own job (`Performance budgets`), each of its two commands as a step that runs even if the other failed.
- `tools/check-bench-regression.ts`'s key-delivery check had failed on main since key delivery started waiting for final authority; it then waited for final authority before the counted delivery. Keys are now sealed on provisional admissions, so the check no longer waits: the next sync delivers them (6 requests at 1,000 members and 4 at 100, against 10 and 10 with the wait; 3 lockbox uploads either way). `bench/pagelog.bench.ts` failed with "no checkpoint installed" because checkpoints are published only from the final prefix. Its log now uses the host notary with a 120 s window, and the writer waits for finality before the cold readers start. Shorter windows were too short. A 256-write batch takes more than 30 s under load, so the oldest writes were uploaded after an anchor past their time and refused as late: with 5,000 facts the reader stopped at 4,096 with a 1 s window and at 4,579 with a 30 s window.
- The `logSessionBatchedCatchup` check, after the key-delivery check, was stale in two ways. It authored commands with fixed 2023 times, so after the first sync's anchors the second batch was refused as late and every session folded only 15 of the 30 entries. And it expected a boot to fold nothing, but a boot now pulls every domain. The check now authors at current times, expects the boot to fold each entry once, and caps the next sync at N reducer calls (finding 5).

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
4a. **When no link can open, every pair ping-ponged rendezvous hellos through the relay.** Fixed (found by Tendriller's mesh bench with `--no-links`). An answer to a hello is itself a dial, and its hello is answered in turn. `LogPeerMesh#heardDial` (`log-peer-mesh.ts`) answered every hello without checking `#holds`, so a pair whose links always fail exchanged hellos as fast as the relay carried them. In-process, 3 members on an unlinkable page sent 1,200–1,300 rendezvous signals in 20 s, about 1,300 per member-minute. In the browser bench, 6 members with `RTCPeerConnection` removed made 260 signed `sendSignal` POSTs per member-minute while idle; the page object was awake 100 % of the time (an estimated $35.50 per idle page-month, against $0.05 with links); and a write took 7.8 s to reach the others. A peer held after a failure is now answered once per hold window. The first answer stays immediate, since both ends must dial, and the redial backoff bounds the rest: 54 signals in 20 s. Test: `log-peer-mesh-unlinkable.test.ts` (new fixture option `meshPage(n, { unlinkable })`). Mutation `peers-held-peer-answered-every-hello` was killed when applied by hand. The `peers` group cannot run as a whole on this branch, because `peers-private-to-non-reader`'s find string now occurs twice in `log-peer-facts.ts`. Proposal on top: a page that has no WebRTC at all should neither send nor answer hellos (Tendriller's tab knows whether it has `RTCPeerConnection`).
4b. **A device never kept its own fold across a reopen.** Fixed on `perf-fold`. In Tendriller's bench a fresh device opened a 2,000-operation notes page, then reopened it. The reopen ran `worker:log-open` for 24.8 s, against 2.8 s to ready on the cold visit. It made 2,000 reducer calls with 1,999 QuickJS image restores, 6,020 ML-DSA verifications (3 per fact, all inside the fold) and hashed 202 MB, against 18 verifications cold. The only fold base a store persisted was an installed published checkpoint (`cb` keys), and `#settledEngines` is in memory only. A page has no fresh published checkpoint when its owner has not published one yet or nothing is final, so every reopen folded again from the genesis. Combined with the tab's 30 s worker boot timeout and Tendriller's retry on `BOOT_TIMEOUT`, a reopen past 30 s looped forever (8 boots in 300 s on the candidate build). Now each rebuild of a domain captures its settled engine and, when it holds provisional facts, its live engine (state, outcomes, effects). The capture is written about 1 s later, or on `flush()`/close, under `fs/<domain>` (`log-session-fold-snapshot.ts`). The record carries a digest of exactly what went into the fold: the ordered fact ids, how many were final, the authority facts dated up to the last of them, the latest withdrawals and the published base. A capture made under an authority that has since changed is not written. On reopen the first fold of the domain restores the kept engines when the facts held begin with exactly those facts, then folds only the facts after them. Any other difference (a missing or earlier fact, an authority fact inside the range, a newly final fact under a live fold, a damaged state) discards the record, and the domain folds from the start as before. Since the live fold goes on from itself (finding 5), a write saves the fold too, so a reopen after authored writes folds nothing either. In process, a 2,000-fact counter page reopens in 474 to 735 ms with 0 reducer calls, against 2,600 ms and 2,000 calls when folded again. `log-fold-snapshot.test.ts` checks that state, outcomes, effects and history equal a refold of the same store. Four `peers-fold-snapshot-*` mutations cover the digest check, the state check, the restore and the minimum (first set to 32 facts, which left every page shorter than that refolding on each warm reload; now 1). Tendriller's side, a boot deadline that the Worker's heartbeat extends, is on Tendriller `boot-liveness`.
5. **A sync that brings nothing new folds every provisional fact again.** Fixed on `perf-batch5`. `#pullDomain` (`log-session.ts`) called `#rebuildDomainEngine` after every pull, and `#rebuildDomainEngineNow` kept only the settled prefix (`#settledEngines`). It folded the whole provisional suffix again from a clone, one reducer call per fact, on every change notice, timer sync and reconnect. On a Tendriller page with the host's debounced notary, everything written in the last 5 minutes (the slack) is provisional, and while a page is being seeded that is the whole history. Tendriller's large-page bench measured 711.6 ms per write on N2. Now the session keeps its live fold per domain (`#liveFolds`): the engine, the facts it folded in authored order, the authority it folded them under, and a copy of the engine every 64 facts (the last 8 copies). A fact authored after the fold's tip folds onto it directly (`#appendLive`), the way a rebuild would fold it there: authority and bindings as of its author time, not the latest. A rebuild goes on from the furthest engine that folded exactly the start of what is now held (`#resumeLive`): the live engine itself when all of it stands, else the kept copy before the first fact that changed. A fact can change by an insertion, a refusal or an authority fact added at or before it. A change in the latest withdrawals, an authority checker, a derivation overturn or an exclusion keeps nothing. A fact folded live stays folded when it turns final: no program sees `settled`, so the settled engine only takes the final facts once each. The fold snapshot (finding 4b) is now saved from the kept live fold and the settled engine at save time, never while a fold is part way. In process (counter page, slack 300 s, nothing final, a sync every 10 writes): on a 2,000-fact page a write costs 4.1 ms median and 1 reducer call, and a sync 19 ms. On a 10-fact page those are 4.6 ms, 1 call and 13 ms. Before, the 2,000-fact page took 1,653 ms per sync, about 204 reducer calls per write. `log-live-fold.test.ts` checks that the incremental, refolded and restored folds are the same (state, outcomes, effects, history), provisional and final. It covers an out-of-order fact authored here and one arriving from another member (folded again from a kept copy at most 64 facts back), a role change dated inside the fold, and a topic first bound after a write behind its binding. Six `peers-live-fold-*` mutations cover the direct write, the resume, the kept copies, the prefix, authority and binding checks. `operations-authored-write-folded-on-top` now targets the order check in `#appendLive`.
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
the nearest named frame (tendriller-perf `scripts/bench/profile-breakdown.mjs`).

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

### Browser (Tendriller, Chromium)

Queued (the owner runs measurements): tendriller-perf `scripts/bench/run.mjs --scenarios large
--large-gap 300 --cpu-profile` against a Tendriller built on this branch, then
`scripts/bench/profile-breakdown.mjs` on the profiles, per thread (page, session worker).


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
two forgeries (`mldsa65.verify` 2). Without workers, it checks every signature once. Mutations are
in `tools/mutations/hosts.json`.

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

- **A public checkpoint carries its working set.** `exportCheckpoint` puts the modules, imports and
  configuration the domain's bindings name at the cut (and every node they link) that the
  publishing device holds first in the bundle, within the 2 MiB payload allowance; a derivation
  descriptor the configuration names rides alone, without the program, image or packages it links,
  which a trusting reader never runs (an executing one fetches them when it runs the step); the state's
  pages fill what is left. Only public content goes in. *Trusted:* nothing new. The nodes are listed in the header, so the claimed state
  root covers them, and `installCheckpoints` stores each with `putManyVerified` (hash checked) after
  checking the claim, the claimer's role and the authority's final prefix. A node that does not
  hash to its name refuses the whole checkpoint (`CAS_NODE_HASH_MISMATCH`), and the domain replays.
- **Bindings wait for the checked checkpoint.** On a boot that offers an empty public domain a
  checkpoint bundle, `bootFromHost` binds none of that domain's topics during the authority pull,
  and the builtin hints do not read its programs. It binds them once the checkpoint is installed or
  refused, so a cold device no longer fetches a program from the service that the bundle carries.
  A refused bundle changes nothing: the bindings then fetch what they lack, as before.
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
  (`getTransferBody`), where it used to be read again through `getRaw`; shared image content is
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
`wasi-proc-v3` quantum continuations and the `guests-public-watch-denied` mutation (other work,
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

Inside one batch the kernel can run up to four adjacent, single-command facts
on distinct, already bound topics concurrently. Module bindings without a
derivation host opt in automatically. Native DomainPrograms can opt in with
`parallel: true` only when pure and reentrant. Worker availability determines
whether overlapping promises also use multiple cores. Derivation hosts keep
evidence during execution, so they stay ordered. An upgrade, import, assumption,
dynamic topic, repeated target or multi-part transaction ends the window.

Every candidate sees the same immutable prefix. Topic reads, including values
copied for serialization, and access to history heads invalidate a candidate
when an earlier accepted change affects its view. The kernel repeats that
candidate against the committed prefix. Only the canonical result consumes
statement fuel and contributes outcomes. A host interruption commits just the
preceding prefix. A single process-tree topic remains one write target.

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

A domain keeps topic values in insertion order. Snapshots share the key index and
64-slot pages. Updating a captured page copies its slots once, retaining the
other values by reference. A pinned query obtains private copies on access.
A worker sends changed values to its client and reuses the captured client
mirror for a read view only when the complete state root matches. A past view
or a race gets its own values. The last write alone cannot identify a value
after a replay with different preceding operations.

The domain commitment is the root of an order-keyed Prolly tree with domain
`chronolog/domain-state/v1`. Its keys are kernel CBOR pairs of kind and name.
Values are SHA-256 digests of kernel CBOR. A topic commits the tuple of binding
(or empty string), digest of state (or null) and last accepted write (or null). An author
commits the last operation ID and effective time. An imported fact ID commits
true. A transaction marks dirty keys only on commit. Restore constructs the
same tree from scratch. This changes domain roots and requires a coordinated
upgrade across readers and writers. The tree reuses unchanged chunks, though
its in-memory index can still copy arrays of pointers.

Device fold snapshots use `chronolog/fold-snapshot/v2`. A manifest under
`ls/<log>/fs/<domain>` references content-addressed topic values and groups
of up to 64 outcomes under `fold-pages/<log>/<domain>/`. The store writes
pages before replacing the manifest and retires superseded pages afterwards.
A pre-publication crash can leave unreferenced pages. Startup checks the fold
inputs before loading a part. Missing or damaged pages found during restore force
replay. A bad page discovered later fails its demand read before any transition
can commit. Published checkpoint bundles materialize the full cut.

Use `residentTopics: []` when an application uses `query` and `readView().query`.
The worker sends topic names and heads, and only the topic values explicitly
listed for synchronous access. Omission requests a complete synchronous
mirror. Synchronous raw reads outside the list can throw `TOPIC_NOT_RESIDENT`.
Outcome history is restored in batches even on a query-only device. A cold
topic retains its content digest so root computation, view creation and a
later save can all skip reading its body. A reducer worker requests a cold
value on access through the invocation's own host read channel. Concurrent
accesses to the same page share one checked read. Retiring a page that a
pinned cut still references first brings that page into memory.

A binding can reserve one level of children by setting `config.instanceCommands`
to a list of creation commands. The first accepted command binds that child
in the same atomic fact. Existing binding and domain reservations take
precedence. Ordinary write permissions apply to the child. These topic
boundaries do not change the domain's encryption policy.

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
