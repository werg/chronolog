# Post-quantum signing at scale

Chronolog signs every fact, every relayed frame and every anchor statement with ML-DSA-65
([post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md)). A signature is 3,309 bytes and a
public key 1,952 bytes. This page measures what that costs, says where the signatures are made, and
describes what keeps pages of tens of members cheap: one fast module, no check made twice, link
keys, key ids, presence hash chains and batch-signed facts.

Rules:

- Anything stored, or relayed to a third party who must check its author later, keeps a
  transferable ML-DSA-65 signature (directly or through a signed batch root).
- Nothing falls back to a classical signature. Symmetric primitives (SHA-256, HMAC-SHA256,
  AES-256-GCM) are used only where their keys come from ML-KEM-768 exchanges that ML-DSA-65
  signatures authenticate; Grover's algorithm leaves them at 128-bit strength.

## Cost per operation

Machine: Intel i7-1360P (4 P-cores, 8 E-cores, 16 threads), shared and busy (load average 33–48
over 16 threads during every run; benchmarks ran under `nice -n 5`). Each runtime ran twice: 7
rounds of at least 1.5 s, then 15 rounds of at least 0.6 s. `bench/mldsa.bench.ts` (Node) and
`bench/mldsa-browser.mjs` (real browsers through Playwright) produce them; the JSON is in
`bench/results/mldsa-*`.

Milliseconds per operation: the range of the two runs' medians, then the fastest round of either
in parentheses (the least-contended estimate). One figure means one run. noble
(`@noble/post-quantum`) is the test reference for ML-DSA and what Chronolog runs for ML-KEM-768.

| Runtime | Operation | noble | WASM (Chronolog's) | Native |
| --- | --- | --- | --- | --- |
| Node 24.22 | sign | 63–125 (35) | 5.1 (4.7)¹ | `node:crypto` 3.2–13 (2.3) |
| | verify | 7.9–25 (4.9) | key held 0.87–1.4 (0.78); key per call 1.4–1.6 (1.35) | `node:crypto` 0.72–0.78 (0.47) |
| Chrome 158 | sign | 46–54 (21) | 1.8–11 (1.5) | WebCrypto 1.3 (0.65) |
| | verify | 8.5–14 (6.9) | 0.79–3.2 (0.73) | WebCrypto 0.22–0.28 (0.18) |
| Chrome 133 | sign / verify | 35 (21) / 15 (10) | 1.8 (1.7) / 1.2 (0.75) | none |
| Firefox 159 | sign / verify | 35–41 (22) / 7.4–16 (7.1) | 3.8–15 (2.6) / 0.77–2.0 (0.73) | none |
| WebKit 27.2 | sign / verify | 28–206 (23) / 5.2–6.9 (4.7) | 3.2–19 (2.2) / 0.66–0.73 (0.52) | none |
| Node 24.22 | memo hit | | 0.04–0.09 (0.03) | |
| Node 24.22 | SHA-256 512 B / HMAC-SHA256 1 KiB / AES-256-GCM 1 KiB | | | 0.005 / 0.010 / 0.018–0.035 |
| Node 24.22 | ML-KEM-768 keygen / encaps / decaps | 1.2–2.0 / 1.7–2.1 / 2.3–2.8 | | |

¹ The second Node run's WASM sign median (44 ms) coincided with a load spike (its best round was
4.7 ms); the first run's is shown. Signing time varies per signature by design (rejection sampling,
about 5 iterations on average), so short rounds scatter more than verification.

Run-to-run medians differ by up to 3× on this machine; the best round is the better estimate of the
intrinsic cost and the ratios between implementations are stable. A mid-range laptop CPU is roughly
1.5–2× slower per core than this one's performance cores.

- **A memo hit costs about 30–60 µs**: it hashes the 1,952-byte key and 3,309-byte signature in
  JavaScript to form the memo key.
- **Symmetric primitives are three orders of magnitude cheaper**: HMAC-SHA256 of a 1 KiB frame takes
  about 10 µs and AES-256-GCM about 20 µs; an ML-KEM-768 encapsulation or decapsulation takes about
  2 ms.
- **Native ML-DSA is no acceptance path.** `node:crypto` has it from Node 24.7 and WebCrypto in
  Chrome 158, but not in Chrome 133, Firefox 159 or WebKit 27.2, and WebCrypto is asynchronous, so it
  cannot serve reducers and the fold. Implementations can differ on malformed inputs, and a second
  one that decides what is accepted is a consensus risk for a gain of about 1.5×.

## One ML-DSA-65 implementation

- `rust/mldsa-wasm`: RustCrypto `ml-dsa` 0.1.2 behind a synchronous, zero-import ABI (streamed
  message, external µ, a fixed number of places for expanded signing keys and for verifying keys with
  their matrix Â, signing keys zeroized when dropped). It has no allocator, and its 9 MiB of memory
  are there from the start: a device that is short of memory cannot load it, and never fails in the
  middle of a check. `tools/build-mldsa-wasm.mjs` builds it with the
  pinned toolchain (byte-identical on rebuild), records source and artifact hashes in
  `packages/protocol/wasm/mldsa65.manifest.json` and embeds the bytes in `mldsa65-wasm.ts`;
  `mldsa65-artifact.test.ts` runs its `--check`.
- `packages/protocol/src/mldsa65.ts` loads it on first use. workerd compiles no wasm at run time:
  a Worker imports `@chronolog/protocol/mldsa65.wasm` statically and calls `installMLDSA65Module`
  (as `test/post-quantum-platforms/worker.ts` does; `pnpm test:pq-platforms` passes in Node,
  Chromium and workerd). A bundle for such a Worker needs the same two lines.
- Every signature goes through it: `primitives.ts` (sign, keygen, verify and the memo),
  `verifyMLDSA65Representative` (external µ), and with them the kernel codec, the reducers'
  `chronolog:crypto` and the service. Signing is hedged: 32 fresh random bytes from
  `crypto.getRandomValues` per signature.
- `mldsa65-noble.test.ts` is the permanent differential against noble: equal public keys, byte-equal
  signatures for equal randomness, 600 altered signatures, every hint-byte class, other keys,
  messages and contexts, malformed input, external µ and messages past one chunk, from a seeded
  generator. The OpenSSL differential (`mldsa65-differential.test.ts`) runs against it too.

## No check made twice

- **Duplicates before signatures.** `LogSignals` decodes a frame and drops its own echo, a replay,
  an expired frame and one for another device before checking its signature, and remembers a frame
  as seen only after the signature holds (a forged copy cannot shadow the genuine frame).
  `ingestPeerFacts`, entries from the service and `ingestPeerEnvelopes` skip the check for a fact
  already held (its id hashes the fact with its signature); `AnchorBook.add` answers `known` for a
  byte-identical copy and verifies before anything changes.
- **The own store is not verified again.** The store holds only what the device verified before
  writing it. On `LogSession.open` and `syncFromStore` the integrity check is structural: entries
  are well formed and their bodies hash to their ids, a fact record's `computeFactId` equals its
  key (a torn or misfiled record is dropped and comes back from the service or a peer), and anchor
  statements are well formed. The authority view folds the facts it took as verified without
  re-checking them on every refold. Threat model: whoever can write the store can already replace
  its keys, cursors and facts, so a signature check there protects nothing this check does not.
- **The service checks an authority fact once.** `submitAuthorityFact` (and `restoreRecords`)
  verify a fact when it arrives; the folds over the stored authority facts (after each new fact,
  for `#registersBefore` and checkpoint claims) take them bound to their storage ids, under the same
  rule, so an authority fact costs one check however long the authority history is.
- **Facts that decide the fold are checked before folding.** A device that does not read a domain
  need not fetch it; one that forwards facts verifies them first, because a peer that receives an
  invalid fact closes the link.

## Link keys

- `log-link.ts`: an ML-KEM-768 exchange inside the signed offer (encapsulation key) and answer
  (ciphertext) gives a link secret bound to a transcript of the log, both device keys, both signal
  sessions, both attempt nonces, both SDPs and the KEM messages. Per-direction, per-lane AES-256-GCM
  records (fact lane, live lane, in-band renegotiation lane, each `app:*` stream with its own
  instance key) with epoch and sequence numbers: exactly the next record on ordered lanes, a
  1,024-record window on the live lane and unordered streams, rekeying (`HKDF(key, 'rekey')`, the
  old key erased) after 2²⁴ records or 16 GiB. In a Worker the page receives only the `app` stream
  keys. No fallback: a rendezvous without its KEM part is refused (`LINK_KEM_MISSING`).
- Signals and presence a device sends to members it links directly are **link frames**
  (`[2, 'chronolog/log-signal-link/v1', session, seq, …]`, no author key, no signature): the link
  authenticates them, they are never forwarded or re-shared, and a frame some recipient needs
  through a forwarder or the relay is signed once. Facts and anchor statements keep their
  signatures. What goes through the relay is signed.
- **Security.** Link frames are not transferable evidence: a peer can't show a third party a presence
  frame as proof of what the author said. Nothing in Chronolog uses them that way; they expire within
  120 s and are never stored. The service can drop or delay, never forge.
- Tests: `log-link.test.ts` (tamper, replay, reorder, another link's key, another lane's key,
  spliced transcripts, downgrade by offerer and by answerer, rekey on both lane kinds, link frames
  never relayed, forwarded or re-shared, unsigned when every recipient is linked and signed once
  otherwise); `log-rtc.test.ts` (native WebRTC, direct and Worker, streams sealed).

## Key ids

- **Signal frames.** A signed frame's author field is the key's 32-byte id (its principal id,
  `signalKeyId`, the subject the authority lists the device under) when the sender's own authority
  lists it, else the whole key (a guest of an open log). The signature covers the frame as sent,
  id included. A receiver resolves the id in the authority it folded (`devices`, `pid:<id>`) and
  checks that the key it found hashes to the id, so a resolver is a lookup, never trusted to hash.
  An id it cannot resolve is held unverified (bounded, like an unauthorized frame) until the
  authority changes, and dropped at its expiry. The service relay resolves against the log's
  authority and refuses an id it does not list (`SIGNAL_AUTHOR_UNKNOWN`).
- **Fact lane.** Per link and direction (`LinkKeyIds`), a fact's or envelope's author and a
  statement's signer go whole the first time the link carries them and as the 32-byte id after.
  Both ends start with the two linked devices' keys (the rendezvous authenticated them). The lane
  is reliable and ordered, so both ends agree on what was carried. A message that fails to encode
  carries nothing, and both ends stop at 1,024 keys, after which keys go whole. The receiver puts
  each key back before anything reads the message, so what is checked, stored and re-shared is the
  fact as signed. An id the link never carried is a violation and closes the link.
- **Facts** as stored and as the service carries them keep the whole key: the fact id and its
  signature cover it. The service wire sends a repeated key once per message (`$B`/`$r`).
- Tests: `log-key-ids.test.ts` covers:
  - the sender's choice between id and key;
  - resolution;
  - held-then-taken and expired-while-held frames;
  - a resolver returning another key;
  - another key signing under a listed id;
  - the relay's refusal;
  - the fact lane's whole-once-then-id rule, an uncarried id, and an unsent message.

  `log-rtc-signaling.property.test.ts` runs the rendezvous adversary over id frames.

## Presence hash chains

- A signed presence frame anchors a hash chain: `[head, steps, stepMs]` before its signature,
  `head = H^steps(seed)`, `H(x) = SHA-256('chronolog/presence-chain/v1' ‖ x)`. The step is the
  refresh interval (a third of the TTL). The chain has as many steps as fit between the TTL and a
  frame's 120 s limit, at most 64: 9 at the default 30 s. The frame lives for its steps, and its
  presence alone lasts the TTL.
- A refresh that changes nothing reveals the next step as an unsigned tick (about 180 bytes) on the
  routes a signed presence frame takes. A receiver hashes it back to the newest step it holds: a lost
  tick costs nothing, an older one is stale. It then extends the session's presence to a TTL after
  the step's time. A tick is forged when it is due more than the 30 s clock skew ahead, lies past
  the chain, or does not hash back. A tick of an unknown chain is dropped.
- A tick proves liveness only. A change (state, topics, links) is signed and starts a new chain. So
  is the answer to a newcomer, who needs an anchor it can check. A link's snapshot carries each
  chain's anchor with its newest tick.
- The service relay keeps the chains whose anchors it relayed, in memory like its ring. It takes a
  tick only at a later step, due within the freshness window, that hashes back. A relay that lost
  the chain answers `SIGNAL_CHAIN_UNKNOWN`, and the sender anchors anew.
- Threat model: a tick's value is unpredictable before its owner reveals it (SHA-256 preimage
  resistance, post-quantum at 128 bits). A relay or neighbour can delay, drop or replay one, but
  cannot extend presence past what its owner revealed, plus the skew. Anyone who saw the tick can
  replay it, as with any signed frame.
- Pushed signals name sender and recipient by key id (`RelayedSignal`). An addressed frame names a
  listed recipient by key id on its way up as well (`relaySignalFrame`'s `to`, resolved by the relay
  against the authority; an unlisted recipient goes by its key).
- Tests: `log-presence-chain.test.ts` covers:
  - chain checks;
  - ticks keeping presence for four TTLs on one signature;
  - loss and reorder;
  - made-up and early steps;
  - the newcomer's anchor;
  - the snapshot;
  - the relay's checks.

## Batch-signed facts

- A fact's `signature` field holds either a plain ML-DSA-65 signature or a batch proof
  (`kernel/src/fact-batch.ts`), canonical kernel CBOR: `[1, count, index, path, rootSignature]`.
  - Leaves: `H(0x00 ‖ 'chronolog/fact/v1' ‖ payload)`. Nodes: `H(0x01 ‖ l ‖ r)`, RFC 6962 tree
    hashing.
  - The root signature covers `'chronolog/fact-batch/v1' ‖ u32be(count) ‖ root`.
  - A batch holds 2 to 1,024 facts of one author.
  - The id is `SHA-256(payload ‖ signature field)`. Every fact travels, verifies, imports and is
    re-shared alone, with no header to fetch.
- `verifySignedFact` rebuilds the root from the path and checks the root signature. Every fact of a
  batch carries the same root signature, so the process-wide verification memo answers all but the
  first fact: the memo keys on (author, root message, signature). Checkpoints and warm restores
  skip verified facts.
- **When an author batches.** `log-session-authoring.ts` (`signAuthored`) signs the writes already
  queued when the current microtasks have run: one batch per session and label. There are no
  timers and no waiting for more writes, and a lone write gets a plain signature. Writes that
  `await` one another are signed one by one. Offline queues and envelopes are not batched.
- **Proof core.** `proofs/sequence/page/core` accepts batch proofs (`fact_signature`) and states
  each distinct signature check once, so a batch's facts are one ML-DSA statement entry, under the
  domain `chronolog/fact-batch/v1`. `page-signature-rows.ts` discloses one row per root, and a
  statement may hold fewer checks than facts. The TS reference uses `verifySignedFact`. Five
  differential vectors (`page-imports.json`) cover:
  - own batches;
  - family batches;
  - imported batches;
  - a changed path;
  - a changed imported path.
- Threat model:
  - ML-DSA-65 over the root, SHA-256 for the tree, both post-quantum.
  - The count is signed, and with the index fixes the path's shape, so a fact cannot move within
    a batch or into another one.
  - Leaves and nodes are domain-separated.
  - Proof bytes are canonical, so one fact has one id.
  - A batch reveals its size and its siblings' leaf hashes to a fact's readers. That is why it
    never mixes labels: each payload's random nonce keeps those hashes from being guessed.
- N writes in one turn, uploaded, and received by a reader (`op-costs` `writeBurst{1,8,64}`) cost
  2 request signatures besides one for the facts: 3 signs and 4 verifications for any N, and 53,658,
  193,886 and 1,346,902 bytes sent and received for 1, 8 and 64 writes. A proof costs about 30 bytes
  plus 34 per tree level, on each fact's way up and down.
- Tests:
  - `fact-batch.test.ts`: RFC 6962 paths; one sign and one verification for 8 facts, each alone;
    every changed field refused; the canonical shape.
  - `log-batching.test.ts`: one turn's writes share a signature; lone and awaited writes are plain;
    a cold reader and a reopened store fold alike.
  - The page core's `a_signed_batch_is_one_signature_check_and_each_fact_holds_alone`.

## What a page signs

`bench/checks/op-costs.check.ts` holds the budget of every operation and `op-costs` prints the
current counts. `packages/peer-session/src/log-signature-census.test.ts` runs a page of N members,
each with the peer mesh on the in-memory WebRTC network and the service's pushed stream, and counts
ML-DSA-65 operations per page operation with `perfCounters()` (by protocol purpose and signal topic:
`mldsa65.sign:chronolog/fact/v1`, `signal.sign:rtc`, and CPU time `.ms`).

Per device (D = distinct signed objects reaching a device):

| Operation | Signs | Verifications per device |
| --- | --- | --- |
| A write (public fact) | 1 per turn and label (author) | 1 per member and 1 at the service |
| An anchor statement | 1 (signer) | 1 per member |
| Presence refresh | 0 (a tick) | 0 (a hash) |
| Presence change (state, topics, links), or a chain's end | 1 | 1 per member not linked to the author |
| A group signal | 0 over links, 1 when a recipient is not linked | 1 per member not linked to the author |
| A link (rendezvous) | 4 per side | 4 per side, 8 at the service |
| Cold load | 2 (boot auth, host request) | every fact after the checkpoint, every statement |
| Reopen from the device's own store | 2 | 0 |

## Hash-based signatures: not adopted

- **SLH-DSA (FIPS 205)** is stateless and rests only on hash assumptions, but its signatures are
  7.9 KB (128s) or 17 KB (128f) and signing takes hundreds of milliseconds (128s) in software: worse
  than ML-DSA-65 on every axis this page measures. It could serve a rarely used long-lived root key,
  not per-operation authentication.
- **LMS/XMSS (SP 800-208)** have ~1.5–2.5 KB signatures and fast hash-only verification, but are
  stateful: signing twice with one leaf index lets anyone forge. The only candidate is a host
  notary signing anchor statements, which signs at most once a minute per domain, so the gain is a
  few hundred microseconds per statement verified. The risk is a Durable Object restored from a
  backup, a replica, or a retried write reusing an index. NIST restricts them to settings with
  robust state management. Not worth it here.

## Reproducing

```
nice -n 5 pnpm tsx bench/mldsa.bench.ts [--json out.json]   # Node 24 for node:crypto rows
nice -n 5 node bench/mldsa-browser.mjs --chrome-channel chrome
node tools/build-mldsa-wasm.mjs [--check]                     # rebuild (or check) the pinned module
pnpm tsx bench/pqc-bytes.bench.ts
CHRONOLOG_CENSUS_SIZES=2,6,30 pnpm vitest run packages/peer-session/src/log-signature-census.test.ts
```
