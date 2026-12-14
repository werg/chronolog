# Post-quantum signing at scale

Chronolog signs every fact, every peer frame and every anchor statement with ML-DSA-65
([post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md)). A signature is 3,309 bytes and a
public key 1,952 bytes. This page measures what that costs and where the signatures are made, and
proposes changes that keep post-quantum authenticity while making pages of tens of members cheap.
Phase 1 of track P measured and designed; phase 2 implemented items 1 and 2 (see
[Implementation status](#implementation-status)). The measurements below are phase 1's, made
with the pure-JavaScript `@noble/post-quantum` that Chronolog used then.

Rules the design keeps:

- Anything stored, or relayed to a third party who must check its author later, keeps a
  transferable ML-DSA-65 signature (directly or through a signed batch root).
- Nothing falls back to a classical signature. Symmetric primitives (SHA-256, HMAC-SHA256,
  AES-256-GCM) are used only where their keys come from ML-KEM-768 exchanges that ML-DSA-65
  signatures authenticate; Grover's algorithm leaves them at 128-bit strength.
- Breaking changes are allowed and superseded code is deleted, not shimmed.

## Measurements

### Per-operation cost

Machine: Intel i7-1360P (4 P-cores, 8 E-cores, 16 threads), shared and busy (load average 33–48
over 16 threads during every run; benchmarks ran under `nice -n 5`). Each runtime ran twice: 7
rounds of at least 1.5 s, then 15 rounds of at least 0.6 s. `bench/mldsa.bench.ts` (Node) and
`bench/mldsa-browser.mjs` (real browsers through Playwright) produce them; the JSON is in
`bench/results/mldsa-*`.

Milliseconds per operation: the range of the two runs' medians, then the fastest round of either
in parentheses (the least-contended estimate). One figure means one run.

| Runtime | Operation | noble (as used) | Cached verifier (`mldsa65-verify.ts`) | WASM (RustCrypto `ml-dsa`) | Native |
| --- | --- | --- | --- | --- | --- |
| Node 24.22 | sign | 63–125 (35) | | 5.1 (4.7)¹ | `node:crypto` 3.2–13 (2.3) |
| | verify | 7.9–25 (4.9) | warm key 5.1–7.1 (2.5); new key 8.2–11 (5.0) | key held 0.87–1.4 (0.78); key per call 1.4–1.6 (1.35) | `node:crypto` 0.72–0.78 (0.47) |
| | keygen from seed | 7.9–21 (4.6) | | | `node:crypto` 0.67–3.0 (0.43) |
| Node 22.22 | sign / verify | 63 (39) / 28 (8.1) | warm 3.9 (2.5) | | none |
| Chrome 158 | sign | 46–54 (21) | | 1.8–11 (1.5) | WebCrypto 1.3 (0.65) |
| | verify | 8.5–14 (6.9) | warm 4.0–5.5 (2.4) | 0.79–3.2 (0.73) | WebCrypto 0.22–0.28 (0.18) |
| Chrome 133 | sign / verify | 35 (21) / 15 (10) | warm 16 (5.1) | 1.8 (1.7) / 1.2 (0.75) | none |
| Firefox 159 | sign / verify | 35–41 (22) / 7.4–16 (7.1) | warm 5.4–6.3 (3.2) | 3.8–15 (2.6) / 0.77–2.0 (0.73) | none |
| WebKit 27.2 | sign / verify | 28–206 (23) / 5.2–6.9 (4.7) | warm 3.1–6.3 (2.5) | 3.2–19 (2.2) / 0.66–0.73 (0.52) | none |
| Node 24.22 | memo hit | 0.04–0.09 (0.03) | | | |
| Node 24.22 | SHA-256 512 B / HMAC-SHA256 1 KiB / AES-256-GCM 1 KiB | | | | 0.005 / 0.010 / 0.018–0.035 |
| Node 24.22 | ML-KEM-768 keygen / encaps / decaps | 1.2–2.0 / 1.7–2.1 / 2.3–2.8 | | | |

¹ The second Node run's WASM sign median (44 ms) coincided with a load spike (its best round was
4.7 ms); the first run's is shown. Signing time varies per signature by design (rejection sampling,
about 5 iterations on average), so short rounds scatter more than verification.

Run-to-run medians differ by up to 3× on this machine; the best round is the better estimate of the
intrinsic cost and the ratios between implementations are stable. The cost models below use:
noble sign 30 ms, noble verify 4 ms (warm and new keys mixed); WASM sign 3 ms, verify 0.8 ms.
A mid-range laptop CPU is roughly 1.5–2× slower per core than this one's performance cores.

Findings:

- **noble is the bottleneck, not ML-DSA.** OpenSSL and BoringSSL verify 10–30× faster and sign
  10–40× faster than the noble code Chronolog runs. The RustCrypto `ml-dsa` crate (0.1.2, the
  version `proofs/sequence/core` already pins) compiled to a 110 KB `wasm32` module
  (`rust/mldsa-wasm`) verifies in 0.5–0.8 ms and signs in 1.5–5 ms (best rounds) in every
  engine, synchronously: 5–10× noble's verification and 8–15× its signing. It interoperates with
  noble in both directions (`bench/mldsa.bench.ts` checks it), and on 600 altered signatures (bit
  flips, hint bytes and counters, z coefficients past the norm bound) it accepted and refused
  exactly what noble did. A `+simd128` build is no faster (the crate has no wasm SIMD code).
- **The per-key cached verifier helps less than its comment says** on this machine: warm-key
  verification is 1.5–2× faster than noble's, not "well under half the time" under load.
- **`node:crypto` has ML-DSA-65 from Node 24.7** (OpenSSL 3.5), with the FIPS 204 context
  string, `raw-seed` private keys and `raw-public` public keys, so Chronolog's 32-byte seeds and
  1,952-byte keys import directly. Node 22 (the repository's default `node` here) has no ML-DSA.
- **WebCrypto `ML-DSA-65` exists in Chrome 158** (Chrome for Testing 158.0.8127.18, no flag): it
  verifies noble's signatures and noble verifies its. It does **not** exist in Chrome 133,
  Firefox 159 (Playwright build) or WebKit 27.2 (`NotSupportedError`). WebCrypto is asynchronous, so
  it cannot back the synchronous `verifyMLDSA65Sync` that reducers and the fold use.
- **A memo hit costs about 40–60 µs**: it hashes the 1,952-byte key and 3,309-byte signature in
  JavaScript to form the memo key.
- **Symmetric alternatives are three orders of magnitude cheaper**: HMAC-SHA256 of a 1 KiB frame
  takes about 10 µs and AES-256-GCM about 20 µs; ML-KEM-768 encapsulation or decapsulation
  about 2 ms in noble.

### Bytes

`bench/pqc-bytes.bench.ts`:

| Object | Bytes | Of which key + signature |
| --- | --- | --- |
| Signed public fact (binary) | 5,472 | 5,261 (96 %) |
| The same fact in a peer `facts` message (JSON) | 7,330 | |
| Presence frame | 5,629 | 5,261 |
| A cursor signal (`{x, y}`) | 5,423 | 5,261 |
| rtc offer frame, wire v2 (main) | 14,268 (relay request 23,009) | 5,261 + 7,808 of hex keys in the payload |
| rtc frame, wire v3 (`mailbox-rendezvous` 85353064) | 5,580 (census mean) | 5,261 |
| Private fact (envelope) | inner fact + outer signature | 2 × 5,261 |

### Signature census of a page

`packages/peer-session/src/log-signature-census.test.ts` runs a page of N members, each with the
peer mesh on the in-memory WebRTC network and the service's pushed stream, and counts ML-DSA-65
operations per page operation with `perfCounters()` (the counters now carry the protocol purpose
and the signal topic: `mldsa65.sign:chronolog/fact/v1`, `signal.sign:rtc`, and CPU time `.ms`).
Peer traffic was counted on Track R's `mailbox-rendezvous` at 85353064 (rtc wire v3), facts on
main (2207779f); both trees give the same fact counts (main signs two anchor statements after a
write where 85353064 signs one).

Counts are process-wide. **Signs** are exact. **Verifies** are distinct signatures checked in the
process; separate devices would each check every distinct signature that reaches them, so the
per-device column multiplies out. **Checks** = verifies plus memo hits: every device checks the same
signature several times (duplicates from several links, re-checks on ingest and refold).

Track R's tree (85353064), noble, this machine; signs / verifies / checks, then ML-DSA CPU ms of
the phase's wall-clock ms (`bench/results/signature-census-85353064.jsonl`):

| Phase | N = 2 | N = 6 | N = 30 |
| --- | --- | --- | --- |
| Open + mesh forms | 31 / 30 / 95, 1,973 of 2,868 | 199 / 198 / 1,570, 17,472 of 24,214 | 3,067 / 3,066 / 268,521, 157,657 of 608,581 (44 of 105 links missing after 300 s) |
| Idle minute (presence) | 13 / 13 / 27, 516 of 599 | 37 / 37 / 1,035, 2,072 of 3,907 | 180 / 180 / 32,580, 5,919 of 26,470 |
| One write | 2 / 2 / 14 | 2 / 2 / 98 | 2 / 2 / 644 |
| One group signal | 1 / 1 / 1 | 1 / 1 / 25 | 3 / 3 / 543 |
| One member rejoins (rendezvous) | 16 / 16 / 47 | 58 / 58 / 482 | 1,084 / 1,084 / 174,758 (mesh not formed) |
| Cold load of 40 facts (fresh reader, no mesh) | 3 / 53 / 83 | 3 / 61 / 123 | 3 / 113 / 371 |
| Reopen of that reader from its store | 2 / 53 / 64 | 2 / 61 / 80 | 2 / 113 / 184 |

Signed frames while the mesh forms: 16 presence + 8 rtc at 2 members; 60 + 120 at 6; **1,781
presence + 1,194 rtc at 30**, 6.6 MB of rtc frames and 10 MB of relay requests. The write's two
signatures are the fact and the owner's anchor statement; the cold load's facts include the
authority domain's (genesis, bindings, one admission per member).

Per device, the census reduces to a simple model (D = distinct signed objects reaching a device):

| Operation | Signs | Full verifications per device | Checks per device (memo) |
| --- | --- | --- | --- |
| A write (public fact) | 1 (author) | 1 per member and 1 at the service | ~5 at 6 members |
| An anchor statement | 1 (signer) | 1 per member | ~9 at 6 members (~15 on main) |
| Presence refresh (every 10 s per member, TTL 30 s) | 1 | N−1 per 10 s | up to min(N−1, 8) copies of each |
| A group signal | 1 | N−1 | ~5 at 6 members |
| A link (rendezvous, v3) | 4 per side | 4 per side, + 8 at the service | 2 |
| Presence republished on each link change | 1 per change | N−1 per change | |
| Cold load | 2 (boot auth, host request) | every fact after the checkpoint, every statement | ~2× |
| Reopen from the device's own store | 2 | **every stored fact again** | |

What the census shows:

- **Mesh formation is signing.** At 6 members, 72 % of the opening's wall time is ML-DSA
  (17.5 s of 24.2 s), almost all of it signing (rtc frames and presence republished on every link
  change). Every link costs 8 signed rtc frames of 5.6 KB, all through the relay, and every frame
  is verified by the service too.
- **Presence is the steady load**: 6 signed frames per member per minute, each verified by every
  other member, plus duplicates. At 30 members a device verifies 174 presence frames a minute.
- **Duplicates are checked before they are dropped.** `LogSignals.#receive` verifies a frame
  before it looks at its id (duplicate), recipient (`notForMe`) and expiry; `ingestPeerFacts` and
  `ingestPeerAnchors` verify before they look up known ids. On one device the memo makes the
  repeats cost 40–60 µs each instead of a full verification; in one process the memo is shared by
  every simulated device, which also hides the real per-device verification cost.
- **A reopen verifies every stored fact again** (`log-session-persistence.ts`), although the same
  store already holds the folded state it trusts. With checkpoints a device holds at most the
  tail since the last checkpoint (default 256 facts per domain) plus the authority domain, so each
  page load re-verifies up to a few hundred signatures: about 2 s with noble, 0.3 s with WASM,
  nothing if trusted.
- **Two members took 40–60 s to link** in this harness: a harness artifact (track R's diagnosis).
  The mesh loads `log-rtc.js` with a dynamic import that resolves in real time while the fake
  clock runs on; the census now imports it up front, and two members link in 1.25 s.

### Thirty members

**Correction (phase 2).** The 44 "missing" links below were a census artifact found by track R: the
census keyed member pairs in numeric order (`2|10`) where the in-memory network keys them in string
order (`10|2`), so about 35 pairs of a one-digit and a two-digit member looked missing. With pairs
keyed as the network keys them, 30 members form in about 3 s simulated; the re-measured costs are in
[Implementation status](#implementation-status). The phase 1 analysis is kept as measured:

The 30-member census reproduced what looked like track R's failure: 44 of the 105 wanted links
"never formed" within 300 simulated seconds. What the census added:

- **The presence storm dominates.** 1,781 presence frames were signed while the mesh formed (59
  per member: 30 periodic refreshes over the 300 s, the rest republished on link and join
  changes), and every frame was received about 150 times page-wide (268,521 checks of 3,066
  distinct signatures). Each copy is decoded and its signature checked (a memo hit) before it is
  dropped as a duplicate. Message handling, not ML-DSA, took most of the 608 s of wall time; ML-DSA
  itself took 158 s (141 s signing, 16.5 s verifying), and the memo hits roughly 10–25 s more.
- **On a real device**, each of the 30 would verify about 1,750 distinct presence frames and 40 rtc
  frames and sign about 100 frames during formation: ~7 s of verification and ~3 s of signing with
  noble on this machine, ~1.7 s in total with WASM. The signing cost per frame matters, but the
  number of signed frames matters as much.
- In the simulation, time is fake (`vi.useFakeTimers`, including the in-memory WebRTC network's
  delays), so CPU time does not by itself make a dial time out. To test the attribution to
  signing, track R's `log-server-load.test.ts` ran at 30 members (85353064, Node 24) with noble and
  with ML-DSA swapped for OpenSSL's (`node:crypto`, 10–15× faster; an uncommitted experiment
  switch in `primitives.ts`):

  | Signing | Links missing after 300 s (of 105) | Wall time |
  | --- | --- | --- |
  | noble | 31 | 394 s |
  | OpenSSL | 34 | 210 s |
  | OpenSSL, no `cursor` group joined (no group neighbourhoods) | 33 | 281 s |

  **Faster signing halves the bench's wall time but does not form the mesh.** The 30-member
  failure in the simulation was not signature cost; track R traced it to the harness and to
  presence flooding, which it has since cut (1bcd451a). Signature cost
  does matter on real devices (the ~10 s per device above, all in real time), and the presence storm
  multiplies it, so items 1 and 2 below are still the first to do.

## Implementation status

Phase 2 implemented items 1 and 2 on `pqc-scale`. The owner approved items 3–6 on 2026-12-14
(link keys and MACs, key ids, presence hash chains, batch-signed facts). Items 3, 5 (key ids), 4's
presence hash chain and 6 are implemented below.

### Item 1: one wasm ML-DSA-65 implementation (done)

- `rust/mldsa-wasm`: RustCrypto `ml-dsa` 0.1.2 behind a synchronous, zero-import ABI (streamed
  message, external µ, bounded caches of expanded signing keys and of verifying keys with their
  matrix Â, signing keys zeroized when dropped). `tools/build-mldsa-wasm.mjs` builds it with the
  pinned toolchain (byte-identical on rebuild), records source and artifact hashes in
  `packages/protocol/wasm/mldsa65.manifest.json` and embeds the bytes in `mldsa65-wasm.ts`;
  `mldsa65-artifact.test.ts` runs its `--check`.
- `packages/protocol/src/mldsa65.ts` loads it on first use. workerd compiles no wasm at run time:
  a Worker imports `@chronolog/protocol/mldsa65.wasm` statically and calls `installMLDSA65Module`
  (as `test/post-quantum-platforms/worker.ts` does; `pnpm test:pq-platforms` passes in Node,
  Chromium and workerd). Tendriller's Worker bundles need the same two lines.
- Every signature goes through it: `primitives.ts` (sign, keygen, verify and the memo),
  `verifyMLDSA65Representative` (external µ), and with them the kernel codec, the reducers'
  `chronolog:crypto` and the service. `mldsa65-verify.ts` and every use of noble's ML-DSA are
  deleted; `@noble/post-quantum` remains for ML-KEM-768 and as the test reference.
- `mldsa65-noble.test.ts` is the permanent differential against noble: equal public keys, byte-equal
  signatures for equal randomness, 600 altered signatures, every hint-byte class, other keys,
  messages and contexts, malformed input, external µ and messages past one chunk, from a seeded
  generator. The OpenSSL differential (`mldsa65-differential.test.ts`) passes unchanged.
- Mutations: `tools/mutations/signatures.json`, 5/5 killed.

Node 24 (`bench/results/mldsa-node24-production-wasm.json`, load ≈ 18 on 16 threads, medians):
sign 7.4 ms (noble 16.8 ms in the same run), verify 0.70 ms with the key held, 1.39 ms with the key
expanded per call (noble 4.4 ms), public key from a seed 1.7 ms, memo hit 30 µs.

### Item 2: verification economy (done, except presence flooding)

- **Duplicates before signatures.** `LogSignals` decodes a frame and drops its own echo, a replay,
  an expired frame and one for another device before checking its signature, and remembers a frame
  as seen only after the signature holds (a forged copy cannot shadow the genuine frame).
  `ingestPeerFacts`, entries from the service and `ingestPeerEnvelopes` skip the check for a fact
  already held (its id hashes the fact with its signature); `AnchorBook.add` answers `known` for a
  byte-identical copy and verifies before anything changes; double checks on one path
  (`ingestPeerAnchors`, `decryptFactFromGroup` and its callers) are gone.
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
  rule. Admitting the eighth member made 14 fact checks before, 1 now; the folds made one check
  per held fact on every authority fact, quadratic in the authority history.
- **Presence flooding** (coalesced link-change republishing, skipping neighbours a frame already
  reached, not forwarding older presence) is track R's (1bcd451a), not this branch's.
- **Memo by object id** (2.3) was not needed: the seen set, the held facts and the anchor books
  are the id checks; the digest memo stays for reducers and cross-path repeats.
- Mutations: 7 new in `tools/mutations/peers.json` (forged frame remembered, replay checked, copy
  with other signature bytes known, chain created before the check, peer statements trusted as
  stored, stored fact not bound to its key, store signatures checked again) and 3 for the service's authority folds;
  on Chronolog main 33017f98 with track R's mutations, peers 28/28, finality 11/11 and signatures
  5/5 killed.

### Item 3: link keys (done)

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
  through a forwarder or the relay is signed once as before. Facts and anchor statements keep their
  signatures. The relay path is unchanged (signed); the service relay is not authorized per
  connection, since anything relayed keeps a signature.
- `bench/checks/op-costs.check.ts`, two linked members (before → after): a presence update over the
  link 1 sign + 1 verification, 5,502 link bytes → 0 + 0, 200 bytes; a signal frame 1 + 1, 5,411
  bytes → 0 + 0, 109 bytes (new budgets `presenceUpdateViaLink`, `signalFrameViaLink`). The
  rendezvous frames still go through the relay signed: 8 per link, 5,629 → 6,012 bytes on average
  (the KEM adds 3 KB per link, one keygen + one decapsulation on the offerer, one encapsulation on
  the answerer). The relay-path `presenceUpdate` and `signalFrame` stay at 1 sign and ~2.1 KB
  signed; item 5's key ids lower them.
- Tests: `log-link.test.ts` (tamper, replay, reorder, another link's key, another lane's key,
  spliced transcripts, downgrade by offerer and by answerer, rekey on both lane kinds, link frames
  never relayed, forwarded or re-shared, unsigned when every recipient is linked and signed once
  otherwise); `log-rtc.test.ts` (native WebRTC, direct and Worker, streams sealed).
  Mutations: 9 in `tools/mutations/peers.json` (`peers-link-*`).

### Item 5: key ids (done for signal frames and the fact lane)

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
- **Not changed.** Facts as stored and as the service carries them keep the whole key: the fact id
  and its signature cover it. The service wire already sends a repeated key once per message
  (`$B`/`$r`). A fact format that names its author by id comes with item 6's fact v2.
- `bench/checks/op-costs.check.ts`, before → after:
  - Relayed `presenceUpdate`: 2,172 → 251 signed bytes.
  - Relayed `signalFrame`: 2,099 → 178 signed bytes.
  - Pushed bytes per relayed frame: 22,756 → 17,636 and 22,536 → 17,416.
  - Rendezvous frames: 6,012 → 4,091 bytes on average, now gated at 4,900.
  - `receivePublicViaPeer`: 22,879 → 12,376 link bytes.
  - `receivePublicViaPeerOnly`: 12,987 → 9,737 link bytes.

  Budgets were lowered to match.
- Tests: `log-key-ids.test.ts` covers:
  - the sender's choice between id and key;
  - resolution;
  - held-then-taken and expired-while-held frames;
  - a resolver returning another key;
  - another key signing under a listed id;
  - the relay's refusal;
  - the fact lane's whole-once-then-id rule, an uncarried id, and an unsent message.

  `log-rtc-signaling.property.test.ts` runs the rendezvous adversary over id frames.
- Mutations: 8 in `tools/mutations/peers.json` (`peers-keyid-*`).

### Item 4: presence hash chains (done; MAC vectors not needed)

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
- MAC vectors for group frames on relay paths were not built. Links already carry signals unsigned
  (item 3), and the remaining relayed signals are one signature per frame, not per receiver.
- `op-costs` `presenceRefresh` (three members, TTL 1.5 s, per refresh): 2.5 signs, 608 signed
  bytes, 4.75 verifications and 44,030 pushed bytes before, against 0, 0, 0 and 23,727 after.
  Most of those 23,727 bytes were the relay's `from` and `to` fields, which held whole keys. Pushed
  signals now name both by key id (`RelayedSignal`), which brings the refresh to 2,607 pushed
  bytes. The same change takes `presenceUpdate` from 17,636 to 10,057 and `signalFrame` from
  17,416 to 9,736. An addressed frame names a listed recipient by key id on its way up as well
  (`relaySignalFrame`'s `to`, resolved by the relay against the authority; an unlisted recipient
  still goes by its key). `signalFrameAddressed` sends 4,864 bytes up the signal stream instead of
  8,704.
- Tests: `log-presence-chain.test.ts` covers:
  - chain checks;
  - ticks keeping presence for four TTLs on one signature;
  - loss and reorder;
  - made-up and early steps;
  - the newcomer's anchor;
  - the snapshot;
  - the relay's checks.

  Mutations: 8 in `tools/mutations/peers.json` (`peers-chain-*`).

### Item 6: batch-signed facts (done, a simpler form than designed)

- The design below gives a batch its own header, a v2 fact id and a header fetch. What shipped
  keeps the fact format and the fact id. A fact's `signature` field holds either a plain ML-DSA-65
  signature or a batch proof (`kernel/src/fact-batch.ts`), canonical kernel CBOR:
  `[1, count, index, path, rootSignature]`.
  - Leaves: `H(0x00 ‖ 'chronolog/fact/v1' ‖ payload)`. Nodes: `H(0x01 ‖ l ‖ r)`, RFC 6962 tree
    hashing.
  - The root signature covers `'chronolog/fact-batch/v1' ‖ u32be(count) ‖ root`.
  - A batch holds 2 to 1,024 facts of one author.
  - The id is still `SHA-256(payload ‖ signature field)`. Every fact travels, verifies, imports and
    is re-shared alone, with no header to fetch, so no peer, service or storage format changes.
- `verifySignedFact` rebuilds the root from the path and checks the root signature. Every fact of a
  batch carries the same root signature, so the process-wide verification memo answers all but the
  first fact: the memo keys on (author, root message, signature). Checkpoints and warm restores
  skip verified facts as before.
- **When an author batches.** `log-session-authoring.ts` (`signAuthored`) signs the writes already
  queued when the current microtasks have run: one batch per session and label. There are no
  timers and no waiting for more writes, and a lone write gets a plain signature. Writes that
  `await` one another are signed one by one. Offline queues and envelopes were not batched.
- **Proof core.** `proofs/sequence/page/core` accepts batch proofs (`fact_signature`) and states
  each distinct signature check once, so a batch's facts are one ML-DSA statement entry, under the
  domain `chronolog/fact-batch/v1`. `page-signature-rows.ts` discloses one row per root, and a
  statement may hold fewer checks than facts. The TS reference uses `verifySignedFact`. Five new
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
- `op-costs` `writeBurst{1,8,64}`: N writes in one turn, uploaded, and received by a reader. A burst
  costs 2 request signatures besides its facts.

  | N | signs before → after | verifications before → after | wire sent + received before → after |
  |---|---|---|---|
  | 1 | 3 → 3 | 4 → 4 | 53,658 → 53,658 B |
  | 8 | 10 → 3 | 18 → 4 | 189,150 → 193,886 B (+2.5 %) |
  | 64 | 66 → 3 | 130 → 4 | 1,273,558 → 1,346,902 B (+5.8 %) |

  A proof costs about 30 bytes plus 34 per tree level, on each fact's way up and down. The bytes
  the design hoped to save came from key ids in facts and a shared header. Neither was taken: the
  owner asked for signatures, and a header would change every fact store.
- Tests:
  - `fact-batch.test.ts`: RFC 6962 paths; one sign and one verification for 8 facts, each alone;
    every changed field refused; the canonical shape.
  - `log-batching.test.ts`: one turn's writes share a signature; lone and awaited writes are plain;
    a cold reader and a reopened store fold alike.
  - The page core's `a_signed_batch_is_one_signature_check_and_each_fact_holds_alone`.
- Mutations: 7 `signatures-batch-*` cases in `tools/mutations/signatures.json`. Two in the page
  core were checked by hand, since the mutation runner's cargo cases cover `protocols/` only: the
  check dedup removed, and a short path taken.

### Census after items 1 and 2

Track R's head 1bcd451a (presence floods less), with the census fixed as above; process-wide
signs / verifies / checks, then ML-DSA ms of wall ms (`bench/results/signature-census-1bcd451a-*.jsonl`,
load ≈ 20, so the ms are noisy; the counts are exact):

| Phase, 30 members | Phase 1 (noble, 85353064) | Item 1 | Items 1 and 2 |
| --- | --- | --- | --- |
| Open + mesh forms | 3,067 / 3,066 / 268,521, 157,657 of 608,581 (not formed) | 1,803 / 1,802 / 60,598, 12,617 of 117,007 (formed in 3.0 s) | 1,805 / 1,804 / 23,666, 10,123 of 78,858 (formed in 3.25 s) |
| Idle minute | 180 / 180 / 32,580, 5,919 of 26,470 | 193 / 193 / 29,550, 1,425 of 27,203 | 212 / 212 / 5,698, 1,720 of 23,773 |
| One write | 2 / 2 / 644 | 2 / 2 / 645 | 2 / 2 / 61 |
| One group signal | 3 / 3 / 543 | 5 / 5 / 757 | 1 / 1 / 29 |
| One member rejoins | 1,084 / 1,084 / 174,758 | 172 / 172 / 5,994 | 172 / 172 / 1,767 |
| Cold load of 40 facts | 3 / 113 / 371 | 3 / 109 / 363 | 3 / 109 / 173 |
| Reopen from the store | 2 / 113 / 184 | 2 / 109 / 176 | **2 / 2 / 2** (no verification; the 2 are its own requests) |

At 6 members (same trees): open 1,109 → 655 checks, idle minute 315 → 199, one write 98 → 13,
reopen 61 verifications → 0; at 2 members the two link in 1.25 s simulated. Signs do not change:
item 2 removes checks, not signatures. The idle checks are now one per device per frame (192
presence frames × 29 receivers ≈ 5,600).

Track R's `log-server-load.test.ts` on the same trees (2 minutes, Node 24, load ≈ 12–18): server
requests do not change (30 members: 2,771 → 2,792 while the mesh forms, 28 in the steady two
minutes; 6 members: 240 → 240), formation stays at 3.0 s and 2.0–2.25 s simulated, and the
30-member run's wall time drops from 156 s to 92 s.

Per real device at 30 members after both items: about 60 signed frames (~0.4 s) and about 620
verifications (~0.5 s) while the mesh forms, and about 7 signatures plus 190 verifications a minute
when idle (≈ 0.3 % of a core). Target 2 is met. Target 1 is not: 0.9 s against 0.4 s after item 1
(over half of it verification of distinct presence frames, which only fewer frames or item 4
reduce), and target 4's "a reopen verifies nothing it stored" holds.

### Ready to start: items 3–6

Nothing here is started. What phase 2 settled for them:

- **Item 3 (link session keys).** Done (above), with the KEM in each link's own offer and answer
  rather than a per-session hello. Originally: the session hello is one more `signMLDSA65Sync` call; ML-KEM
  stays on noble (≈ 1.5–2 ms per operation) unless the wasm module gains ML-KEM from the same
  RustCrypto family, which would make the four KEM operations per link ≈ 0.5 ms. Code paths:
  `log-rtc.ts`, `log-signal-frame.ts` (a MAC'd frame variant beside `decodeLogSignalFrame`),
  `log-service-runtime.ts` (`relaySignalFrame`), `secure-channel.ts`. Coordinate with track R,
  which owns presence and the mesh's frame routing.
- **Item 4 (MAC vectors, presence hash chain).** Builds on item 3's pair keys; presence routing is
  track R's code, so it is a joint change.
- **Item 5 (keys by reference).** Independent of the implementation; it touches every signed
  object's encoding, so it lands with items 3 and 6.
- **Item 6 (batch signatures).** The wasm ABI already streams messages of any length and exposes
  external-µ verification, so a batch root is one signature over a Merkle root; the sequence-proof
  guests and the zk tracks are the coordination cost.

## Design

The changes, ranked by impact on the two measured problems (a 30-member mesh, and bytes per fact
and frame). Each lists its security argument, cost model, migration and the code it touches.

### 1. One fast ML-DSA-65 implementation (WASM) — no protocol change

Replace noble with the RustCrypto `ml-dsa` crate (already pinned at `=0.1.2` for the sequence
proofs) compiled to a pinned, reproducible `wasm32-unknown-unknown` module, used on every
platform (Node, browsers, workerd, the reducer sandbox's `chronolog:crypto`), synchronously. It
holds each signing seed's expanded key and an LRU of decoded verifying keys (the matrix Â is kept
per key, as the cached verifier does today).

- **Security.** Unchanged scheme and encoding: FIPS 204 ML-DSA-65 with the `chronolog/ML-DSA-65/v1`
  context, hedged signing (32 fresh random bytes from `crypto.getRandomValues` per signature,
  written into the module before each call). Verification is deterministic and fully specified by
  FIPS 204, but implementations can still differ on malformed inputs, so acceptance must be one
  implementation everywhere: the WASM module is the acceptance rule, its hash is pinned, and the existing differential tests (`mldsa65-differential.test.ts` against
  OpenSSL, `mldsa65-verify.test.ts` against noble on altered and malformed inputs) run against it,
  plus the Wycheproof ML-DSA vectors the crate already passes. Native `node:crypto` and WebCrypto
  are not acceptance paths (WebCrypto is async and missing in Firefox and Safari; a second
  acceptance implementation is a consensus risk for a ~1.5× gain).
- **Cost.** Verify ~1 ms instead of 4–8 ms (warm noble), sign ~5 ms instead of 30–60 ms: every
  remaining signature gets 5–10× cheaper. Module: 110 KB, instantiated once per realm.
- **Migration.** None on the wire. Delete `mldsa65-verify.ts` (superseded) and the noble ML-DSA
  dependency (ML-KEM moves to the same crate family later, or stays on noble).
- **Touches.** `packages/protocol/src/primitives.ts` (backend), new `rust/mldsa-wasm` and
  `tools/build-mldsa-wasm.mjs`, `packages/materializer` (`chronolog:crypto` and the QuickJS bridge;
  the fuel charge for `verifyMLDSA65` stays as specified), workerd packaging (static
  `WebAssembly.Module` injection as for the other modules).

### 2. Verification economy — local, no protocol change

1. **Drop before verifying.** In `LogSignals.#receive`, decode the frame and check its id against
   the seen set, its recipient digest and its expiry before the signature; remember the id only
   after the signature verifies (so a forged frame cannot shadow a real one). Same in
   `ingestPeerFacts` (`known.has(id)` before `verifySignedFact`: the fact id covers everything the
   signature covers, so a fact with a known id adds nothing whatever its signature) and
   `ingestPeerAnchors` (statement hash).
2. **Don't re-verify the device's own store on reopen.** Facts and statements are written to the
   store only after they verified, and the same store holds the folded state the device already
   trusts on reopen (the rule `ApplicationSession` has, see [performance](PERFORMANCE.md), "Own-store
   records on cold open"). An attacker who can write the device's store can already replace its
   state. `log-session-persistence.ts` loads them as verified.
3. **Memo by object id.** The memo key hashes 5.3 KB per check (40–60 µs). Keep a verified-id set
   (fact id, statement hash, frame id) per session for the duplicate checks of item 1, and let the
   signature memo serve only the reducers' `chronolog:crypto` calls.
4. **Coalesce presence on link changes.** During mesh formation every link that opens republishes
   a signed presence frame at once; coalesce changes for 1–2 s (the frame carries link digests for
   routing; routing tolerates a second of staleness, and a newly opened link sends its frames when
   it opens anyway). Flooding sends every group frame across every link of the group about once in
   each direction (181 receptions per presence frame at 30 members, 105 links); a forwarder can
   skip neighbours that the author's or the previous hop's declared links already reach (presence
   carries those link digests), and an older presence frame of a device than the one held need not
   be forwarded at all. A declared link may have just closed: the forwarder holds the skipped frame
   back and sends it once the neighbour's presence no longer declares that link.
5. **Lazy verification only where validity does not reach the fold.** A fact's validity changes
   the fold, so folded facts are verified before folding. A device that does not read a domain
   need not fetch it at all; one that forwards facts must verify them first, because a peer that
   receives an invalid fact closes the link.

- **Security.** Unchanged: every object that affects state or delivery is verified once per device
  before use; only repeats and the device's own already-verified store are skipped.
- **Cost.** Removes the 5–180 redundant checks per object per device (181 per presence frame
  page-wide at 30 members), and a reopen's re-verification (a few hundred verifications per page
  load). Coalescing (item 2.4) attacks the measured storm itself: 1,781 presence frames, each
  received ~150 times, while a 30-member mesh tried to form. This item is as important for the
  30-member mesh as item 1, and it is not a cryptographic change.
- **Touches.** `log-signals.ts`, `log-session.ts` (`ingestPeerFacts`, `ingestPeerAnchors`),
  `log-session-persistence.ts`, `log-anchors.ts`, presence publishing in `log-signals.ts`.

### 3. Link session keys: no signatures on links

Today every frame on a link (rtc renegotiation, presence, signals, the fact protocol's control
messages) is either individually signed or trusted to DTLS, whose handshake is classical
(ECDHE, ECDSA certificates) and whose fingerprints the signed SDP pins. Replace both with a
post-quantum authenticated key per pair of sessions, and authenticate every link frame with it.

**Session hello.** At open, a session makes an ephemeral ML-KEM-768 key pair and signs one
*session hello*: `[logId, author key id, session id, ek (1,184 B), issuedAt, expiresAt]`
(`chronolog/session-hello/v1`). This is the session's only ML-DSA signature for peer traffic. It
travels like presence (relay announce, link open) and is cached per session.

**Pair key (KEM-based AKE, no further signature).** For two sessions A and B with verified hellos,
A encapsulates to `ek_B` and sends `ct_A` (1,088 B); B encapsulates to `ek_A` and sends `ct_B`.
Both derive `k_AB = HKDF-SHA256(ss_A ‖ ss_B, transcript = H(hello_A, hello_B, ct_A, ct_B))` and
confirm it with a MAC on their next message. This is the KEM analogue of a static-static
handshake (the PQNoise KK / KEMTLS-PDK shape): only B can decapsulate `ct_A` and only A `ct_B`,
so a party that impersonates A (it can encapsulate to `ek_B`, but cannot decapsulate `ct_B`) never
learns `k_AB`. The rendezvous' existing nonce exchange is the transcript's freshness; the two
ciphertexts ride in the first two rtc messages, which are unsigned.

**Link frames.** Every later rtc message is `HMAC-SHA256(k_AB, frame)`-tagged (16-byte truncated
tag). The SDP, and with it the DTLS fingerprint, is therefore bound to A and B by a post-quantum
key. On the open link, the lanes run under keys exported from `k_AB` with the existing
`ApplicationSecureChannel` record layer (AES-256-GCM, sequence-numbered; `secure-channel.ts`,
used by `NetworkPeer` today), so link traffic is authenticated and confidential against a quantum
adversary independently of DTLS. Facts and anchor statements on the data lane keep their own
signatures (they are stored and relayed); presence, signals addressed to the peer, and the fact
protocol's `neg`/`want` messages need nothing more.

**The relay.** The service authorizes a relayed frame by its signature today (one signature per
relayed frame). Instead the sender authenticates its pushed-stream connection once (the boot
proof it already signs), and the service relays MAC'd frames for that authenticated sender under
the same rules (author may signal, rate limit, replay key). The service cannot read or forge
`k_AB`-tagged frames.

- **Security.** What stays post-quantum: authenticity of every link frame (HMAC with an ML-KEM
  key whose exchange two ML-DSA signatures authenticate) and confidentiality of link traffic
  (AES-GCM). What changes: link frames are no longer *transferable* evidence. A peer can't show
  a third party a presence frame or rtc message as proof of what the author said; nothing in
  Chronolog uses them that way (they expire within 120 s and are never stored). Compromise of a
  session's KEM key exposes only that session's links; the long-term ML-DSA key never leaves the
  device. The service can still drop or delay, never forge.
- **Cost.** Per link: 2 ML-KEM operations per side (~4 ms noble, less in WASM) and no signatures,
  instead of 4 signatures and 4 verifications per side. Per session: 1 signature. Per frame:
  ~10–20 µs and 16–28 bytes instead of a 5,261-byte key and signature and a 1–8 ms verification.
  An rtc frame drops from 5.5 KB to the SDP (~0.8 KB, less with item 5).
- **Migration.** Breaking: rtc wire v4, signal frame v2 (MAC'd variant), relay request change.
  Old sessions can't link to new ones; pages reload.
- **Touches.** `log-rtc.ts`, `log-signal-frame.ts`, `log-signals.ts` (receive, route, presence),
  `log-peer-mesh.ts`, `worker-transport.ts` (the Worker holds `k_AB`, the page holds only lane
  keys it is given), `secure-channel.ts` (reused), `log-service-runtime.ts` (`relaySignalFrame`,
  `authorizeSignalWatch`), Tendriller's relay. Mutations: accept a frame with a bad tag, accept a
  ciphertext not bound into the transcript, reuse `k_AB` across sessions.

### 4. Group frames beyond links: MAC vectors and a presence hash chain

A group frame (presence, cursors, drafts) also reaches members no link reaches: neighbours forward
it, and the relay carries it to the rest. Those receivers need end-to-end authentication of the
author, which a link MAC from the forwarder does not give.

**MAC vectors.** A member establishes pair keys (item 3's AKE, over the relay or forwarded
frames, no signatures) with every member of the groups it joined, not only its links. A group
frame then carries one 16-byte tag per recipient (`HMAC(k_AR, frame)` for each R), and every
forwarder passes the frame unchanged. Each receiver checks its own tag. At 30 members that is
464 bytes and 29 HMACs (~0.3 ms) instead of 5,261 bytes and a signature. Above about 64
recipients (1 KB of tags) a frame is signed with ML-DSA-65 instead; the boundary is a constant.
Establishing keys costs each member N−1 encapsulations and decapsulations once per session
(~0.1 s at 30 members with noble's ML-KEM) and N−1 ciphertexts of 1,088 B.

**Presence liveness by hash chain.** Most presence frames only say "still online". The session
hello commits to the tip `h_0 = H^n(s)` of a SHA-256 hash chain, one step per refresh interval.
Refresh *i* reveals `H^(n−i)(s)`; anyone checks it with *i* hashes from the last value seen (one,
normally) against the signed tip. A forwarded refresh is safe: it proves only that the author was
online at step *i*, and step *i* is a time. A refresh is ~60 bytes and costs no signature and no MAC;
a day of 10 s steps is 8,640 hashes precomputed at open (~20 ms). Presence *changes* (state,
topics, links) go as MAC-vector frames.

- **Security.** MAC vectors authenticate the author to each recipient (a recipient that does not
  share `k_AR` can't forge R's tag), not to third parties, which is the same non-transferability as
  item 3. The hash chain relies on SHA-256 preimage resistance (post-quantum at 128 bits); a
  revealed step can be replayed only as itself, and it expires with its time.
- **Cost.** Presence at 30 members: today 174 verifications per device per minute; with the chain,
  174 hashes. Group signals: one HMAC check per receiver.
- **Migration.** Breaking, with item 3. **Touches** `log-signals.ts`, presence, the router.

### 5. Bytes: keys by reference, smaller SDP

- **Author by key id.** Every frame and fact carries the author's 1,952-byte key. A member's key
  is already in the log's authority state (admission names it), so a 32-byte key id
  (`SHA-256(key)`) is enough; the receiver resolves it from the authority it folded, and a key it
  can't resolve makes the object wait like an unauthorized signal does today. The objects that
  introduce a key (genesis, self-admission, an admission request, a join) carry it in full.
  Saves 1,920 bytes per fact and per signed frame.
- **SDP.** With the pair key authenticating the rtc messages, send only the ICE credentials, the
  DTLS fingerprint and the candidates (~200–300 bytes) and rebuild the SDP on receipt
  (`setRemoteDescription` with a fixed template), instead of the browser's ~0.8–3 KB SDP.
- **Security.** A key id is a hash of a key the verifier holds; it changes nothing about what the
  signature binds. The signed bytes must include the full key or its id consistently (the fact
  id and the signature both cover the key id).
- **Touches.** `kernel/src/codec.ts` (fact format), `log-signal-frame.ts`, the authority fold
  (key table by id), `log-rtc.ts`.

### 6. Batch authentication of facts

One ML-DSA-65 signature over a Merkle root of an author's batch of facts, instead of one per
fact.

**Format.**

```
fact          = body (unchanged, author by key id) ; factId = H("chronolog/fact/v2" ‖ body)
authenticator = [batchHash, index, path: 32-byte siblings]   ; travels with the fact, not in its id
BatchHeader   = [v, logId, authorKeyId, seq, prev (hash of the previous header), count, root,
                 issuedAtMs, signature]                       ; "chronolog/fact-batch/v1"
leaf_i = H(0x00 ‖ factId_i) ; node = H(0x01 ‖ left ‖ right)   ; RFC 6962 tree hashing
```

A fact is authentic when its batch header verifies under its author's key and the path proves its
fact id at its index under the header's root. A batch of one is a header with an empty path: the
same cost as today.

**When an author batches.** A session folds its writes locally at once (provisionally, as now) and
signs a batch when it hands them on: on each flush to links and the service, coalescing writes made
in the same task or animation frame (≤ 16 ms, invisible to the writer), and everything written
offline as one batch at reconnect. Facts are persisted unsigned-pending in the device's own store;
the header and paths are persisted before they are sent and reused on every retry (the existing
"retain the exact signed bytes" rule). A crash before signing re-batches the same fact ids.

- **Order, validity, rejection.** Authored order is `(authorTime, factId)` and both are in the
  body, so batching changes no order. Each fact is still valid or invalid on its own: a bad path
  rejects one fact; a bad header rejects the facts that cite it. The fold, write policies, labels
  and targets are checked per fact as now. A fact in two batches has one id and is deduplicated.
- **Partial delivery.** Each fact carries its own path; the header is content-addressed (by
  `batchHash`), sent before the facts it covers on a link (`t: 'headers'`), stored once, and
  fetched by hash from a peer or the service when missing (a fact waits for its header like a
  fact waits for its authority today).
- **Pruning and checkpoints.** A checkpoint replaces the facts before it; headers referenced only
  by pruned facts go with them. Checkpoint claims stay individually signed.
- **Revocation.** A key revoked at authority time T refuses facts dated after T, as now; the
  author time is under the root. A header signed after revocation for facts dated before T is the
  same backdating anchors already bound (`slackMs`).
- **Anchors** cover fact ids, unchanged. **Envelopes** (private domains) batch the outer signature
  the same way (one mailbox-key or author signature over a root of envelope ids), which halves the
  signatures per private fact again.
- **Reducers and proofs.** Code that checks fact signatures (`verifySignedFact` callers, the
  authority fold, `log-session-foreign.ts`, sequence proofs over original operations) checks the
  header once and the path per fact. For the zk sequence proofs this is the largest win: one
  in-circuit ML-DSA verification per batch instead of per operation.
- **Third parties.** A fact with its path and header (shared by its batch) is verifiable by anyone,
  so relaying, foreign logs and sharing keep working.
- **Security.** Post-quantum: ML-DSA-65 over the root, SHA-256 (collision resistance at 128 bits
  against a quantum adversary) for the tree. An attacker can't add a leaf to a signed root, move a
  fact between indices (the index is bound by the path), or reuse a header for another log or
  author (both are signed). Domain-separated leaves and nodes prevent second-preimage tricks.
- **Cost.** Per batch of b facts: one signature (5 ms WASM), one verification per receiver (1 ms),
  and per fact ⌈log₂ b⌉ SHA-256 of 65 bytes (2–6 µs each in JavaScript). Bytes per fact:
  32 (key id) + 32 + 2 + 32·⌈log₂ b⌉ + 3,440/b amortized header: 3.5 KB at b = 1, ~560 B at
  b = 8, ~400 B at b = 16, ~280 B at b = 64, against 5,472 B now.
- **Migration.** Breaking: fact v2, peer fact protocol v3 (`headers`), service storage of
  headers, reducers' signature check, sequence-proof guests (coordinate with the zk tracks).
- **Touches.** `kernel/src/codec.ts`, `log-session-authoring.ts`, `log-peer-facts.ts`,
  `log-session.ts` ingest, `log-service-runtime.ts` (`submitEntries`, pulls), `log-entries.ts`,
  `datalog-authority.ts`, `log-session-foreign.ts`, `proofs/sequence`.

### 7. Parallel bulk verification

Verification of a cold load, a long pull or a Paranoid replay is embarrassingly parallel. A pool
of `min(4, hardwareConcurrency − 1)` workers running the item-1 module verifies a pull's batch
before it is folded (the fold stays single-threaded and deterministic; only the yes/no answers
cross). Signing stays inline: at ~5 ms in WASM it does not need a worker.

### 8. Hash-based signatures: not adopted (except the presence hash chain)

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
- **Hash chains** (item 4) are the hash-based construction that does help: they authenticate
  liveness, which is most of presence, with no signature at all.

## Targets

Cost model per device at 30 members (8 links each, ~120 wanted pairs page-wide), with the unit
costs above (noble sign 30 ms, verify 4 ms; WASM 3 ms, 0.8 ms):

| | Today (noble) | Item 1 (WASM) | Items 1–2 | Items 1–4 |
| --- | --- | --- | --- | --- |
| Mesh formation, per device (census: ~100 signed frames and ~1,800 distinct verified over the 300 s it did not converge) | ≈ 3 s signing + ≈ 7 s verifying | ≈ 1.7 s | ≈ 0.25 s (presence coalesced to ~3 frames per member, duplicates dropped unverified) | 1 sign + 16 KEM operations + 29 hello verifications ≈ 0.06 s |
| Mesh formation, service | ~1,200 rtc frame verifications ≈ 5 s | ≈ 1 s | ≈ 1 s | 0 (relay authorized per connection) |
| Mesh formation, all 30 in one process (the bench) | 158 s of ML-DSA measured, + ~265k memo checks | ≈ 18 s | ≈ 1 s | ≈ 0.3 s |
| Idle page, per device | 6 signs + 174 verifications a minute ≈ 1.5 % of a core | ≈ 0.25 % | ≈ 0.25 % | ≈ 0 (hash chain) |
| Page-wide facts/s at 25 % of a core per device | ≈ 60 (2 writes/s per member) | ≈ 310 | ≈ 310 | ≈ 310 × mean batch with item 6 |
| Checkpointed cold load (≤ ~300 signatures) | ≈ 1.2 s | ≈ 0.25 s | 0.25 s, reopen 0 | same |
| Paranoid replay, 100k facts | ≈ 400 s, and again on every reopen | ≈ 80 s; ≈ 20 s with item 7 (4 workers) | reopen 0 | ≈ 3 s with item 6 at mean batch 16 |

Targets (on this laptop; a mid-range laptop gets 1.5–2× the time):

1. **Mesh.** A device spends at most 0.4 s of ML-DSA while a 30-member mesh forms after item 1,
   0.25 s after item 2, and at most 0.1 s after item 3; the census's 30-member opening signs at most
   3 presence frames per member. `log-server-load.test.ts` with `CHRONOLOG_LOAD_SIZES=30` forming
   every wanted link within 10 s of simulated time (the 6-member figure staying at or below 2.5 s)
   is the joint target with track R, whose protocol fix it needs first (see "Thirty members").
2. **Idle.** At most 0.3 % of a core per device for signatures on an idle 30-member page (item 1),
   effectively none after item 4.
3. **Writes.** 30 members writing 5 facts/s each (150/s page-wide) at no more than 15 % of a core per
   device for signatures after item 1 (150 × 0.8 ms = 12 %); 20 facts/s each after item 6 at a mean
   batch of 4 or more.
4. **Cold load.** A checkpointed cold load verifies in under 0.5 s; a reopen verifies nothing it
   stored; a Paranoid (`trust: 'none'`) replay of 100k facts verifies in under 30 s unbatched
   (items 1 and 7) and under 5 s at a mean batch of 16 (item 6).
5. **Bytes.** An rtc frame under 1 KB, a cursor signal over a link under 100 B, a presence refresh
   under 100 B, a public fact under 600 B at batch 8 or more (3.5 KB unbatched with a key id).

## Recommended order

1. **Item 1, the WASM implementation**, with the census test as its gate (counts unchanged, CPU
   time down) and Track R's load bench re-run at 6 and 30 members. It changes no wire format, helps
   every path at once and is a precondition for the rest being cheap.
2. **Item 2, verification economy** (drop before verifying, no re-verification on reopen, coalesced
   presence, memo by id). Local, small, with a mutation per new guard (a forged frame must not
   shadow a real one; a stored fact must have verified before it was stored).
3. **Item 3 with item 5's key ids for frames**: session hello, the KEM handshake in the rendezvous,
   MAC'd rtc messages, AEAD lanes, the relay authorized per connection. This removes the
   signatures from the mesh. Breaking for peers and the relay (Tendriller's relay changes with it).
4. **Item 4**, presence by hash chain and MAC vectors for group frames.
5. **Item 6 with item 5's key ids for facts**: fact v2, batch headers, peer fact protocol v3, service
   storage, reducers, and the sequence-proof guests. The largest change; coordinate with the zk
   tracks (it cuts their in-circuit ML-DSA verifications by the batch size) and Tendriller.
6. **Item 7**, the verification worker pool, when Paranoid pages or long pulls need it.

## Reproducing

```
nice -n 5 pnpm tsx bench/mldsa.bench.ts [--json out.json]   # Node 24 for node:crypto rows
nice -n 5 node bench/mldsa-browser.mjs --chrome-channel chrome
node tools/build-mldsa-wasm.mjs [--check]                     # rebuild (or check) the pinned module
pnpm tsx bench/pqc-bytes.bench.ts
CHRONOLOG_CENSUS_SIZES=2,6,30 pnpm vitest run packages/peer-session/src/log-signature-census.test.ts
```
