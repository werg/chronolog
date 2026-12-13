# Post-quantum signing at scale

Chronolog signs every fact, every peer frame and every anchor statement with ML-DSA-65
([post-quantum cryptography](POST_QUANTUM_CRYPTOGRAPHY.md)). A signature is 3,309 bytes and a
public key 1,952 bytes, and the signing code is pure JavaScript (`@noble/post-quantum`). This
page measures what that costs and where the signatures are made, and proposes changes that keep
post-quantum authenticity while making pages of tens of members cheap. It is a design (phase 1 of
track P); nothing here is implemented yet except the measurement code.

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
  (`rust/mldsa-wasm-bench`) verifies in 0.5–0.8 ms and signs in 1.5–5 ms (best rounds) in every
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
- **Two members take 40–60 s to link** in this harness on both main and `mailbox-rendezvous`
  (six link in 2 s). That is a rendezvous timing problem, not signing; it is reported to track R.

### Thirty members

The 30-member census reproduces track R's failure on its newest tree: 44 of the 105 wanted links
never formed within 300 simulated seconds. What the census adds:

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
  failure in the simulation is in the mesh protocol (presence churn, dialing and its back-off, or
  asymmetric neighbourhood views), not in signature cost; it is reported to track R. Signature cost
  does matter on real devices (the ~10 s per device above, all in real time), and the presence storm
  multiplies it, so items 1 and 2 below are still the first to do.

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
  implementation everywhere: the WASM module is the acceptance rule, its hash is pinned like
  `authority-jet.wasm`, and the existing differential tests (`mldsa65-differential.test.ts` against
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
   be forwarded at all.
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
nice -n 5 pnpm tsx bench/mldsa.bench.ts [--wasm <dir>] [--json out.json]   # Node 24 for node:crypto rows
nice -n 5 node bench/mldsa-browser.mjs --wasm <dir> --chrome-channel chrome
(cd rust/mldsa-wasm-bench && cargo build --release --target wasm32-unknown-unknown)
pnpm tsx bench/pqc-bytes.bench.ts
CHRONOLOG_CENSUS_SIZES=2,6,30 pnpm vitest run packages/peer-session/src/log-signature-census.test.ts
```
