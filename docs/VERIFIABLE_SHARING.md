# Verifiable sharing: replay first, attest at once, prove when it pays

Status: proposal (2026-12-14), for review before implementation. It builds on
[verified sharing](VERIFIED_SHARING.md), [page observations](PAGE_OBSERVATIONS.md),
[WASI process proofs](WASI_PROCESS_PROOFS.md) and the kernel `JetRegistry`
(`packages/kernel/src/contracts.ts`).

## What the hours were made of

A verified poll page with two ballots was proved through `page_observation_prove`. That is the
`proofs/sequence/page` authenticate and project images, RISC Zero 3.1, segment po2 18, 4 threads,
a 5 GiB cap, `nice` 19, on a shared 30 GB machine. Its expected time was about 2.3 hours, and it
was stopped after 9 of 29 segments. Running the same witnesses in the executor only (`r0vm`
execute with `RISC0_PPROF_OUT`) takes 2 s and gives the exact cycle profile.

**Cycles per stage** (user cycles; the profile totals include paging):

| Stage | User cycles | Profile total | Segments (po2 18 / 20) |
| --- | ---: | ---: | ---: |
| authenticate (2 signed ballots) | 5,645,919 | 6,166,583 | 29 / 7, plus 2 Keccak batches |
| project (fold and tally) | 284,293 | 410,643 | 2 / 1 |

**Where the authenticate cycles go** (cumulative, so rows overlap):

| Part | Cycles | Share | Per ballot |
| --- | ---: | ---: | ---: |
| ML-DSA-65 `verify` (all of the below) | 5,545,821 | 90% | 2.77 M |
| forward NTT | 1,201,188 | 19% | 0.60 M |
| `memcpy`, nearly all of it moves of ML-DSA polynomial arrays | 1,323,990 | 21% | 0.66 M |
| sampling: ExpandA and SampleInBall, with SHAKE | 991,971 | 16% | 0.50 M |
| inverse NTT | 702,204 | 11% | 0.35 M |
| NTT pointwise multiply | 617,221 | 10% | 0.31 M |
| Keccak plumbing: the batcher and the SHA-256 that commits its inputs | 477,329 | 8% | 0.24 M |
| signature decoding | 240,548 | 4% | 0.12 M |
| CBOR decoding and the fact commitment | about 310,000 | 5% | 0.15 M |
| SHA-256 of blobs | 39,544 | 0.6% | |
| paging in and out | 520,692 | 8% | |

**Where the project cycles go:**
- CBOR and JSON decoding: about 0.2 M;
- paging: 0.13 M;
- SHA-256: 0.05 M;
- the fold and tally themselves: a few thousand cycles.

So the hours are signature verification. Each ballot costs about 2.8 M cycles of ML-DSA-65
arithmetic on RV32IM, every time a batch is proved.

The page guest is already native Rust compiled for the zkVM, so none of this is interpretation
overhead. Guest-jet, which compiles a wasm program for the zkVM instead of interpreting it, buys a
lot where interpretation is the cost (from WASI_PROCESS_PROOFS.md):

| Run | Interpreted wasm (reference guest) | guest-jet |
| --- | --- | --- |
| `notes`, 1.4 KB | 1.10 M user / 1.84 M total, 4 segments, 26 min | 0.28 M / 0.52 M, 1 segment, 7 min |
| `drive-cat`, 121 KB | 41.5 M / 47.7 M, 46 segments, not proved | 0.87 M / 1.57 M, 3 segments, 21 min (48x fewer user cycles) |
| `chronolog-filter --count` | 8.39 M total, 50 min 28 s | 0.26 M total, 2 min 11 s (23x faster wall time) |

**Where the time goes on this machine:**
- A po2-18 segment took 158 s to prove, plus 50 s to lift and 49 s to join. Each Keccak batch took
  220 s.
- That is 1.66 kHz for segment proving, and about 1.0 kHz with recursion.
- The same machine, less loaded at `nice` 15, proved a whole po2-18 jet segment to a succinct receipt
  in 2 min 11 s. So contention and `nice` 19 cost roughly 1.6x here.
- At po2 20 (it needs 16 GiB free) the lift and join share falls by about a quarter.
- An idle 4-thread CPU would take about 1 to 1.5 hours for these two ballots. Every proof is linear
  in ballots: about 2.8 M cycles each.
- I could not get published RISC Zero CPU or GPU kHz to compare against:
  - benchmarks.risczero.com does not resolve from this host;
  - dev.risczero.com/datasheet returns 404;
  - the 3.x benchmark pages only describe running `cargo run --release --example datasheet`
    (`-F cuda`) on your own hardware.
  
  The GPU figure has to be measured that way on a GPU host before we plan around it.

**Replay side, measured on the same machine (`nice` 15):**
- ML-DSA-65 verify with Chronolog's pinned `mldsa65.wasm`: 0.95 ms with one key, and 1.34 ms each
  for 500 distinct keys, since key expansion is about 0.4 ms. In the zkVM the same verification is
  about 28 minutes of CPU here, roughly a million times slower.
- A full `page-replay/v1` verification of a public poll (authority replay, signatures, the QuickJS
  fold and consent):
  - 20 ballots (63 covered facts, counting the admissions): 0.63 to 0.78 s from a 479 KB packet;
  - 100 ballots (303 facts): 4.2 to 5.0 s from 2.28 MB.

  That is about 7.5 KB and 10 to 16 ms per fact. Signatures are 1.3 ms of it; the interpreted fold
  and authority replay are the rest. A host-js or wasm jet of the reducer is the lever for those.
  At the 8 k-fact ceiling replay would take about 2 minutes here.

## Challenges to the expected direction

1. **"Replay by default" is right, but it does not cover the poll that motivated the proof.** Replay
   discloses the facts it replays. A secret-ballot tally cannot be replayed by a visitor or another
   page without showing them the ballots. Replay also has two gaps today:
   - `page-sequence` programs, the poll's proved tally, have no replay form at all
     (`share(…, { evidence: 'replay' })` throws `PAGE_OBSERVATION_REPLAY_UNAVAILABLE`);
   - replay checks the signatures, the fold and the consent, but no finality evidence. A source
     can withhold facts, and the receiver only learns "behind" or "incomparable" relative to what
     it already knows.
2. **"Each writer proves its own contribution in seconds" is not possible with this stack.** One
   contribution is one ML-DSA verification: 2.8 M cycles, about 11 po2-18 segments, about 28
   minutes of CPU here. No RISC Zero prover runs in a browser. What is possible is incremental and
   cacheable proving (Tier Z below): a ballot's authentication receipt is proved once by whoever
   proves, and never again.
3. **"A precompile for ML-DSA/NTT" is not available on RISC Zero 3.1.** Its accelerators are fixed
   circuits: SHA-256, Keccak (already used, as the 2 Keccak batches) and bigint. Users cannot add
   one. Within the stack:
   - removing the `memcpy` of polynomial arrays (in-place arithmetic) saves about 23% of each
     verification;
   - caching ExpandA per author key saves about 18% only for repeat authors.

   A dedicated circuit is the real lever. FIPS 204's verification is about 28 k multiplications
   mod q:
   - NTTs of z, c and t1, 6 inverse NTTs, and the 6x5 pointwise matrix-vector product;
   - plus about 160 Keccak-f permutations.

   That suggests tens of thousands of rows in a Plonky3 AIR instead of 2.77 M RISC-V cycles. This
   estimate comes from operation counts, not a prototype.
4. **Post-quantum only already holds.** RISC Zero succinct receipts are STARKs (FRI over
   Poseidon2). We never use the Groth16/BN254 wrap, and the design keeps it that way.

## The tiers

The result is shown at once and upgraded in place. A verdict names its tier, and the UI says which.

### Tier R: replay (public data, default, instant)

The receiver re-runs the pinned reducer over the signed facts with the same programs the source
ran. It checks:
- every ML-DSA signature, with the `mldsa65.wasm` jet in browsers;
- the authority replay and consent;
- the finality certificate of SOVEREIGN_DOMAINS.md §8 (branch `feat/ledger-cr1-cr8`):
  the authority facts that fix each segment, the verifier programs, the evidence items and the
  decided cut. This lets the receiver say "complete through cut H", not only "these facts fold to
  this".

Work:
- Add the finality certificate to `page-replay/v1`, as `page-replay/v2`.
- Give `page-sequence` programs a replay form: the canonical program is
  `proofs/sequence/page/core`, compiled to wasm from the same Rust source as the guest. The
  canonical program hash is that wasm's CAS hash.

Measured cost:
- 10 to 16 ms per fact: 1.3 ms for the signature, the rest the interpreted fold;
- seconds for hundreds of facts, about 2 minutes at 8 k;
- packets of about 7.5 KB per fact.

Reducer jets in `JetRegistry` are the way to make it "instant" at scale.

The ceiling is `PAGE_OBSERVATION_MAX_FACTS` 8192 and a 64 MiB packet: about 8 k facts. Above that,
or for a verifier without the data, succinctness is the reason to prove.

### Tier A: member attestation (private data, instant)

A key-group domain (secret ballots) is replayed by the devices that hold its key: the group's
members, the owner and its agent among them. Each of those devices signs an attestation over
`(source, domain, program hash, coverage digest, cut, result)` with ML-DSA, like an anchor
statement. The certificate carries the attestations. The log declares, as an authority relation
next to the settlement policy, how many attesters a receiver needs (for example 2 of the
`ballots` members, or the anchor quorum).

The receiver verifies a handful of ML-DSA signatures in milliseconds and shows "attested by 2 of
5 members". It trusts that quorum, and nothing else. A page whose owner controls membership could
stuff ballots through sock-puppet admissions anyway. For such pages Tier A gives up little that
Tier Z would add, and Tier Z is justified mainly when the attesters are themselves distrusted.

### Tier Z: proof (privacy without trusting members, or succinctness)

This is never on a user's critical path. It runs where the hardware is: an agent program, a
volunteer prover, a GPU host. The existing code is its starting point and stays in place:
`proofs/sequence/page`, `tools/prove-page-observation.mjs`, `page_observation_prove`.

- **Incremental authentication.** Prove one authentication receipt per fact, keyed by fact id, and
  keep it in CAS. A new proof proves only the new facts. The projection receipt (about 0.4 M
  cycles, 1 to 2 segments) composes the cached authentication journals as RISC Zero assumptions.
  The proved result then trails the last write by one ballot's authentication plus one projection.
  That is about 3.2 M cycles: roughly 30 minutes on this CPU, and on a GPU whatever the datasheet
  says. The current batch proof is 2.8 M cycles per ballot, every time.
- **Recursive aggregation.** Join the per-fact receipts in a tree. Each join is constant cost (49 s
  here), so a new ballot costs log2(n) joins instead of re-proving n authentications.
- **Cheaper signature checks, as jets** (below):
  - the `memcpy`-free ML-DSA verifier, about -23%, which changes the image;
  - later, a dedicated ML-DSA STARK circuit, composed as an assumption.
- **GPU where present.** `r0vm` with CUDA or Metal is a host choice that changes neither the
  receipts nor the verifier.
- **Upgrade in place.** A page shows Tier R or Tier A at once, and the verdict becomes "proved"
  when the receipt arrives. Coverage is compared as today, so a proof over fewer facts than the
  attested set shows "proved through cut H′".

## One registry: jets with a proving form

There is no separate accelerator mechanism. Every fast path is a jet of a canonical program's hash
in the kernel `JetRegistry`, under its equivalence discipline:
- deterministic audit sampling against the canonical program;
- quarantine on divergence;
- a reproducible build attestation.

| Canonical program (CAS hash) | Replay jets (browsers, Node) | Proving form |
| --- | --- | --- |
| page-sequence evaluator (wasm from `proofs/sequence/page/core`) | itself, `wasm-aot-v1`, in every runtime | the page guest image (`risc0-guest-v1`: image id plus a reproducible build record, as guest-jet's `chronolog-wasi-jet-build/v2`) |
| ML-DSA-65 verify (canonical wasm `rust/mldsa-wasm`, already pinned) | `mldsa65.wasm` (`wasm-aot-v1`); N-API only as an optional Node jet | today, linked into the guest; later, an ML-DSA circuit receipt as an assumption |
| a user's wasm reducer or WASI program | interpreted wasm, or a host-js jet | guest-jet (wasm2c, per-module image), or the reference guest |

- **Manifest.** `JetAbi` gains a proving ABI (`risc0-guest-v1`). Its manifest names the canonical
  `targetProgram` hash, the image id and the build record.
- **Equivalence.** A proving form is admitted only if its journal equals the canonical program's
  output. The jet-differential already does this for guest-jet, and it extends to these images.
  Audit sampling compares sampled verdicts against canonical replay.
- **Divergence.** A receipt from a quarantined image is refused like any other divergence.
- **Native jets.** These cannot help inside a proof; they are a replay convenience for Node only.

On Chronolog OS:
- the replay tier runs as an ordinary `wasi-proc-v3` program (fuel-metered, with jets when
  qualified);
- the `zk verify` path already verifies receipts in a process.

## Proposed order

1. **Tier R for `page-sequence`:** compile the page core to a canonical wasm and register it as a
   jet target, with the guest image as its proving form. Add the differential (guest journal equals
   wasm output on the fixtures).
2. **Tier A attestations**, and the attestation-quorum relation on the log. verified-poll then
   shows the secret-ballot tally as attested at once.
3. **`page-replay/v2`** with the §8 finality certificate.
4. **Tier Z incremental:** per-fact authentication receipts cached by fact id, and a projection that
   composes them.
5. **The `memcpy`-free ML-DSA guest**, measured with the same executor profile.
6. **A GPU datasheet**, and then a decision on an ML-DSA circuit.

What the verified-poll browser check uses meanwhile:
- For a public-ballot poll, Tier R (the `query` export replays today).
- For the secret-ballot poll, Tier A once step 2 exists.
- The proof path stays in place as Tier Z.
