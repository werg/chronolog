# Soundness of the ML-DSA-65 batch AIR

This note argues, table by table and constraint by constraint, that an accepting proof for a public digest `D`
and batch shape (size `n`, distinct keys or one key) implies `n` triples `(pk, µ, sig)` exist, each accepted by
FIPS 204 ML-DSA.Verify_internal (Algorithm 8, with µ supplied), such that

```
D = SHAKE256("chronolog/mldsa65-batch/v1" ‖ u32le(n) ‖ 00 00 ‖ (tr ‖ µ ‖ sd) for each triple, 64)
tr = SHAKE256(pk, 64),   sd = SHAKE256(sig, 64)
```

Under the single-key shape the `n` triples moreover share one `pk` (§2a). The statement, and so `D`, is the same
for both shapes.

It covers the algebraic statement only, that is, what the constraints force. The probability that a false
statement still produces an accepting proof comes from `src/security.rs` (FRI, DEEP-ALI and composition,
batched openings, LogUp fingerprint and hash collisions). Its numbers for each parameter set are listed at the
end.

## 0. Conventions and global facts

- The field is KoalaBear, `p = 2^31 − 2^24 + 1`. Challenges are drawn from its quartic extension.
  `q = 8380417 = 1 + 2^12·2046`.
- **Integer equations.** Each constraint that encodes an integer identity is bounded below `p/2` in absolute
  value by the range checks on its terms (the bounds are stated per constraint). So holding mod `p` means
  holding over ℤ.
- **Buses.** These are LogUp buses (`p3-lookup`): `kf`, `xor`, `range`, `B` (byte memory), `V` (values mod q),
  and `M` (SampleInBall memory). A bus balances iff, for every tuple, the signed multiplicities sum to zero in
  the field. `Count::bounded(e, w)` lets `p3-lookup` enforce a per-row weight bound, and the batch height check
  keeps the total weight below `p`. So "sums to zero in the field" means "sums to zero over ℤ".
  - The weights bound each count's magnitude: 64 for sponge counts, raised to the key group size `g` for the
    sponge outputs (a `tr` byte has `g` uses); `max(K, g)` for butterfly outputs; `g` for ExpandA's owner.
- **Lookup tables.**
  - `range` holds `(v, b)` for `b ≤ 16`, `v < 2^b`.
  - `xor` holds `(a, b, a⊕b)` for bytes.
  - `const` holds `(2^29 + v, v)` on `B` for each byte `v`.

  Each has a prover-chosen multiplicity column. A query matching no row leaves an uncancelled term, because
  the total query count is below `p`.
- **Ownership discipline on `B` and `V`.**
  - Every key has exactly one *owner* interaction, with count `−u`, where `u` is the number of its uses.
  - Every *use* has count `+1`.
  - Keys and counts are preprocessed, or they are dynamic with the dynamic cases argued in place
    (ExpandA, hint, SampleInBall).
  - The owner fixes the value from its own row's constraints.
  - Bus balance at `(key, x)` for each `x` then forces every use to carry the owner's value, and forces all
    `u` uses to exist.

  Key ranges are disjoint by construction (`common::keys`; `MAX_SIGS = 4095` keeps every key below `2^30`).
  Key-derived keys (`pk`, `ea`, `ahat`, the forward NTT of `t1`, and the `tr` part of the statement entry) are
  named by the key group's leader `s0`; a non-leader's keys of those kinds are never touched:
  - per-signature byte blocks `s·2^16 + {pk, sig, ea, sib, w1e, sign, hint}`;
  - statement bytes `2^28 + 192s + o`;
  - constants `2^29 + v`;
  - on `V`: `s·2^17 + {fwd, inv, ahat}`.
- **Padding.** Padding rows have `REAL = 0`, every preprocessed count 0, and they start no chain
  (`FIRST = 1`). Their unconditional lookups (`xor`, `range`) are satisfied by zeros.

## 0a. Key groups (`layout.rs`)

A shape fixes key groups of `g` consecutive signatures: `g = 1` for distinct keys, `g = n` for one key. Signature
`s` belongs to the group led by `lead(s) = s − (s mod g)`. The grouping is preprocessed: every key and count
below that depends on it is fixed by the setup.

Per group, the leader carries the key-derived work once:
- the `tr` run over `pk(s0, ·)`;
- the K·L ExpandA runs from `ρ = pk(s0, 0..32)` and their rejection-sampling rows;
- the `t1_decode` rows over `pk(s0, 32..)`;
- the forward NTTs of `t1·2^d`.

Per signature: SampleInBall, `c̃'`, `sd`, `z_decode`, the forward NTTs of `z` and `−c`, the pointwise rows,
the inverse NTTs, the hint and UseHint rows.

At `g = 1` the layout, and so every preprocessed column, is the one of the ungrouped design.

## 1. Keccak-f[1600] (`tables/keccak.rs`)

`p3-keccak-air` (unchanged, 24 rows per permutation) constrains, across each block of 24 rows:
- the round function;
- `preimage` constant within the block and equal to the round-0 input;
- `export = 1` only on a round-23 row.

**Assumption K:** `p3-keccak-air` is a sound arithmetization of Keccak-f. This is the one upstream AIR the
argument trusts.

- A preprocessed column `perm = ⌊row/24⌋`.
- On each row, 25 interactions on `kf`: `(perm, lane, preimage limbs[4], output limbs[4])`, each with count
  `−export`.
  - So every `kf` message with count `−1` states that lane `lane` of permutation `perm` maps that input to
    that output under Keccak-f.
  - The 25 messages of one row name the same `perm`, so they are one permutation's 25 lanes.
- Limbs are 16-bit (bit-decomposed inside `keccak-air`).

## 2. SHAKE sponges (`tables/sponge.rs`, `layout.rs`)

There is one row per (run, lane, call), lane-major within a run, so a lane's consecutive calls are adjacent
rows.

Main columns are bytes: `in[8]`, `out[8]`, `prev[8]`, `blk[8]`. Preprocessed: `FIRST`, `REAL`, `PERM`, `LANE`,
`OUTBASE`, `KEYIN[8]`, `MIN[8]`, `MOUT[8]`, `DIGEST[8]`.

| Constraint | Effect |
|---|---|
| `xor(prev_b, blk_b, in_b)`, count 1 | `in = prev ⊕ blk`; all three are bytes |
| `range(out_b, 8)` | `out` bytes are bytes, so `out` limbs `out_{2l} + 256·out_{2l+1}` decompose uniquely |
| `FIRST ⇒ prev_b = 0` | a run starts from the zero state |
| `(1 − FIRST') · (prev'_b − out_b) = 0` | the next call of the same lane absorbs into this call's output |
| `kf(PERM, LANE, in limbs, out limbs)`, count `REAL` | (with §1) `out` lane = Keccak-f(`in` state) lane, the 25 lanes of a call being one permutation's |
| `B(KEYIN_b, blk_b)`, count `MIN_b` | absorbed bytes are message bytes (owner or use of a data key) or constants (`const` keys: padding `0x1F … 0x80`, ExpandA's `j, i`, the statement header, zero for squeezes and capacity) |
| `B(OUTBASE + b, out_b)`, count `MOUT_b` | squeezed bytes are owned as byte memory (ExpandA and SampleInBall streams, `c̃'`, `tr`, `sd`) |
| `DIGEST_l ⇒ out_b = pv[8l + b]` | the statement run's 64-byte output equals the public digest |

Each `PERM` value occurs in exactly 25 rows (its lanes), each with `kf` count `+1`. Every real call therefore
consumes one exported permutation, and a padding permutation (export 0) cannot be consumed. The layout
(`specs`, `spec_rows`) is preprocessed, so the following are fixed by the setup and the AIR enforces them
through the counts:
- the message of each run, padded per FIPS 202 (`0x1F`, zeros, `0x80`);
- the rate (136 or 168);
- the number of absorbing and squeezing calls.

Together these make each run a correct SHAKE128/256 evaluation on the byte memory it reads.

**Ownership in the layout.**
- `pk` bytes (per group): owned by the leader's `tr` run's message, with count −30 for ρ (used by the group's 30
  ExpandA runs) and −1 for the rest (used by the group's `t1_decode`).
- `sig` bytes: owned by the `sd` run, with count −2 for `c̃` (used by SampleInBall's input and by the `c̃'`
  output) and −1 otherwise (used by `z_decode` and `hint_unpack`).

So the bytes hashed into `tr` and `sd` are exactly the bytes decoded.

**Statement.**
- `tr` is owned by the leader's `tr` run's output with count `−g`, and used by the statement run once in each of
  the group's `g` entries (the key `stmt(s0, o)` in entry `s`, for every `s` of the group).
- `µ` is owned by the statement run's message and used by the `c̃'` run.
- `sd` is owned by the `sd` run's output and used by the statement run.
- The header `"chronolog/mldsa65-batch/v1" ‖ u32le(n) ‖ 00 00` is `const` keys fixed per `n`.

## 2a. Binding each check to its group's key

Balance on `stmt(s0, o)` forces every entry of the group to carry, as its `tr`, the bytes the leader's `tr` run
squeezed: `tr_s = SHAKE256(pk_{s0}, 64)` for every `s` in the group. `D` hashes every entry's `tr` (the statement
format is unchanged). A verifier recomputes `D` from its triples, with `tr_s = SHAKE256(pk_s, 64)`. So an accepting
proof for that `D` gives `SHAKE256(pk_s, 64) = SHAKE256(pk_{s0}, 64)` for every member, hence `pk_s = pk_{s0}`
unless SHAKE256 collides.

A single-key proof for checks under different keys therefore needs a SHAKE256 collision. Either the statement
carries each check's own `tr`, and the one `tr` owner cannot balance two values, or it carries the leader's
`tr` for all, and then `D` differs from the verifier's (`tests/prove.rs`, `forged_single_key_batch_does_not_prove`).
This holds even when the member's signature verifies under the group's key: a group signature cannot be claimed
in `D` under another key.

Every other key-derived value a member consumes is the leader's by the bus: `Â` (§3) and `t̂1` (§5). So
signature `s` is verified against `pk_{s0}`, which is its own key. `prover::batch_for` refuses a single-key batch
whose keys differ before any witness is built.

## 3. ExpandA (`tables/sample.rs`)

There is one row per 3-byte candidate, 280 per polynomial (five SHAKE128 blocks), and one set of K·L
polynomials per key group. The bytes `b0..b2` are uses of the group's ExpandA stream.
- `b1 = lo4 + 16·hi4` and `b2 = lo7 + 128·top`, with ranges 4, 4, 7 and `top` boolean.
- So `cand = b0 + 2^8·b1 + 2^16·lo7` is FIPS 204 CoeffFromThreeBytes.
- `d = acc·(q−1−cand) + (1−acc)·(cand−q) = D0 + 4096·D1`, with `D0 < 2^12` and `D1 < 2^11`. This gives
  `acc ⇔ cand < q` (`|d| < 2^23`).
- `FIRST ⇒ cnt = 0` and `cnt' = cnt + acc` within a polynomial, so `cnt` counts the earlier accepted
  candidates.
- `act ⇒ 255 − cnt ≥ 0` and `¬act ⇒ cnt − 256 ≥ 0` (9-bit ranges, gated by `REAL`).
- `send = acc·act` owns `V(VBASE + cnt, lo, hi)` with count `−g·send`, `g` the key group size (a table
  constant: every group of a shape has the same size).

`cnt` increases by `acc` from row to row, and `send = 1` needs `acc = 1`, so at most one row of a polynomial
sends with a given `cnt`. The owned keys are therefore exactly `VBASE + 0..cnt_final ∩ [0, 255]`, each with
multiplicity `−g` or 0. The pointwise rows of the group's `g` signatures use each of the 256 keys `g` times, so
all 256 must be owned, and every use carries the owner's value. That holds iff the first 256 accepted candidates fall
within the 280, and then `Â_ij[k]` is the `k`-th accepted candidate, which is RejNTTPoly. A signature whose
ExpandA needs more than 280 candidates cannot be proven: completeness loss below 2^-100, no soundness impact.

## 4. Decoding `t1` and `z` (`tables/unpack.rs`)

- **`t1_decode`** (one set of rows per key group, over the leader's `pk` keys). Five `pk` bytes are split 2/6,
  4/4 and 6/2 with range checks, giving four 10-bit coefficients `t`. The row owns `V(key, 0, 2t)`, i.e.
  `t·2^13 = 2t·4096 ≤ q − 1`, canonical.
- **`z_decode`.** Five `sig` bytes give two 20-bit `u` (`b2 = lo4 + 16·hi4`). For `REAL` rows:
  - `u − 197 = x` and `1048379 − u = y`, with `x, y` as 12+8-bit limbs (so in `[0, 2^20)`). This gives
    `197 ≤ u ≤ 1048379`, i.e. `|γ1 − u| ≤ γ1 − β − 1`, which is **`‖z‖∞ < γ1 − β`**.
  - `γ1 − u + q·neg = zv`, with `neg` boolean and `zv` as 12/11-bit limbs. So `zv ≡ z (mod q)`, possibly
    non-canonical (`< 2^23`), which suffices (§5).
  - The row owns `V(key, zv limbs)`.

## 5. NTT and pointwise products (`tables/ntt.rs`)

**Inner-product gadget (`ip_constraints`).** It proves `Σ_t a_t·b_t = q·k + r` over ℤ with 12/11-bit limbs:

```
L0 = A0 − k0 − r0 − 4096·c0 = 0
L1 = c0 + A1 − k1 − 2046·k0 − r1 − 4096·c1 = 0
L2 = c1 + A2 − 2046·k1 = 0
with A0 = Σ a0b0,  A1 = Σ (a0b1 + a1b0),  A2 = Σ a1b1
```

Then `Σab − qk − r = L0 + 4096·L1 + 2^24·L2 = 0`.
- Every `V` value has limbs `< 2^12` and `< 2^11`, range-checked by its owner (sample, t1, z, mem, gadget
  outputs). Constants are preprocessed.
- Ranges:
  - `k0, r0 < 2^12` and `r1 < 2^11`;
  - `k1 < 2^12` for butterflies (T = 2, `k < 2^24`) and `< 2^14` for pointwise (T = 6, `k < 2^26`);
  - `c0 + 2 < 2^14` and `c1 + 2^12 < 2^14` (2^15 for pointwise).
- So `|L_i| < 2^28 < p/2`: the equations hold over ℤ.
- `r = r0 + 4096·r1 ≡ Σab (mod q)`, with `r < 2^23` possibly non-canonical.

Linear maps mod q only need congruence, and the final consumer (UseHint, §8) forces canonical form.

**Butterflies.** Each row uses `u, v` (stage `s`) and owns its two stage-`s+1` outputs `(c1·u + c2·v) mod q`.
The constants and keys are preprocessed per FIPS 204 Algorithms 41/42:
- forward: `(1, ζ)`, `(1, q−ζ)`;
- inverse: `(1, 1)`, `(ζ', q−ζ')`, with `256⁻¹` folded into the last layer.

Stage-0 inputs:
- forward `z` from `z_decode`;
- forward `t1·2^13` from `t1_decode` (once per key group, on the leader's keys);
- forward `−c` from `sib_mem`;
- inverse inputs from pointwise rows.

Each stage value is owned once, with count minus its uses: 6 for forward `ẑ_j` and `−ĉ` (the six rows `i`),
`g` for forward `t̂1_i` (row `i` of each of the group's `g` signatures), 1 otherwise. So every stage carries the
true NTT values mod q.

**Pointwise.** Row `(i, k)` of signature `s` uses its group's `Â_ij[k]` (j < 5) and `t̂1_i[k]` (keys of the leader
`s0`), its own `ẑ_j[k]` and `−ĉ[k]`, and owns `ŵ_i[k] = Σ_j Â_ij ẑ_j − ĉ·t̂1_i mod q`. After the inverse NTT this is
`w'_approx = A·z − c·t1·2^d` (Algorithm 8, line 9).

## 6. SampleInBall (`tables/sib.rs`)

`signs`:
- bytes 0..7 of the SampleInBall stream are bit-decomposed (boolean bits, `byte = Σ 2^k bit_k`);
- bits `0..48` are owned on `B` (count −1 each).

`sib_step` has one row per position byte `j` (bytes 8..135):
- `act`, `acc` and `sb` are boolean; `E = acc·act`; `act ⇒ REAL`.
- `FIRST ⇒ cnt = 0` and `cnt' = cnt + E`.
- `act ⇒ τ−1−cnt ≥ 0`, and `¬act ∧ REAL ⇒ cnt = τ`. So `act ⇔ cnt < τ` on real rows.
- With `i = cnt + 256 − τ`:
  - `E ⇒ i − j ≥ 0`;
  - `act ∧ ¬acc ⇒ j − i − 1 ≥ 0`.

  So a step is accepted iff `j ≤ i`, as in Algorithm 29.
- `E` uses the sign bit `B(sign key + cnt, sb)`. All 49 sign bits are owned once, so the accepted steps take
  exactly the values `cnt = 0..48`. This forces SampleInBall to **complete** within the 128 bytes. Otherwise
  no proof exists (completeness loss below 2^-100).
- **Memory accesses** for each accepted step at timestamps `3cnt + 1..3`. Each access reads
  `(addr, old, t_old)` with count +1, writes `(addr, new, now + dt)` with count −1, and checks
  `now + dt − 1 − t_old ∈ [0, 256)`:
  1. read `c[j] = v`, write `v`;
  2. read `c[i] = 0`, write `v`;
  3. read `c[j] = v`, write `±1` (`1 − 2·sb`).

`sib_mem`, per coefficient `x`:
- writes `(x, 0, 0)` with count −1;
- reads `(x, c[x], t)` with count +1;
- has `c[x] = pos − neg` (booleans, not both);
- owns `−c[x] mod q` as `V(neg, 2046·pos)`, i.e. `neg + (q−1)·pos`.

**Offline memory checking.** For one address, order its accesses by timestamp. Write timestamps are distinct,
because `cnt` strictly increases across accepted steps. Each read's write must be strictly earlier, and the
bus makes reads and writes a bijection. By induction, the first read consumes the initial write, the next
consumes the first access's write, and so on, and the final read consumes the last write. So every read
returns the latest write, and the final values are Algorithm 29's `c`: `c_i ← c_j; c_j ← (−1)^{h}`, including
`j = i`.

## 7. Hint decoding (`tables/hint.rs`, `hint`)

There is one row per index byte `y[idx]`, `idx < ω = 55`. Each row:
- uses the byte;
- carries the six cut bytes `y[ω+i]`, uses them once (head row), and copies them along the signature's rows.

Constraints:
- `cut_0 ≥ 0`, `cut_{i+1} − cut_i ∈ [0, 64)` and `ω − cut_5 ∈ [0, 64)`: **the cuts are monotone and at most ω**.
- `POLY_i` are booleans with `Σ POLY_i = act`, and `act ⇒ REAL`.
- `act ⇒ cut_{i−1} ≤ idx < cut_i` for its polynomial `i`.
- `¬act ∧ REAL ⇒ idx ≥ cut_5`. So active slots are exactly `idx < cut_5`, each in its polynomial.
- `¬act ⇒ y = 0`: **padding bytes are zero**.
- Same polynomial as the previous slot (`Σ POLY_i·PPOLY_i`) ⇒ `y − y_prev − 1 ∈ [0, 256)`: **indices strictly
  increase within a polynomial**.
- Each active slot owns `B(HINT + 256·i + y, 1)` with count −1.

These are exactly Algorithm 21's malformed-input checks. In `use_hint`, each coefficient `(i, k)` uses
`B(HINT + 256·i + k, 1)` with count `h ∈ {0, 1}`. Owners are unique (strictly increasing indices) and each
needs one use, so `h[i][k] = 1` iff `k` is listed for polynomial `i`.

## 8. UseHint and w1Encode (`tables/hint.rs`, `use_hint`)

There are two coefficients per row, each using `w = w0 + 4096·w1` from the inverse NTT (stage 8).
- `b = w − 2γ2·a`, with `a ∈ [0, 32)` and `16 − a − σ ∈ [0, 32)`. So `a ≤ 16`, and `a = 16 ⇒ σ = 0`.
- `σ` boolean, with `t = σ·(b − 1) + (1 − σ)·(−b) = t0 + 256·t1`, `t0 < 2^8`, `t1 ≤ γ2/256 − 1`. So
  `t ∈ [0, γ2)`, which gives `σ = 1 ⇒ b ∈ [1, γ2]` and `σ = 0 ⇒ b ∈ (−γ2, 0]`. Hence `b ∈ (−γ2, γ2]`,
  `σ = [b > 0]`, and `w = 2γ2·a + b ≤ q − 1`: **`w` is canonical**, equal to the true value.
- This is Algorithm 36 (Decompose).
  - For `a < 16`: `(r1, r0) = (a, b)`.
  - For `a = 16`: `r1 = 0`, `r0 = b − 1 < 0`, and `σ = 0` matches its sign.
- `g = h·(2σ − 1)`, and `d = a + g − w1'` satisfies `d(d − 16)(d + 16) = 0` with `w1' < 16`. So
  `w1' = (a + g) mod 16`, which is Algorithm 40 (UseHint), including the `a = 16` wrap.
- The row owns the w1Encode byte `w1'_0 + 16·w1'_1` (Algorithm 28, 4-bit packing), used by the `c̃'` run.

## 9. Closing the verification equation

The `c̃'` run hashes `µ ‖ w1Encode(w1')` with SHAKE256 to 48 bytes. Its output uses the 48 `c̃` keys, which the
`sd` run owns from the signature. Balance forces **`c̃' = c̃`**, Algorithm 8, line 13.

Together with:
- §4, the `‖z‖∞` bound;
- §7, a well-formed hint (the count bound `≤ ω` is the cut bound);
- §3, §5 and §6: `A = ExpandA(ρ)`, `c = SampleInBall(c̃)` and `w'_approx = A·z − c·t1·2^d`;
- §8, `w1' = UseHint(h, w'_approx)`;

this is exactly Verify_internal accepting `(pk, µ, sig)`. The lengths are fixed by the layout (1952 / 3309).
§2 binds `(tr, µ, sd)` of every signature, in order, into `D`.

## 10. Residual assumptions

1. Assumption K (`p3-keccak-air`), and the soundness of `p3-lookup` (LogUp with bounded counts),
   `p3-batch-stark`, `p3-fri` and the hiding PCS as implemented. `p3-fri` and `p3-merkle-tree` are
   vendored 0.8.0 (`vendor/`), patched only to release the salt RNG's lock before parallel work (the
   `chronolog:` comments). The values drawn and the proofs are unchanged.
2. Fiat–Shamir over the Poseidon2 duplex challenger (random-oracle model), and Poseidon2 collision resistance
   for the Merkle commitments (124 bits for 8-element digests).
3. The FRI soundness regime. "Conjectured" means the random-words conjecture (2025/2010). "Proven" is
   round-by-round soundness in the unique- or list-decoding regime (2024/1553, the Johnson MCA bound of
   2026/2056), as composed by `p3-security`.

### Security of each parameter set

Bits at n = 3, from `cargo run --release --example security -- 3 <log_blowup> <zk>`. The grinding column is
the bits at each of the query, lookup, batch-combination and out-of-domain challenges.

| set | id | use | blowup | queries | grinding | conjectured | proven |
|---|---|---|---|---|---|---|---|
| zk-b2 | 1 | **default, hidden data** | 4 | 50 | 16 | 100.2 | 66.0 |
| zk-b3 | 2 | hidden, smaller proofs | 8 | 34 | 16 | 99.2 | 67.0 |
| public-b2 | 3 | public, smaller proofs | 4 | 50 | 16 | 101.2 | 66.0 |
| public-b1 | 4 | **default, public data** | 2 | 100 | 16 | 102.2 | 65.9 |
| zk-b2-ha | 5 | high assurance, hidden | 4 | 120 | 20 | 100.2 | 100.2 |
| public-b2-ha | 6 | high assurance, public | 4 | 120 | 20 | 101.2 | 101.2 |

**What the defaults rely on.**
- The defaults are about 100 bits only under the conjecture in 3.: FRI's random-words (up-to-capacity
  proximity gaps) conjecture.
- What is proven for them, without that conjecture, is about 66 bits.
- The high-assurance sets reach about 100 bits by proof alone (unique-decoding regime), at about 2.4 times
  the queries.
- The envelope records the set's id, so a verifier knows which guarantee a proof carries. Relabelling a
  high-assurance proof as the default fails (`tests/prove.rs`).
- Both sets with the same hiding mode and blowup share a pinned key, because queries and grinding do not
  change the preprocessed data.
- The envelope (`CLMLDSA\x02 ‖ set id ‖ shape kind ‖ u16le n ‖ proof`) also records the shape kind: 0 for
  distinct keys, 1 for one key. The verifier takes the pinned key for (set, kind, n). At n = 1 both kinds are the
  same layout and share a key. Either kind proves the statement about `D` above, so the kind adds nothing a
  verifier must trust. Relabelling a single-key proof as distinct selects other preprocessed data and fails
  (`tests/prove.rs`).

**Why about 100 bits.** At every set the conjectured level is capped near 100 bits by FRI's commit-phase
term over the 123-bit extension field. More queries do not raise it.

## 11. Tests that exercise this argument

- `tests/prove.rs`:
  - a debug build runs the constraint checker and `check_lookups`;
  - tampered trace cells do not prove;
  - an independent verifier setup and the pinned keys verify the envelope; wrong digests, flipped bytes and a
    swapped mode are rejected.
- `tests/adversarial.rs`: honest-signer control. Each of the following is rejected by the reference for exactly
  its intended reason and does not prove:
  - `z` norm violation (`c̃` still matching);
  - wrong message;
  - wrong `c̃`;
  - a well-formed but wrong hint;
  - nonzero hint padding, a duplicate hint index and out-of-order hint indices (`c̃` still matching under
    lenient decoding).
- `tests/reference.rs` and `tests/vectors.rs`: the reference module against `ml-dsa` 0.1.2, ACVP and noble
  vectors; every accepted vector proves.
- `tests/differential.rs`: the AIR's verdict (all constraints on all rows, all buses balanced, over the
  cheating prover's witness) equals `ml-dsa`'s on 357 cases: 48 random keys, each valid and with flips in
  `c̃`, `z`, hint indices, hint cuts and the public key, plus another message; the ACVP external-µ set; the
  noble vectors. 57 are accepted and 300 refused.
- `tests/prove.rs`, single-key shape:
  - a batch of three signatures by one key proves and verifies (independent and pinned verifiers), and the proof
    does not verify as a distinct-key proof;
  - a batch with a second signature under another key B is refused by `batch_for` and does not prove, whether
    the statement carries B's `tr` or the group's;
  - a group signature claimed under B (`(pk_B, µ, sig_A)`), verified against the group's key with B's `tr` in
    the statement, does not prove: this is the case only §2a refuses;
  - the envelope refuses unknown shape kinds and sizes.
- `tests/differential.rs`, single-key shape: 108 batches of three signatures by one key, one of them mutated as
  above, replaced by another key's valid signature, or claimed under another key. The cheating prover verifies
  every signature under the group's key and states each check's own `tr`. The AIR's verdict equals the AND of
  the reference verdicts and of "every check is under the group's key".
- `tests/vk.rs`: every accepted parameter set has a pinned key for both shape kinds at n = 1..16 (one key at
  n = 1 is the distinct layout), and fresh setups reproduce a sample.
