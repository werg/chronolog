# Computing on encrypted data

Status: design. Of it there are the core of the crate (`rust/he/src`), the independent reference in Python (`rust/he/ref`) and three TLA+ models (`specs/tla/Keyholder*`). The program of the `he` topic, `he-seal`, `he-eval`, the TypeScript package and the contracts are not built; they can be, in parallel, from this text. Where a number is an estimate and not a measurement it says so: **[est.]**. Nothing here has been reviewed by a lattice cryptographer. A review comes before anything of value rests on it (§17).

What it adds to Chronolog:

1. **Sealed entries and sealed fields that open by themselves** once their time is closed: one step instead of commit and reveal, with no bond and nobody who has to come back.
2. **Secrets that open on a condition**: a row that becomes final, a time. Sealed cells, escrowed disclosure, time capsules.
3. **Sums, tallies and small products over inputs that nobody sees**, with only what a program names ever decrypted: secret ballots, uniform-price auctions in which only the fills come out, private statistics.
4. **Encrypted scoring under a person's own key**, for agents and search, with no committee at all.

All four rest on one small integer-only crate, `chronolog-he`, and on one ceremony that gives a set of keyholders their seeds.

**Open, and for the owner to decide: who the keyholders are** (R1 in §18). This text says what a roster does, and not who is in it.

---

## 1. In short

- **One seed set, two kinds of key.** The keyholders of an epoch share seeds by replicated secret sharing (§5). From them come *labelled keys* (§6), whose secret is published once their condition holds, and *computation keys* (§8), of which only chosen coefficients of chosen ciphertexts are ever decrypted. Sealing needs only the first kind, and the first kind needs no smudging, no proofs and no per-ciphertext decryption.
- **Keyholders are `n = 3f + 1` seats, `n ∈ {4, 7, 10, 13}`, default 7.** Any `f` of them learn nothing. Any `f + 1` can decrypt. **Whatever seats say counts once `f + 1` of them have said the same** (§5.5). That is the only rule by which anything is settled, so there are no proofs on the keyholders' side, and the one dispute is about a box in the ceremony, which a program can open.
- **Every ciphertext that a user contributes to a computation comes with a proof** that it is an honest encryption of a plaintext that satisfies a stated predicate (§9). Without it one crafted ciphertext reveals the whole key (§2.3). The proof is a `wasm-native` proof of a run of `he-seal`, a pinned module that runs the same encryption code as every client. Ciphertexts that subsets compute need no proof.
- **The scheme is BGV over RNS with NTT primes, `t = 2^16`, coefficient encoding,** and worst-case noise bounds that are integers carried in every ciphertext and checked before every operation and every decryption (§8.4). Primes are below 2^31, so every product fits in 64 bits in WebAssembly.
- **Ciphertexts are content, evaluation is a WASI derivation, programs see results.** A ciphertext has 104 KiB or more. It lies in content and is known by its hash. Keyholders and auditors run the derivation `he-eval`. What a program gets is rows with the decrypted integers (§10).
- **Keys are bound to one program.** A computation key names the topic and program that may ask for decryptions (its *scope*), how many coefficients may ever be decrypted (`dmax`), how many jobs it serves and how long it lives. All of that is in the key's id. The smudging noise follows from `dmax`, so that all decryption shares of a key together are within statistical distance 2^-41 of shares that carry no information (§8.6).
- **Keyholders work in a domain of its own, one for each circle of readers** (§12). They fold the domains that they serve and say there what they saw. What comes out of it is shown elsewhere as a row, under the same `f + 1`. No domain reads another.

---

## 2. Threat model and honest limits

### 2.1 Who is trusted with what

| Party | May | Is trusted not to |
|---|---|---|
| Keyholders of an epoch (`n = 3f + 1`) | be offline, up to `f` of them; lie, up to `f` of them | collude with more than `f` in one epoch. **Both secrecy and the correctness of results rest on this.** `f + 1` corrupt keyholders decrypt everything under the epoch's keys and can post false results |
| Contributors of ciphertexts | be arbitrary and malicious | nothing. Their proofs are checked, and a job names no input whose content is not there (§10.1) |
| Programs that ask for keys and jobs | ask for anything within their scope | nothing by others. People who contribute trust the program that the key is scoped to: what it releases, it releases |
| Authors of sealed entries and boxes | be arbitrary and malicious | nothing. What does not open is void |
| Members who replay and vote | anything Chronolog allows them | nothing beyond Chronolog's own assumptions. They learn only what is revealed |
| The service, the network | see everything that is sent | nothing |
| A server that answers a person's encrypted query | see the query encrypted, answer anything | **what the person does next** (§8.9) |
| A quantum adversary | exist | nothing: RLWE, ML-KEM-768, SHA-256 and BLAKE3 only, and the proof system is hash-based |

Liveness needs `2f + 1` keyholders online and honest. If more than `f` are away, sealed windows wait and jobs wait. Nothing is decided differently.

### 2.2 What this does not give

- **No protection once `f + 1` keyholders collude.** This is what any threshold scheme gives. Seeds are erased with their epoch (§5.8), so a later collusion cannot read what was sealed or encrypted under keys that were erased before.
- **Keyholders are few.** Replicated sharing costs `C(n, f)` secrets, so `n` stays at 13 or below (§4.5). A roster of that size drawn at random from members is not safe: with 5% of members corrupt, 7 drawn seats have more than 2 corrupt ones with probability 3.8·10^-3 per draw, and 2.6·10^-2 with 10% corrupt. So with this scheme somebody has to say who the seats are. That stands against "never a fixed list of operators" and **is not decided here** (§18, R1).
- **A result is the word of `f + 1` keyholders.** Anybody with the content can check that the evaluated ciphertexts are the right ones (`he-eval`), and that the posted shares add up to the values. Whether a share is right only those with its seed can say. Nobody can run the whole of it again, and nothing on the log checks it before it counts.
- **No receipt-freeness.** A voter can prove how they voted by showing their coins. Coercion is not defended.
- **Metadata stays visible** to the readers of the domain: who contributed, when, to which job, and the size of everything.
- **Adaptive corruption inside an epoch is not defended** beyond the bound `f`. Keyholders are known while they serve.
- **Differencing is the program's business.** The keyholders enforce scope, `dmax`, the number of jobs and a least number of contributions. Whether two releases together say more than each alone is decided by the program that the key is scoped to.
- **No bootstrapping, no CKKS, no depth beyond one multiplication, no comparison of encrypted numbers.** §3 says why.
- **The proof system is young.** `wasm-native` is Chronolog's own and "nobody outside has reviewed it yet" (docs/WASM_NATIVE_PROOFS.md). Its cost for `he-seal` is estimated, not measured (§9.4).

### 2.3 Why contributed ciphertexts need a proof

"Decrypt only what the program produced" is not enough once a program adds up ciphertexts that others brought. Take BGV with public key `b = −a·s + t·e`. The pair `(c0, c1) = (0, t')` with a constant `t'` decrypts to `c0 + c1·s = t'·s`. For `t' = 1` the noise is `s` itself and the message is `s mod t`. Added to a tally of honest ballots, it puts `s` into the result, and anybody who knows the honest sum (or tries the few candidates) reads the key. Smudging does not help: the leak is in the message, not the noise. Rounding to one bit per coefficient does not help either: two crafted ciphertexts give sign and size of every coefficient of a ternary secret.

So every ciphertext that enters a computation key's jobs is one of two kinds:

- **made by the keyholders' subsets**, deterministically from their seeds and public inputs, and taken on `f + 1` identical posts (a subset always has an honest member among `f + 1`), or
- **brought by a user with a proof** that it is `encrypt(pk, m; seed)` for some seed and a plaintext `m` that satisfies the predicate which the program demands of them (§9).

Labelled keys need neither: their secret is published anyway, so a crafted sealed entry leaks nothing that will not be public, and it fails to open (§6.5).

---

## 3. Choices and what was rejected

| Question | Chosen | Rejected, and why |
|---|---|---|
| Library | **Own crate** `chronolog-he`, `no_std` + `alloc`, integer-only, about 5,000 lines **[est.]** | *Poulpy* (Apache-2.0): promises identical bits, builds for wasm32, but its formats are 0.x and change, its `mhe` is passive and all-of-n, and it has no labelled keys, no RSS, no bound tracking as a protocol object. *fhe.rs* (MIT): BFV only, no wasm CI, `mbfv` "must not be used in production". *TFHE-rs* and `tfhe-ntt`: Zama's patent licence and pre-quantum proofs. Byte formats and seeded derivations here are protocol: they need one owner and an exact text, which is this. Poulpy, fhe.rs and node-seal stay useful as differential oracles at the level of decrypted values (§16.3) |
| Scheme | **BGV**, coefficient encoding, `t = 2^16`, every prime `≡ 1 mod 2^16` | *BFV*: its multiplication in RNS needs BEHZ or HPS scaling (HPS uses floating point), which is the hardest part to get exactly right. BGV's multiplication is a tensor in the NTT domain plus key switching, and modulus switching is exact integer code. With `q_i ≡ 1 mod t` no switch rescales the plaintext. *Slots*: need `t ≡ 1 mod 2N` and Galois keys for rotations; coefficient encoding gives dot products and single-coefficient decryption without any of that |
| Bootstrapping, CKKS | **none** | Bootstrapped FHE replayed by members costs seconds to minutes per operation per member; CKKS decryptions leak keys unless flooded, and its encoding is floating point |
| Threshold | **Replicated secret sharing** (RSS) over `n = 3f + 1`, subsets of size `2f + 1` | *Shamir*: Lagrange coefficients multiply the smudging noise and need a verifiable sharing of lattice secrets; no reviewed code exists for the asynchronous variants of 2026. *All-of-n MHE* (Poulpy, Lattigo): one absent party stops everything and one malicious party cancels the key |
| Robustness | **`f + 1` identical posts per subset** | *Equality among "members of A"* as the sketch had it: a corrupt dealer can give two honest members different seeds, and corrupt members can then back both values. Commitments to seeds (§5.4) and the `f + 1` rule close that |
| Seeds | **One dealer per subset**, a public commitment, a box to each other member, opened on complaint | *Everybody contributes, commit then reveal*: all members of a subset learn its seed anyway, so joint randomness adds nothing to secrecy. A corrupt dealer can only pick a seed that the adversary knows already (§5.9) |
| Relinearisation key | **The two-round multiparty protocol** of Mouchet et al. (2021), with each subset as one virtual party | *Cross terms `s_A·s_B` encrypted by members of `A ∩ B`*: it works mathematically (the sum of encryptions of `P·w_j·s_A·s_B` is a relinearisation key), but it takes `S(S+1)/2` full ciphertexts per digit: about 430 MB for `n = 7` **[est.]**, against 78 MB for the two rounds |
| Seeds of windows | **one `PRF` for each window, revealed when somebody wants it** | *A hash chain over the day*, in which one reveal opens all earlier windows: it opens also what nobody asked for, makes the program hash thousands of steps to compare two reveals, and opens later windows early if the length of windows changes during a day |
| Where keyholders post | **a domain `he` for each circle of readers** (§12.1) | *A topic of the authority domain*: that one holds no topics, and everybody who may read rights would read every tally |
| Resharing at a change of keyholders | **none: new keys.** Labels are re-sealed to the successors (§6.7); computation keys finish under their own keyholders | Resharing an RSS secret makes the new shares sums of old ones, so they are no longer short and the noise bounds fail. Key switching a live ciphertext to new keyholders needs flooding that no parameter set here can carry |
| Proof of well-formedness | **`wasm-native` proof of `he-seal`** | A *lattice sigma protocol* (LNP22) or *Ligero*: smaller and faster, but a second proof system to write and review; kept as the fallback if §9.4's measurement fails. *Zama's proof*: pre-quantum |
| Host word `ring` | **not now** (§14.4) | It speeds replay, which is cheap already; the cost is in proofs, where a host word does not exist |
| PIR | **not in this crate** (§13.8) | A PIR server is not replayed, so it needs no determinism, and home-made PIR has failed in public |

---

## 4. Notation, primitives and parameters

### 4.1 Rings, integers, representatives

- `R_q = Z_q[X]/(X^N + 1)`, `N` a power of two. A polynomial is its `N` coefficients, index 0 first.
- For odd `q`, `[x]_q` is the representative of `x mod q` in `[−(q−1)/2, (q−1)/2]`. For `t = 2^16`, `[x]_t` is the representative in `[−2^15, 2^15 − 1]`.
- `‖x‖∞ = max |x_j|`, `‖x‖_1 = Σ |x_j|`, over centered coefficients.
- RNS: a polynomial modulo `Q = q_0·…·q_{L−1}` is stored as its `L` residue polynomials, prime 0 first. The *level* of a polynomial is how many primes it uses, always a prefix `q_0 … q_{level−1}`.
- All integers on the wire are little-endian. `u16le`, `u32le`, `u64le` are 2, 4, 8 bytes.
- Rust `u128` is allowed: it compiles to 64-bit instructions in WebAssembly. No floats anywhere in the crate; its wasm builds must pass the runner's `forbidFloats` admission.

### 4.2 Hashes and tags

Every hash in this document is BLAKE3, in three forms, following the pattern of `member-secret.ts`:

```text
T(tag)          = BLAKE3( utf8("chronolog/he/v1/" ‖ tag) )                 32 bytes
H(tag, x)       = BLAKE3-keyed( key = T(tag), x )                          32 bytes, for public data
PRF(k, tag, x)  = BLAKE3-keyed( key = k, T(tag) ‖ x )                      32 bytes, k secret (32 bytes)
XOF(tag, x), PRFX(k, tag, x)                                                the same, read as BLAKE3's extendable output
```

`x` is always a concatenation of fixed-width fields and of variable fields, each of these preceded by its `u32le` length unless it is the last field. §11.3 lists every tag. SHA-256 appears where Chronolog already uses it (content ids `cas:sha256-…`, entry and fact ids, the statements of proofs) and for ML-KEM keys and ciphertexts (§5.1, §5.3). ML-KEM-768 is FIPS 203, with the seed form that `packages/crypto` keeps.

A domain of Chronolog is a name. Where a hash or a record needs 32 bytes for one it is

```text
domainId(D)  = H("domain", logId[32] ‖ utf8(name of D))
```

### 4.3 Samplers

All samplers read a byte stream, in order, and are deterministic functions of it.

| Sampler | Exact rule |
|---|---|
| `UniformNTT_q(stream)` | for each of the `N` outputs: read 4 bytes, `x = u32le & (2^w − 1)` with `w = bitlen(q)`; if `x < q` emit it, else read again. The outputs are NTT-domain values |
| `Ternary(stream)` | read a byte `b`. If `b ≥ 243`, skip it. Otherwise emit `d_k − 1` for `k = 0..4`, where `d_k = ⌊b / 3^k⌋ mod 3`. Stop at `N` coefficients; digits beyond the last one needed are dropped |
| `Cbd21(stream, count)` | for each coefficient read 6 bytes as a 48-bit integer `z`; emit `popcount(z & (2^21−1)) − popcount((z >> 21) & (2^21−1))`. Bits 42 to 47 are unused. `‖·‖∞ ≤ 21`, variance 10.5 (σ ≈ 3.24) |
| `Smudge(stream, b, count)` | for each coefficient read `⌈(b+1)/8⌉` bytes as an integer `z`, keep its low `b + 1` bits, emit `z − 2^b`: uniform on `[−2^b, 2^b − 1]` |
| `Capped(S, cap, k, tag, x)` | for `c = 0, 1, …`: `y = S(PRFX(k, tag, x ‖ u32le(c)))`; return the first `y` with `‖y‖_1 ≤ cap` |

The ℓ1 caps make worst-case bounds tighter without leaving the distribution in any way that matters: each cap lies 8 standard deviations above the mean, so a resample happens with probability below 10^-15.

| `N` | `L_s` (cap of a ternary secret) | `L_e` (cap of a `Cbd21` error) |
|---|---|---|
| 1024 | 804 | 3,137 |
| 4096 | 2,973 | 11,538 |
| 8192 | 5,803 | 22,484 |

`L_s = ⌈2N/3 + 8·√(2N/9)⌉`, `L_e = ⌈N·E|X| + 8·√(N·Var|X|)⌉` for `X ~ Cbd21`, `E|X| = 2.5701`, `sd|X| = 1.9735`.

Secret-dependent code (samplers for secrets and errors, NTT of secrets, decryption, decoding) has no branch and no memory access that depends on a secret value. Rejections depend only on stream bytes that are then discarded.

### 4.4 NTT, packing

The NTT of `a ∈ R_q` for `q ≡ 1 mod 2N` is defined as

```text
NTT(a)_k = Σ_{j=0}^{N−1} a_j · ψ^{(2·brv(k) + 1)·j}  mod q,      k = 0..N−1
```

with `brv` the reversal of `log2 N` bits and `ψ` the **smallest integer `x > 1` with `x^N ≡ −1 (mod q)`**. This is the ordering of ML-KEM and ML-DSA. Pointwise products in this domain are negacyclic products. Any algorithm may be used; only the values count, each in `[0, q)`.

`pack_w(v)`: the values, each `< 2^w`, written one after the other in `w` bits, least significant bit first, into bytes least significant bit first. `N·w` is always a multiple of 8 here. A reader refuses any value `≥ q` (not canonical).

### 4.5 Parameter sets

| Set | Use | `N` | Primes (bit length) | `ψ` of each | `log2` of the modulus | Bound of the 2024 guidelines (ternary secret, σ = 3.2) |
|---|---|---|---|---|---|---|
| **L10** | labelled keys, sealing | 1024 | `q = 67104769` (26) | 195478 | 26.0 | 27 |
| **B12** | computation keys, additive | 4096 | `67043329, 65929217, 65077249, 64946177` (26 each) | 21389, 17863, 29916, 33917 | 103.9 | 106 |
| **B13** | computation keys, one multiplication | 8192 | `Q`: `1073479681, 1072496641, 1071513601, 1070727169, 1069219841` (30 each); special `P = 2147352577` (31) | 32138, 25310, 107122, 111642, 392486; `P`: 44302 | 181.0 with `P` | 214 (202 in the older quantum table) |

All primes were checked prime. L10's `q ≡ 1 mod 2048`; every B12 and B13 prime `≡ 1 mod 65536`, so `≡ 1 mod 2N` and `≡ 1 mod t`. Secrets are ternary, errors `Cbd21`, as the guidelines assume. The secret of a key is a sum of subsets' secrets (§5.6), which is at least as hard; what an adversary with `f` seats faces is one subset's secret, ternary, under its own RLWE sample. **To do in phase 0:** run the lattice estimator on each set, with the hidden subset's ternary secret and the actual `Cbd21`, and record the result here.

Plaintext modulus: `t = 2^16` for every threshold key. A single-person key (§8.9) may choose `t ∈ {2^16, 2^24, 2^32}`.

**Keyholder counts.** `S = C(n, f)` subsets. A member holds `C(n−1, f)` seeds.

| `n` | `f` | `S` | seeds per member | L10 worst noise / bound `⌊q/4⌋` |
|---|---|---|---|---|
| 4 | 1 | 4 | 3 | 2^16.3 / 2^24.0 |
| 7 | 2 | 21 | 15 | 2^18.7 / 2^24.0 |
| 10 | 3 | 120 | 84 | 2^21.2 / 2^24.0 |
| 13 | 4 | 715 | 495 | 2^23.8 / 2^24.0 |

`n = 16` does not fit L10 (2^26.4). **Default `n = 7`.** What a key has room for is what §8.7 gives and nothing else: B12 with `n = 13` adds 40 ciphertexts at `dmax = 64` and 2 at 1,024, and B13 with `n = 10` has room for 27 products at `dmax = 16` and for one at 128.

**Drawn committees** (probability that more than `f` of `n` drawn seats are corrupt, each independently with probability `p`):

| `p` | `n = 4` | `n = 7` | `n = 10` | `n = 13` |
|---|---|---|---|---|
| 0.01 | 5.9·10^-4 | 3.4·10^-5 | 2.0·10^-6 | 1.2·10^-7 |
| 0.05 | 1.4·10^-2 | 3.8·10^-3 | 1.0·10^-3 | 2.9·10^-4 |
| 0.10 | 5.2·10^-2 | 2.6·10^-2 | 1.3·10^-2 | 6.5·10^-3 |

---

## 5. Keyholders and their seeds

### 5.1 Roster and epoch

A seat of a roster is one device with its ML-KEM-768 wrap key, its *keyholder device*: seeds should not spread over all of a person's devices. An **epoch** is a whole number of UTC days (`86,400,000` ms each) with a fixed roster. The record `HeEpoch` (§11.1) has its number, the seats, `f`, the days, `tailDays` (default 7: how long its keyholders go on serving its labels and keys after it ends), `beginsMs` (when its seats begin the ceremony, some days before the first day) and `turnMs` (default 600,000: how long they wait for a dealer, §5.4).

The epochs stand in the config of the `he` program (§12.1), with rising numbers and days that do not overlap, and change as any program changes: by a rebind. So there is no right `keyholder`. A program is told an entry's author and no rights, and looks the author up in the roster: an entry for seat `i` counts only if seat `i`'s device signed it. What an epoch was when its ceremony began is kept in the state, and no later config changes it.

- **No epoch begins, or gets ready, that shares a day with a ready one.** So each day has one epoch in force at most, whatever later configs say.
- **A ready epoch stays in the config until a day after its tail.** The program reckons from the config how much work an entry may make, before it sees any state. If a larger committee is taken out too early, entries for it may be stopped for lack of fuel; nothing false comes of it. The preset that changes the config refuses that.
- **One that failed, or is not ready, may be taken out at once,** and has to be before another with the next number takes its days.

```text
rosterDigest = H("roster", u8(f) ‖ for each seat in order: seatId[32] ‖ SHA-256(ek)[32])
eid          = H("eid", domainId(the he domain)[32] ‖ u64le(epochNumber) ‖ rosterDigest)
```

Seats are numbered `0..n−1` in ascending order of their seat ids. Every `ek` passes the check of FIPS 203 §7.2, or the record is refused. `eid` names the log and the `he` domain through `domainId`: two such domains of one log never share a label or a key, even with the same roster.

### 5.2 Subsets

The `f`-subsets `F` of `{0, …, n−1}`, each as an ascending tuple, in lexicographic order, get ranks `r = 0 … S−1`. Subset `A_r` is the complement of `F_r`, ascending, `|A_r| = 2f + 1`.

- Any `f` seats miss at least one subset: the complement of any `f`-set containing them. So `f` seats never know all seeds.
- Any `f + 1` seats meet every subset. So `f + 1` honest seats can always act for all of them.
- Two subsets meet in at least `f + 1` seats.

The members of `A_r` are its **dealers**, in cyclic order from `A_r[r mod (2f+1)]` on. Each has one turn at most, and convicted seats have none any more (§5.4).

### 5.3 The box

A member `i` of some subsets sends another member `j` their seeds in one box. The box can be opened publicly by revealing the encapsulation coins, which is how a complaint is settled in the `he` program without trusting either side.

```text
coins      = 32 random bytes, kept by the sender until the epoch is ready, then erased
(kemct, ss) = ML-KEM-768.Encaps_internal(ek_j, coins)                       FIPS 203, deterministic in coins
ctx        = eid[32] ‖ u16le(i) ‖ u16le(j) ‖ u16le(k)                        k = number of seeds, 1 to S
body       = seed_{A_1} ‖ … ‖ seed_{A_k}                                     ascending rank
ct         = body ⊕ first 32k bytes of XOF("box-stream", ss ‖ ctx)
tag        = H("box-mac", ss ‖ ctx ‖ SHA-256(kemct) ‖ ct)
box        = kemct[1088] ‖ ct[32k] ‖ tag[32]
```

`j` opens with `ss = ML-KEM-768.Decaps(dk_j, kemct)`. Anybody given `coins` recomputes `kemct` and `ss` and opens it the same way. Sealing to an `ek` that fails the check of §5.1 is refused, and is no reason to stop a program.

### 5.4 The ceremony, as entries

All entries are facts of the `he` topic, signed by the seat's device (§12). **The program never decides that somebody was too late.** The time it is told may be a date that an author wrote (§12.5), and a corrupt seat could then date a complaint so far back that an honest dealer's time to answer is over before anybody saw it. So a wait ends as everything else is settled, by `f + 1` seats (`HePass`). A seat says it only when by its own clock `turnMs` has gone by since it saw closed what the dealer has to answer, and it holds no answer, closed or not. Among `f + 1` is an honest one, so a dealer that answers in time is never passed over, whatever dates corrupt seats write.

1. **Deal** (`HeDeal`). At `beginsMs`, by the clock of each seat, every subset's first dealer has its turn. The dealer posts for subsets `A` whose turn it has, all of them as a rule, `C_A = H("seed-commit", eid ‖ u16le(rank) ‖ seed_A)`, and one box for each other seat that is in one of them, with the seeds of those that both are in. A deal counts whole or not at all: each rank is one that this seat may deal now, and there is a box of the right length for each seat that is owed one and for nobody else. A seat numbers its deals `0, 1, …`, so a box has a name: `(dealer, deal, to)`. **The program keeps the commitments of a deal and `H("box", box)` of each box until the epoch is ready,** also of subsets that are dealt again meanwhile.

   If no deal comes, `f + 1` passes for a subset and its dealer give the turn to the next one. Until then a late deal still counts. Nobody is convicted for it: an absent seat is one of the `f` that the committee tolerates.
2. **Check** (`HeCheck`). Once all its subsets are dealt, seat `j` opens its boxes and holds every seed against its commitment. If all are right it posts `seen = H("seen", eid ‖ all commitments of subsets containing j, ascending rank)`, and the program, which works out the same, takes the check. It vouches for these commitments and no others: when one of them is replaced, the checks of that subset's members lapse, and they check again.
3. **Complain** (`HeComplain`): of a box that does not open, or has a seed that is not the committed one. It counts only of a box that was addressed to who complains, only while one of its subsets still stands as it was dealt there, and **only before the epoch is ready**.
4. **Open** (`HeOpen`). The accused dealer posts the box and its `coins`. The program takes only the box whose hash it has, and opens it. **It judges the whole box as it was dealt:** every seed in it against the commitment of that deal, whether its subset still stands or was voided by another complaint since. Otherwise a complaint of a wrong seed would convict the honest seat that made it, once that subset is gone.
   - `kemct` is not what the coins give, the tag is wrong, or a seed does not match its commitment: **the dealer is convicted**;
   - everything is right: **the complainer is convicted**;
   - no opening, and `f + 1` passes for this complaint: **nobody is convicted**. Whoever is silent may be honest and away.

   In all three cases every subset of that box that still stands is *voided*, since its seed is public, or may never reach a member, and the next dealer has its turn. A complaint falls away undecided when none of its box's subsets stands any more. When a dealer is convicted nobody waits for it any more: its turns pass at once, and a complaint of a box of its, open already or made later, voids at once what stands of that box. Nobody is convicted by that, rightly complained or not: it takes only deals of a corrupt seat, which has no turn again. Its other deals stand.
5. **Ready**: every subset is dealt, **no complaint is open**, and at least `n − f` seats have a check that stands. Of these, `f + 1` or more are honest, and any `f + 1` seats meet every subset: so each subset has an honest member with its seed. From then on nothing voids a seed, for keys and labels rest on them.
6. **Hand on** (`HeLack`, `HeHand`). After that a seat may still lack a seed: its box was wrong and it found out too late. It posts the ranks it lacks. Members of those subsets that hold the seeds answer with a box of §5.3 from themselves, in the order of their seat numbers and a minute apart, until the lack is gone. The seat holds each seed against its commitment, so a wrong answer is as none, and then posts its `HeCheck`, which ends the lack. Nobody learns a seed by it that they were not owed: the program takes a lack only of subsets that the seat is in, and an honest member looks at that again. A seat that was away needs none of this: its boxes lie in the log.
7. **Erase**: each dealer erases its box coins at ready. Each seat keeps only its `C(n−1, f)` seeds.

What a convicted seat posts is ignored for the rest of the epoch, and its check is none. The conviction is a row for governance. If more than `f` seats are convicted, or a subset has no dealer left, the ceremony has failed (`failed`, §12.3), and there has to be an epoch with the next number. With `2f + 1` honest seats present throughout that does not happen. A subset has `2f + 1` turns. At most `f` of them are of seats that are corrupt or away. An honest dealer that is there is not passed over, and its deal is voided only by a complaint that convicts who made it, so at most `f` times.

**What `turnMs` has to cover:** the time by which one seat sees an entry closed later than another, and then the dealer's answer on its way to all. With closing in seconds the default leaves much room. If the log or the network stands still for longer, honest dealers can lose turns. That convicts nobody and gives away no seed. At worst the ceremony fails and is held again.

Sizes: a box has `1,120 + 32k` bytes. For `n = 7` a dealer deals 2 to 4 subsets and a Deal entry has up to 6 boxes of a few seeds, about 7 KB; for `n = 13` it deals 55 subsets, 12 boxes of about 37 seeds, about 30 KB.

### 5.5 The rule of `f + 1`

Whenever every member of a subset `A` is to compute the same bytes from `seed_A` and public inputs, each posts its value, or its digest. **The value of `A` is settled once `f + 1` members of `A` posted the same bytes.** At most `f` seats are corrupt, so `f + 1` posters include an honest one, and all honest members hold the same seed (§5.4): a settled value is the correct one, and at most one value settles. What all seats say together (a sum, a job's header, a row they saw) is settled the same way among all `n`, on the whole of the post but its `seat`.

Four things make it work, and hold for every post:

- **A seat backs only what it computed or saw itself.** It never repeats what others posted.
- **`f + 1` and not more.** With `2f + 1` needed, one silent seat would stop everything.
- **Bytes that a digest stands for are declared content of the same entry.** A log orders an entry once its content is there, so what was settled can be had. A seat leaves out the subsets that are settled already, so there are `f + 1` copies of each and not `2f + 1`.
- **Posting once.** A seat's first post on a subject counts. An entry that the program refused is no post. If it differs from what settles, it is a signed contradiction, and the program keeps it (`dissent`, §12.3).

### 5.6 What the seeds give

```text
kid               = H("kid", bytes(KeyRequest))                                    computation key (§8)
lid               = H("lid", bytes(LabelRequest))                                  named label (§6.2)
lid_{D,d,i}       = H("lid-win", eid ‖ domainId(D) ‖ u32le(windowMs) ‖ u64le(d) ‖ u32le(i))      window (§6.3)
seed_{A,kid}      = PRF(seed_A, "key", kid)
seed_{A,lid}      = PRF(seed_A, "label", lid)                                      either kind of label
```

Both requests name the epoch by its `eid`. **All that a key or label was asked for with is in its id.** So the same scope cannot have one secret under two budgets, two sets or two conditions, and whoever has checked a `kid` against a request knows what the key is for.

From a derived seed `σ` a subset's secret and error are

```text
s_A = Capped(Ternary, L_s, σ, "sk-s", ε)           ε: empty input
e_A = Capped(Cbd21(·, N), L_e, σ, "sk-e", ε)
```

and the key's secret is `s = Σ_A s_A`, its error `e = Σ_A e_A`. So `‖s‖∞ ≤ S`, `‖s‖_1 ≤ S·L_s`, `‖e‖∞ ≤ 21·S`, `‖e‖_1 ≤ S·L_e`: these four numbers are what every bound below uses.

### 5.7 Smudging coins

For the decryption share of subset `A` on coefficient `j` of ciphertext `ctid`:

```text
E_{A,ctid,j} = Smudge( PRFX(seed_{A,kid}, "smudge", ctid ‖ u16le(j)), b, 1 )
```

It depends on the ciphertext and the coefficient, not on the job, so asking twice gives the same bytes (no averaging), whoever asks and however often.

### 5.8 Erasure

A seat stores the seeds `seed_A` and nothing that follows from them: what it needs for a key or a label it derives anew. So there is one erasure, of the whole epoch: a day after its tail has ended, by the seat's own clock (§12.5), and once every job that was taken is answered. To erase a key's seeds earlier would gain nothing, as `seed_A` gives them. Nothing checks erasure. It bounds what a later collusion gets.

### 5.9 Why one dealer is enough, and why there is no rogue key

- All members of `A` learn `seed_A`. Joint randomness would hide it from nobody who matters.
- A corrupt dealer of `A` can choose `seed_A`. It then knows `s_A`, which it knew anyway. The sampler makes `s_A` short whatever the seed.
- A public part counts only with `f + 1` members behind it, each of whom computed it from the committed seed. So nobody can choose a part after seeing another, whenever it is posted, and no combination of chosen parts cancels the hidden subset `H`: it is the complement of the corrupt seats, all of its members are honest, its dealer is honest, and its `b_H` is a fresh RLWE sample. Subtracting everything the adversary knows from the combined public key leaves exactly that sample.

---

## 6. Labelled keys (L10)

A labelled key is an L10 key pair whose public key is known in advance and whose secret is published when a condition holds. Encrypting to it is a KEM, and opening needs nobody's cooperation once the secret is out.

### 6.1 Keys

For a label `lid` of either kind, with the derived seed `σ_A = seed_{A,lid}` of each subset:

```text
â    = UniformNTT_q( XOF("lk-crs", lid) )
b̂_A  = −â ⊙ NTT(s_A) + NTT(e_A)         mod q          s_A, e_A from σ_A by §5.6
b̂    = Σ_A b̂_A                                          the label's public key
pkid = H("lk-pk", lid ‖ pack_26(b̂))
```

### 6.2 Named labels

A scoped program asks for one with a `LabelRequest` (§11.1), a row of its own state (§12.2): the epoch, the scope, a label of 1 to 64 bytes, and a condition:

- `row`: in the scope's domain, at this topic and path, there is a final row whose value `x` has `H("row", x)` as its digest;
- `final`: domain `D` is closed through author time `τ` (§7.3).

Each seat posts, as a subset message (§11.2), the digests of `b̂_A` for its subsets, with the parts as content. Once every subset is settled each seat adds the parts up and confirms the sum with its `pkid` (`HeConfirm`, kind `lk`). The label's public key counts when `f + 1` seats confirmed the same. `S` parts of 3,328 bytes lie in content; the log holds digests.

**Reveal.** When a seat sees the condition hold, it posts `seed_{A,lid}` for each of its subsets (`HeReveal`). A subset is opened when `f + 1` of its members posted the same seed; the label is open when all subsets are. Anybody derives `s = Σ_A s_A` and `e = Σ_A e_A` from the seeds.

**Conditions are for the seats to judge.** The `he` program sees no other domain and could not. It does not need to: a corrupt seat that reveals early reveals only seeds that the adversary has already, the hidden subset (§5.9) is revealed by honest seats alone, and a label does not open without it.

### 6.3 Windows

A domain with windows is named in the config of the `he` program, with its `windowMs`, which must divide 86,400,000 (§12.1). Day `d = ⌊τ / 86,400,000⌋`, window `i = ⌊(τ mod 86,400,000) / windowMs⌋`, `W = 86,400,000 / windowMs` windows a day. The epoch of a window is the epoch whose days contain `d`.

**A window is a label** whose condition is that its domain is closed through the window's end, and nobody has to ask for it beforehand: its id follows from the epoch, the domain, `windowMs`, `d` and `i` (§5.6). `windowMs` is in the id because a window with another end is another label. Otherwise a change of it during a day would open what was sealed for later. Each window's seeds are a `PRF` of their own, so an open window says nothing about any other, earlier or later.

**Public keys of windows without a log entry each.** Each seat computes, for every window `w` of the day and every subset `A_r` it is in, the part `b̂_{A_r,w}` (§6.1) and posts one `HeDayRoot`: the Merkle root over the leaves `H("win-leaf", u16le(r) ‖ u32le(w) ‖ H("win-part", pack_26(b̂_{A_r,w})))`, ordered by its ranks ascending and then by window, padded to a power of two with 32 zero bytes, inner nodes `H("merkle", left ‖ right)`; the root of a single leaf is the leaf. Parts are served when asked for and need not be stored. An author of window `w` takes, for each rank `r`, the part from anybody, and proofs of its leaf under the roots of `f + 1` different members of `A_r`. A proof is the nodes beside the way, from the leaf up; their number follows from the seat's ranks and `W`. The part counts only then, and the window's public key is the sum of the `S` parts.

So a part has an honest member behind it before anybody encrypts to it, and this alone makes it good. **A root may be posted at any time,** before the day or during it, and a late seat is useful at once; its first root for a domain, day and `windowMs` counts. `f` absent seats stop nothing, since every subset has `2f + 1` members. After a reveal anybody recomputes the parts from the seeds, and a root with a wrong leaf is evidence against its seat. For `windowMs = 10,000` and `n = 7` a seat has 129,600 leaves a day, about a second to compute natively **[est.]**; the log holds `n` roots a day for each such domain, and an author fetches 70 KB of parts for a window.

**`windowMs` may change at any time.** The config says for which length new roots are taken. Seats then post roots for the new one, also for the day that has begun, and authors seal under it once they have them. What was sealed under the old one still opens: `HeWant` names its `windowMs`, and goes by the roots and not by the config.

**Windows are revealed when somebody wants one.** `HeWant` names a window; any member may post it, and it counts once. The program takes it if `f + 1` seats posted roots for that domain, day and `windowMs`, without which nobody can have sealed to it. A seat posts it itself when it sees a sealed entry in a window that nobody wanted yet (§7). Once the domain is closed through the window's end, each seat reveals the window's label as in §6.2. One `HeReveal` may open several labels, so seats that come back after hours catch up with one entry. What nobody wants is never opened, and costs nothing.

### 6.4 Encapsulation

The message is 256 bits in coefficients 0 to 255.

```text
Encaps(b̂, lid, m[32]):                            m: 32 fresh random bytes from the device
  ρ       = XOF("lk-coins", lid ‖ pkid ‖ m)
  u       = Ternary(ρ)                            N coefficients, no cap
  e1      = Cbd21(ρ, N),  e0 = Cbd21(ρ, 256)      read in this order from the same stream
  ĉ1      = â ⊙ NTT(u) + NTT(e1)                  NTT domain, N values
  c0_j    = ( INTT(b̂ ⊙ NTT(u))_j + e0_j + ⌊q/2⌋·bit_j(m) ) mod q,   j = 0..255      coefficient domain
  ct      = LkemCt { lid, c1: pack_26(ĉ1), c0: pack_26(c0) }
  K       = H("lk-key", m ‖ H("lk-ct", bytes(ct)))
```

`bit_j(m)` is bit `j mod 8` of byte `⌊j/8⌋`. Sizes: `c1` 3,328 bytes, `c0` 832 bytes.

### 6.5 Opening

```text
Decaps(s, b̂, ct):
  w_j   = ( c0_j + INTT(ĉ1 ⊙ NTT(s))_j ) mod q,    j = 0..255
  m'_j  = 1 if q < 4·w_j < 3q else 0
  ct'   = Encaps(b̂, lid, m')                       re-encrypt with the coins of m'
  return K(m', ct) if bytes(ct') = bytes(ct), else ⊥
```

`b̂` here is recomputed from the revealed seeds, never taken from anyone. Decryption is correct whenever `‖e·u + e0 + e1·s‖∞ ≤ S·L_e + 21·S·L_s + 21 < ⌊q/4⌋`, which holds for `n ≤ 13` (§4.5). The re-encryption makes opening a function of the ciphertext alone: an honestly made ciphertext always opens, a crafted one fails for everybody alike, and its author cannot make an entry that opens with some probability.

A crafted ciphertext can make `m'` depend on `s`. That leaks nothing: `s` is public at that point.

### 6.6 Cost

Per window and replica: `S` samplings and `S` products of size 1024 to rebuild `s` and `b̂`, about 1 ms for `n = 7` natively **[est.]**. Per sealed entry or box: 4 NTTs of size 1024 and a hash. On the wire: 4,160 bytes of KEM plus the sealed payload, and for a window that is opened `f + 1` to `n` reveals of 32 bytes a subset.

### 6.7 Handover

A named label whose condition has not held when its epoch ends is **re-sealed** to the next epoch during the tail. The new seats post `HeSeen` for the request's row, if it is still there. The program takes it in with their `eid` in place of the old one, which gives `lid'`, and they make its key. So a label that nobody needs any more ends by taking its row away. Then each subset `A` of the old epoch computes `Encaps` of `seed_{A,lid}` to `lid'` with `m = PRF(seed_A, "reseal", lid ‖ lid')` and masks the seed with `K` (§11.2). Every member of `A` gets the same bytes, so the re-sealed seed is settled on `f + 1` identical posts and needs no proof. When `lid'` opens, everybody opens the old seeds and then the old label. Windows need no handover: nobody seals to one of a later epoch than the one in force on its day, and it can be opened throughout the tail.

---

## 7. Sealed entries and sealed fields

### 7.1 Which domains seal whole entries

`privacy.sealable: { he, windowMs }` in the domain's record: the `he` domain that has its windows, and their length as the config there says it. Entries of such a domain may be sealed; others fold as usual. If the two lengths differ, the labels differ, and no device seals until they agree. Which length an entry was sealed under is that of the record in force at its author time.

**Not for every domain.** Of a sealed entry nobody can say before it opens what it touches, what it costs or whether it pays for itself. A domain whose programs are held to what follows from an entry's bytes, as every batch program is (`bound`, docs/BATCH_PROGRAMS.md), cannot be sealable: the binding of one and `sealable` refuse each other. And in a sealable domain everything final waits for the keyholders (§7.3). So it is for domains in which nobody's money waits. Everybody else seals a field (§7.5).

### 7.2 The envelope

A sealed entry is an ordinary entry whose payload is replaced by (§11.1 `SealedPayload`):

- the window `(d, i)`, which must be the window of the entry's author time, or the entry is void;
- `kem`: an `LkemCt` to that window's label;
- `body`: the payload sealed with Chronolog's existing envelope encryption (`hkdf-aes-256-gcm/v2`, `packages/crypto/src/epoch.ts`) with `K` as its content key. `body = nonce[24] ‖ ciphertext`, as that function gives the two (it puts the byte 0 before the payload: no padding), and the additional data are the canonical CBOR of `[header, kem]`, both as byte strings: the entry's header and `bytes(LkemCt)`.

What is sealed to a label that is no window's, such as §13.2 stores, is a `SealedContent` (§11.1): the same without a window, and with bytes of the caller's choice in place of the header.

Author time stays in clear: voters close times by it. In a private domain the payload is first sealed to the group as today, then sealed to the window.

### 7.3 Folding and finality

A domain with sealed entries has **two cuts**:

- **closed through `F`**: every entry dated at or before `F` is decided and has its place. This is Chronolog's final cut as it is today (docs/FINALITY.md). Voters list and close sealed entries without seeing their content, as they do for private domains;
- **open through `F`**: closed through `F`, and every window ending at or before `F` in which a sealed entry was accepted is open or void.

**Keyholders go by the first alone,** since places can no longer change, and no content is needed to know it. State is final by the second: `queryFinal`, checkpoints and roots wait for it, and `factStatus` gains `sealed` for an entry that is accepted and not yet open. If one word stood for both, finality would wait for the reveal and the reveal for finality, for ever.

- **How an opening gets into the domain.** A fold reads no other domain. So once a window is open in `he`, any member posts a `WindowOpen` in the domain itself, which shows the label's row (§12.3) and carries the `S` seeds. The seeds have to give the digest in that row. The first that holds is enough, all that hold are the same, and where it stands in the order changes nothing.
- Every replica then opens the window's entries and folds them at their places in authored order, replaying the suffix after them as it does for late facts.
- An entry that does not open is **void**: it has no effect and keeps its fact id. What it costs its author is the domain program's business.
- Apps show a sealed entry as sealed, except to its author.
- If keyholders stay away, windows stay shut and the second cut waits. Governance can void a window by an authority fact. It holds unless a `WindowOpen` for that window is closed in the domain before the fact's time. Both are times that are settled (§12.5), so everybody decides it alike, and a date that somebody made up decides at most whether entries that the keyholders could open anyway are read.

### 7.4 What it solves

Nobody, not the members and not the keyholders short of `f + 1`, learns a sealed entry before everything dated in its window is closed. So nobody can date an entry before it after seeing it, and its author cannot withdraw it by not opening it. That holds for members who order by written time and for committees alike.

### 7.5 A sealed field in an open entry

Where the entry has to be open, one field of it is sealed: an `LkemCt` to the window in which the round ends, and the field masked and authenticated with `K` by the program's own rule, which binds it to who sent it. The program keeps the box in its state. After the round somebody posts `HeWant`, and once the window is open `HeUnseal` with the boxes' `LkemCt`, at most 8 in an entry, in the `he` domain. The `he` program opens each by §6.5 and writes `open/<boxId>` with `K`, or with nothing, for everybody alike (§12.3). The program that holds the box is shown that row and needs only hashes to open the field.

So a program in any language, without ring arithmetic, gets one-step sealed offers, and the money and the order of everything else never wait for keyholders.

---

## 8. Computation keys (B12, B13)

### 8.1 Creating one

A scoped program asks with a `KeyRequest` (§11.1), a row of its own state (§12.2): the epoch, set, scope (`domain`, `topic`, `program`), `nonce`, `dmax` (most coefficients ever decrypted, up to 2^24), `jobs` (most jobs), `life` (ms, at most 30 days), `minContributions` (at least 1). Then:

```text
κ       = 40 + ⌈log2 dmax⌉
â_i     = UniformNTT_{q_i}( XOF("bgv-crs", kid ‖ u8(i)) )                 each prime i of Q
b̂_A     = −â ⊙ NTT(s_A) + t·NTT(e_A)        per prime                      s_A, e_A from seed_{A,kid}
b̂       = Σ_A b̂_A
pk      = PublicKey { set, kid, t, s: S, b: pack(b̂) }        pkid = H("pk", bytes(pk))
```

`t` and `S` lie under `pkid`, so a contributor cannot prove a ciphertext with a smaller bound than the key's. `κ` and the scope lie under `kid`.

It counts as for labels (§6.2): settled digests per subset with the parts as content, then `f + 1` confirmations of the sum. B13 also needs a relinearisation key (§8.5), and counts when that does. The key lives `life` from then on, and never beyond its epoch's tail. A job that no longer fits in `jobs` or `dmax` is refused (`budget`), and the key goes on for smaller ones. A request is refused (§12.3) if its epoch is not ready or its tail is over before `life` is, or if not even one fresh ciphertext, taken down to the decryption level, could be decrypted under it (§8.6).

### 8.2 Encryption

```text
encrypt(pk, m, seed[32]):                 m ∈ R_t, coefficients in [−2^15, 2^15 − 1]
  u  = Ternary( PRFX(seed, "enc-u", ε) )
  e0 = Cbd21( PRFX(seed, "enc-e0", ε), N ),   e1 = Cbd21( PRFX(seed, "enc-e1", ε), N )
  ĉ0 = b̂ ⊙ NTT(u) + NTT(t·e0 + m)          per prime, m lifted to [0, q_i)
  ĉ1 = â ⊙ NTT(u) + NTT(t·e1)
  ν  = ν_fresh
```

Ciphertexts are stored in the NTT domain at their level, degree 2 always (§11.1 `Ciphertext`). The proof of §9 runs exactly this function.

### 8.3 Decryption, single and threshold

`c0 + c1·s = m + t·v (mod Q)` with `‖v‖∞ ≤ ν`; decryption is `[[c0 + c1·s]_Q]_t`, correct while `2t·ν + t < Q_level`.

Threshold decryption of the coefficients `J` of a ciphertext at the decryption level (B12: all 4 primes; B13: 3 primes):

```text
share_A = ( INTT(ĉ1 ⊙ NTT(s_A))_j + t·E_{A,ctid,j} ) mod q_i,       j ∈ J, each prime i
value_j = [ [ CRT( INTT(ĉ0)_j + Σ_A share_{A,j} ) ]_Q ]_t
```

`CRT` is exact: `x = Σ_i ((r_i·(Q/q_i)^{-1} mod q_i)·(Q/q_i)) mod Q`, in fixed-width integers.

### 8.4 Bounds: noise and message

Every ciphertext carries `ν`, an unsigned integer of 128 bits. Every operation computes the new `ν` by these rules, exactly, with saturation at 2^128 − 1. **It refuses if the result breaks `2t·ν + t < Q_level`, or is 2^128 − 1, at every level.** A bound that has saturated bounds nothing: at level 5 of B13 the modulus alone would allow up to 2^133, and modulus switching would then make a small, wrong bound of it. `N`, `t`, `S`, `L_s`, `L_e` are those of the key; `ℓ` is the level; `q_max` the largest prime at that level.

```text
ν_fresh         = S·L_e + 21·S·L_s + 21
add, sub        = ν1 + ν2 + 1
add_plain       = ν + 1
neg             = ν + 1                                       −(−2^15) is −2^15 + t
mul_scalar(k)   = |k|·ν + ⌈(|k| + 1)/2⌉                      k an integer, |k| ≤ 2^15
mul_plain(p)    = ‖p‖_1·ν + ⌈(‖p‖_1 + 1)/2⌉                  p ∈ R_t, centered
tensor          = ⌈N·t·(ν1 + ν2)/2⌉ + N·t·ν1·ν2 + ⌈N·t/4⌉ + 1          B13 only
ρ               = ⌈(S·L_s + 1)·(t + 1) / (2t)⌉ + 1
relinearise     = ν_tensor + ⌈ℓ·N·⌊q_max/2⌋·ε_rlk / P⌉ + ρ,   ε_rlk = 21·S·(2·S·L_s + 2)
mod_switch      = ⌈ν / q_{ℓ−1}⌉ + ρ                          drops the last prime of the level
```

`mul` of B13 is `tensor` followed at once by `relinearise`; a degree-3 ciphertext is never stored. These rules are worst-case, not estimates: the adversarial plaintexts of Choe, Kang and Stehlé (2026) that make noise grow faster than average cannot exceed them. Each rule is proved in a comment beside its code and checked by §16.2. A machine-checked proof (Lean, or Verus as fhe.rs did) is wanted before value.

**Message bounds.** Noise is not the only thing that can spoil a result: a coefficient holds its value mod `t`, and a sum that passes the range wraps without a sign. So a job also carries for every register three things about the true integers that its coefficients stand for: `μ`, which none exceeds in absolute value; whether they are *signed*, that is whether one may be negative; and `len`, from where on all are zero.

| | `μ` | signed | `len` |
|---|---|---|---|
| an input | that of its own predicate (§9.3) | of its predicate | of its predicate |
| an input that was left out (§10.2) | 0 | no | 0 |
| `sum` | `Σ μ` over the inputs | if one is | the largest |
| `add` | `μ1 + μ2` | if one is | the larger |
| `sub` | `μ1 + μ2` | yes | the larger |
| `scale` by `k` | `\|k\|·μ` | if it was, or `k < 0` | as it was |
| `pmul` by `p`, whose `len` ends at its last coefficient that is not 0 | `‖p‖_1·μ` | if it was, or `p` has a negative coefficient, or `len1 + len2 > N + 1` | `min(N, len1 + len2 − 1)`, 0 if one is 0 |
| `mul` | `min(len1, len2)·μ1·μ2` | if one is, or `len1 + len2 > N + 1` | as `pmul` |
| `drop` | as it was | as it was | as it was |

All saturate at 2^128 − 1. **A product can be negative though neither factor is,** since `X^N = −1`: `X^(N−1)·X = −1`. Only where the degrees stay below `N` does nothing come back with a minus sign. A coefficient of a product is a signed sum of at most `min(len1, len2)` products of two coefficients, which gives `μ` for `mul`.

**An output that is not signed is decoded as `[0, t)` and needs `μ < t`; a signed one as `[−t/2, t/2)` and needs `μ < t/2`. Otherwise `he-eval` refuses the job.** Only the outputs are checked, since arithmetic mod `t` is a ring. The header says for each output whether it is signed (§10.2), so whoever combines needs nothing else to decode it. `μ` does not say on which side the largest value lies, so an output that may be exactly `−t/2` is refused too, although it would fit.

### 8.5 Relinearisation key (B13)

Digits are the primes of `Q`: `w_j = (Q/q_j)·[(Q/q_j)^{-1}]_{q_j}`, `j = 0..4`. CRS: `a_j = UniformNTT(XOF("rkg-crs", kid ‖ u8(j) ‖ u8(i)))` for each prime `i` of `QP`, `P` being prime 5. A polynomial over `QP` is written as one of level 6: the five primes of `Q`, then `P`. No ciphertext has that level. Each subset is one party of the two-round protocol of Mouchet et al. (2021), in BGV form:

```text
round 1, subset A:   u_A = Capped(Ternary, L_s, seed_{A,kid}, "rkg-u", ε);  e0, e1 from "rkg-e0"/"rkg-e1" ‖ u8(j)
                     h0_{A,j} = −u_A·a_j + P·w_j·s_A + t·e0_{A,j},    h1_{A,j} = s_A·a_j + t·e1_{A,j}      over QP
sum:                 h0_j = Σ_A h0_{A,j},  h1_j = Σ_A h1_{A,j}
round 2, subset A:   e2, e3 from "rkg-e2"/"rkg-e3" ‖ u8(j)
                     h0'_{A,j} = s_A·h0_j + t·e2_{A,j},    h1'_{A,j} = (u_A − s_A)·h1_j + t·e3_{A,j}
key:                 rlk_j = ( Σ_A h0'_{A,j} + Σ_A h1'_{A,j},  h1_j )
```

Then `rlk_j0 + s·rlk_j1 = P·w_j·s² + t·(s·e0 + u·e1 + e2 + e3)`, which gives `ε_rlk`. A subset message of a round is its five pairs, `(h0, h1)` for `j = 0..4`, as `RelinKey` has them. The sum of round 1 is confirmed by `f + 1` seats (`HeConfirm`, kind `rkg1`), and **a seat answers round 2 for the confirmed sum alone**: for two sums it would give two samples with the same errors. The key is confirmed in the same way (kind `rlk`). Every message of a subset is a function of its seed and of confirmed sums, so answering twice gives the same bytes (the leak that Lattigo's security note describes cannot happen). Sizes for `n = 7`: 1.85 MB per subset per round, 78 MB in all for one copy and 234 MB with the `f + 1` that are posted **[est.]**; the log holds digests. This protocol is passively secure; it is run with subsets as parties whose messages are honest by the rule of `f + 1`. **That composition is for the reviewer (§18, R3).**

Key switching of `c2`: `(Σ_j [c2]_{q_j}·rlk_j)`, computed over `QP`, then divided by `P` with the one BGV rounding below.

**The one rounding.** To divide a component by a modulus `m` (`P`, or `q_{ℓ−1}` when switching from level `ℓ` to `ℓ − 1`), per coefficient: `r = [c]_m`, `k = [−r]_t`, `δ = r + m·k`, then `c'_i = (c_i − δ)·m^{-1} mod q_i`. Every `m` used is `≡ 1 mod 2^16`, so with `t = 2^16` the plaintext is unchanged. **Modulus switching and multiplication are refused for any other `t`.**

The errors of the two rounds are `Cbd21` without a cap (`ε_rlk` uses `‖e‖∞ ≤ 21`). The relinearisation key is held in the NTT domain, each prime packed at its own width.

### 8.6 Smudging and the decryption budget

For a key with decryption level modulus `Q_dec`:

```text
ν_max  = the largest ν with  2t·(ν + S·2^(κ + bitlen(ν))) + t < Q_dec
b      = κ + bitlen(ν_max)                                   smudging noise is uniform on [−2^b, 2^b − 1]
```

A share for a ciphertext is given only if its `ν ≤ ν_max`. Then the honest subset's share differs from one that a simulator makes from the plaintext alone by a shift of at most `ν ≤ 2^(b−κ)` of a uniform variable of width `2^(b+1)`: statistical distance at most `2^(−κ−1)` per coefficient. Replacing the `D ≤ dmax` revealed coefficients one at a time gives at most `dmax·2^(−κ−1) ≤ 2^(−41)` for everything ever decrypted under the key, **whatever their correlation** (two ciphertexts with the same noise, such as `x` and `x + 1`, count as two coefficients).

**So the budget has to be taken before the first share is given, and by one count that all seats share.** Seats that each reckoned by the results they know could start on two jobs of which only one fits, and one honest seat's shares are enough to have decrypted. The `he` program takes a job's coefficients off `dmax` when the job's header settles, in the order of the log, and no seat gives a share before (§10.3). A coefficient that two jobs ask for counts twice: that costs a little room and spares the program a list of all it ever decrypted.

### 8.7 How much fits

**B12**, `t = 2^16`: fresh ciphertexts that can be added before decryption (`⌊ν_max / (ν_fresh + 1)⌋`):

| `dmax` | `κ` | `n = 4` | `n = 7` | `n = 10` | `n = 13` |
|---|---|---|---|---|---|
| 16 | 44 | 3,715,746 | 176,950 | 3,870 | 162 |
| 64 | 46 | 928,936 | 44,237 | 967 | 40 |
| 256 | 48 | 232,234 | 11,059 | 241 | 10 |
| 1,024 | 50 | 58,058 | 2,764 | 60 | 2 |
| 4,096 | 52 | 14,514 | 691 | 15 | – |

`ν_fresh` is 295,905 / 1,553,412 / 8,876,541 / 52,889,286 for `n` = 4 / 7 / 10 / 13. Plaintext multiplications spend the same budget by their rule. Long before that, the message bound of §8.4 ends most sums.

**B13**: two fresh ciphertexts multiplied, the products summed, then two primes dropped, decryption at three primes (about 2^90). Products that can be summed:

| `κ` | `n = 4` | `n = 7` | `n = 10` |
|---|---|---|---|
| 44 | 429,153 | 3,879 | 27 |
| 48 | 26,752 | 229 | – |
| 50 | 6,632 | 46 | – |

A second multiplication does not fit at these security levels with `t = 2^16`. Depth 2 would need a smaller `t` or weaker smudging; neither is offered.

### 8.8 Sizes

| | L10 | B12 | B13 (level 5) |
|---|---|---|---|
| public key | 3,328 B | 53,248 B | 153,600 B |
| ciphertext | 4,160 B (KEM) | 106,496 B | 307,200 B (184,320 at level 3) |
| share, per coefficient and subset | – | 13 B | 12 B at level 3 |

### 8.9 A person's own key

For scoring and search under one person's key (§13.6) there is no committee: `S = 1`, nobody smudges, and `ν_max = ⌊(Q − t)/(2t)⌋` (2^86.9 for `t = 2^16`, 2^70.9 for `t = 2^32`; `ν_fresh = 73,992`). Everything follows from a 32-byte seed and from what the key is:

```text
σ    = PRF(seed, "own", set[3] ‖ u64le(t))              set: its name, "B12" or "B13"
kid  = PRF(σ, "kid", ε),    s, e by §5.6 from σ,    σ in place of seed_{A,kid} in §8.1 and §8.5
```

`set` and `t` are in `σ` because one seed may be used for two of them. With the same `a`, `s` and `e`, two public keys would differ by `(t − t')·e`, and that says `e`, and with it `s`, to anybody who has both.

The person decrypts and also computes the actual noise, which shows an answer whose noise has grown beyond what the stated computation allows: its numbers may be wrong, and it is refused.

**That is no defence against a server that makes answers up.** The pair `(0, 1)` decrypts to `s` itself, with noise 0, and any other function of `s` and the query can be had with as little. The answer alone harms nobody, since only the person sees it. What they *do* with it is what the server learns from. So:

1. **An answer that somebody else can work out again is checked before it is decrypted.** It is a function of the query's ciphertext, the items and the circuit. Where the items are content that the person knows by its hash, the answer is the output of a derivation over them (docs/DERIVATIONS.md) and is taken as any other is: on the word of enough who ran it, or with a proof. A made-up one is then never opened.
2. **Else the next step is the leak, and has to be the same whatever came.** If a server can tell `r` reactions apart, it learns up to `log2 r` bits for each answer, of any function of `s` and the query that it chose. So the device takes one answer for each query, never says whether one was good, sends nothing back that was computed from a decrypted one, and fetches what it shows in a way that the same server does not see, or fetches the same amount always.
3. **One key for one session.** What leaks is then about that session's queries alone, and does not add up. These queries are only as secret as rules 1 and 2 keep them.

---

## 9. Contributions and their proofs

### 9.1 `he-seal`

A WASI program, built from `chronolog-he` by `rust/he/seal`, pinned by the hash of its module in Chronolog like the proof checker.

- **stdin** (hidden in the proof): `SealInput` (§11.1): the public key, the plaintext, the 32-byte seed, the predicate, a 32-byte context.
- It decodes strictly, runs `encrypt` of §8.2, checks the predicate, and writes to **stdout** exactly 128 bytes: `pkid ‖ ctid ‖ predid ‖ ctx`, where `predid = H("pred", bytes(predicate))`. It exits 0. If anything fails it writes nothing and exits 1.
- The contributor's device also keeps the ciphertext, which it puts into content, and checks its own proof before it sends it.

A proof is a `wasm-native` proof of this run, with stdout opened and everything else hidden. Keyholders check it in `he-eval` (§10.2). A program can (`zk_verify(proof, place, heSealModule, 0)`), at 64 instructions for each of up to 2 MiB on every replica, and need not. What it says: whoever holds this proof had a plaintext satisfying `predid` and coins that give exactly `ctid` under `pkid`. `ν = ν_fresh` follows.

### 9.2 The context

`ctx = H("ctx", scope account or topic[32] ‖ jobRound[32] ‖ contributorId[32])`. The scoped program works it out itself and writes it into the contribution's row. It stops anybody from copying somebody else's ciphertext and proof into their own contribution, which would let them vote as somebody else voted, or count one ballot twice: the copy has another `ctx` than its proof.

### 9.3 Predicates

A predicate belongs to a contribution and not to a job: voters have different weights, and bidders different budgets. The scoped program decides which one it demands of whom. All coefficients that one does not name are zero, and every named one is bounded, so no plaintext is out of range.

| Kind | Fields | Holds when | `μ`, signed, `len` |
|---|---|---|---|
| `range` | `lo, hi, count` | coefficients `0..count−1` lie in `[lo, hi]` | `max(\|lo\|, \|hi\|)`; if `lo < 0`; `count` |
| `choose` | `k, w, least, most` | coefficients `0..k−1` are 0 or `w`, and from `least` to `most` of them are `w` | `w`; no; `k` |
| `monotone` | `levels, limbs, bits, most, first, step, scale, budget` | `most ≥ d_0 ≥ d_1 ≥ … ≥ d_{levels−1} ≥ 0`; coefficient `p·limbs + r` holds limb `r` (bits `r·bits … (r+1)·bits − 1`) of `d_p`; and `d_p·(first + p·step) ≤ budget·scale` for each `p` | `2^bits − 1`; no; `levels·limbs` |
| `square` | `bits, limbs` | with limbs of `g = ⌈bits/limbs⌉` bits, coefficients `0..limbs−1` are the limbs of `x < 2^bits`, and the next `2·limbs` those of `x²` | `2^g − 1`; no; `3·limbs` |

- One vote of one option is `choose` with `least = most = 1`; with `least = 0` it may be empty. `1 ≤ w ≤ 32,767`, the largest coefficient of a plaintext, and `least ≤ most ≤ k`, `most ≥ 1`.
- The last condition of `monotone` says that a stated budget covers the demand at whatever price it is filled: price `first + p·step` in units of `1/scale`. Products are exact: with the ranges below they fit in 128 bits. Without a budget `first = step = budget = 0`. `1 ≤ bits ≤ 15`, `limbs·bits ≤ 32`, `most < 2^32`, `scale ≥ 1`; the other three are below 2^64.
- `square`: `1 ≤ limbs ≤ bits ≤ 31`, `g ≤ 15`.
- Each names at least one coefficient and at most `N`. Limbs come lowest first.

### 9.4 What it costs

Encryption in the proof: sampling (about 50 KB of stream), the NTT of `u` for each prime, pointwise products, and hashing the public key and the ciphertext (about 160 KB for B12). Storing ciphertexts in the NTT domain saves the two inverse transforms. **[est.]** 4 to 7 million instructions for B12, 15 to 20 million for B13. For scale: `private-notes` (591,000 fuel) proves in 1.8 s on a laptop and 47 to 61 s with 2.9 GB in a browser (docs/WASM_NATIVE_PROOFS.md). So a B12 contribution is likely seconds to tens of seconds natively, and too slow for phones in a page. A proof is at most 2 MiB folded, so 1,000 contributions are 0.1 GB of ciphertexts and up to 2 GB of proofs, which whoever orders the entries has to hold and every keyholder checks.

**Gate (phase 3):** measure `he-seal` for B12 natively and in a browser. If a mid laptop takes more than 30 s, or phones cannot make one at all, or the proofs of a ballot are too much to hold, take one of: a chip for NTT rows in `wasm-native` (§14.4), proofs folded in groups before the close, or a dedicated lattice proof (LNP22-type or Ligero) built in Chronolog next to `wasm-native`.

---

## 10. Jobs: evaluation, shares, results

### 10.1 Contributions and jobs

**A contribution** is a row of the scoped program's state with the record `Contribution` (§11.1): `ctx`, `ctid`, the predicate, and the content names of ciphertext and proof.

**The program writes it only if the entry that brings it declared both as its content.** A batch program asks with the word `declared(hash)` (§14.1), a reducer with `tx.declared(hash)`. A log orders an entry only once its declared content is there, so then the ciphertext can be had. Without that one contributor who names a ciphertext and keeps it back would stop the whole job: no keyholder could say that it is invalid, only that they lack it. A seat that lacks content waits and never leaves the input out.

**A job** is a row with the record `Job`: the key, the inputs (a prefix or a list of paths), a circuit, and the outputs with their coefficients `J`. At least one input and at most 16,384, and at most 16,384 output coefficients; otherwise the run refuses. Inputs are read from the final state that has the job's row, in the same topic, so a row that is not there is missing and not late. A program leaves the rows that a job names as they are until its result or refusal is there, and lets nobody add one that its prefix takes. **It writes a job whose circuit names a plaintext as content only if that was declared,** by this entry or one before, as with contributions. Otherwise everybody would wait for it for ever.

**What a prefix takes:** every row whose path begins with the steps of `prefix` and has more, in ascending order of the bytes of the paths' canonical CBOR (so of two keys the shorter comes first). These steps are compared whole, since a path's CBOR begins with its length and none begins with the bytes of a shorter one. With `begins`, the step after them also has to be of the same kind, text or bytes, and its bytes have to begin with those of `begins`. That is for programs whose rows have one step, a key such as `cast/<round>/<person>`, as the contracts of the ledger do: `prefix` is then the empty list and `begins` the bytes `cast/<round>/`. A program ends `begins` with a separator or after parts of fixed length, so that `cast/1` does not take the rows of `cast/10`, and puts what people choose only behind it. Then nobody gets a row under the prefix of another job.

```text
jobRef = H("job", u32le(len topic) ‖ topic ‖ u32le(len path) ‖ path ‖ H("row", bytes of the row's value))
```

`topic` is the topic's whole name, and `path` canonical CBOR of the list of the row's steps below it.

A **circuit** is a list of operations over numbered registers. Writing to one in use replaces what it held.

| Op | Arguments | Meaning |
|---|---|---|
| `sum` | `dst` | the sum of all inputs that were not left out, in input order; refused if there is none |
| `input` | `dst, index` | one input. `index` counts **all** of the job's inputs from 0 |
| `add`, `sub` | `dst, a, b` | |
| `scale` | `dst, a, k` | `k` an integer, `\|k\| ≤ 2^15` |
| `pmul` | `dst, a, plaintext` | the plaintext: the bytes of a `Plaintext` record as a byte string, or the name of content that has them, as a text |
| `mul` | `dst, a, b` | B13 only, relinearised |
| `drop` | `dst, a, count` | modulus switching, `count` primes |

An **output** is `[register, J]`, or `["each", J]`: these coefficients of every input in turn, each taken down to the decryption level first. So a job that asks something of each of 250 bids is still a small row.

### 10.2 `he-eval`

A WASI derivation, `rust/he/eval`. It reads the job, the `KeyRequest` and the epoch's `n` (which together give `t`, `S` and `κ`, and so `ν_max`), the key's public key and relinearisation key, and the contributions with their content.

For each input it checks the proof (§9.1) against the key's `pkid`, the row's `ctid`, `ctx` and the predicate that the row has, and the content against `ctid`. **An input that fails is left out: it is the ciphertext of zero at the top level, as every input is,** `(0, 0)` with `ν = 0`, wherever the circuit or an output names it. **The same goes for a listed path without a row, and for a row that is no canonical `Contribution`:** its `ctid` in `inputsDigest` is 32 zero bytes. A row whose `pred` is no canonical `Predicate`, or has a field outside its range (§9.3), is no `Contribution` either; one whose predicate names more than `N` coefficients is, and keeps its `ctid` though it is left out, since the record does not know the set. To refuse the job instead would let one person stop it for all, wherever a program writes down bytes that it did not look at, such as a predicate. Which inputs counted, the bits say. So one bad contribution does not stop a job that names each, and no index shifts.

Then it runs the circuit with the bounds of §8.4. It refuses the whole job if any step breaks its bound, or an output has `ν > ν_max`, is not at the decryption level, or has a message bound that does not fit. Otherwise it gives the content of every output ciphertext and a `JobHeader`: how many inputs there were and how many counted, a digest of all their `ctid`s in input order, **a bit for each that says whether it counted**, and for each output `ctid`, `ν`, level, whether it is signed, `J` and the residues of `INTT(ĉ0)` at `J`. With `each`, outputs stand in input order.

Keyholders run it themselves. Anybody else can, and it can be proved for outsiders by the native prover.

### 10.3 From a job to its result

Each step waits until the one before it is settled and closed in the `he` domain.

1. **Seen.** When the job's row is final, the seats say so (`HeSeen`, §12.2). The program takes the job if it stands in the key's scope and the key has not ended.
2. **Header.** A seat runs `he-eval` and posts `HeHeader`: the header's digest, its content, the counts and bits, and how many coefficients it decrypts. If its run refuses, it posts `HeRefuse` instead, **without a reason**: a job can have several faults, and seats that find another one first would never settle on one. The row says `job`, and whoever runs `he-eval` sees why. Content that a seat lacks is no fault of the job: it waits for it.
3. **Taken.** When `f + 1` seats posted the same header, the program takes one off `jobs` and the coefficients off `dmax`. It refuses the job if that does not fit (`budget`), if the key has ended (`ended`), or if fewer than `minContributions` counted (`few`).
4. **Shares.** Only for a job that is taken, and only if its own run gave that header, a seat posts `HeShare`: for each of its subsets the digest of `share_A` at every output coefficient, and all of them in one content. A job that is taken is finished, also when its key ends meanwhile.
5. **Result.** When every subset's shares are settled, each seat combines them (§8.3) and posts `HeResult` with the values, read as the header's `signed` says. **The result counts when `f + 1` seats posted the same one,** and the program writes its rows (§12.3).

A refusal is settled like everything else, and is a row too: a program that waits learns that nothing will come.

---

## 11. Formats and tags

### 11.1 Records

All records are Chronolog canonical CBOR maps with these text keys; `v` is 1. `bstrN` is a byte string of exactly `N` bytes. Polynomial fields are `pack_w` of their values, prime-major. Every reader refuses a record that is not canonical, has an unknown key, or holds a value out of range.

**An entry's payload is the canonical CBOR of `[name, record]`:** the record's name as it stands in the tables below, such as `"HeDeal"`, and the record itself as a map. The name is part of the payload alone: a record's own bytes, and every digest and id over them, have none.

**Ranges that hold everywhere.** `seat`, `dealer`, `to` are below 13 and below the epoch's `n`. `rank` is below `S`. A list of `[rank, …]`, `[to, …]` or plain ranks is not empty and strictly ascending, and its ranks are subsets that the posting seat is in (for `HeDeal`, that it may deal now; for `HePass`, any of the epoch's). `J` is not empty, strictly ascending and below `N`. `window` is below `W`. `content` names content that the entry declares.

**Content is named as Chronolog's store names it,** everywhere here (`content`, `cas`, `proof`, a `pmul`'s plaintext): the text `cas:sha256-` and the hex of the root that `computeBlobDagHash` of `packages/records` gives. That is no SHA-256 of the bytes alone. A node's hash is `SHA-256(u32be(16) ‖ "chronolog/cas/v1" ‖ 0x00 ‖ CBOR([bytes, links]))`, `links` being the 32-byte hashes of its children, ascending and each once. Up to 65,536 bytes are one node without links. More are cut into such pieces, and each 64 nodes get one above them, level by level until one is left; its bytes are the canonical CBOR of `{format: "chronolog-blob/v1", bytes: <all below it>, children: [[<hex>, <bytes>], …]}`. `declared(hash)` takes the 32 bytes of this root, as `BatchFact.content` has them. In a private domain the entry declares sealed copies, and the program is still told the content's own root, so the name is the same there. Whoever fetches content checks it against its name.

Of an epoch:

| Record | Fields |
|---|---|
| `HeConfig` | `v, epochs: [HeEpoch], windows: [{domain: text, windowMs: uint}]` (each domain once): the config of the `he` program |
| `HeEpoch` | `v, number: u64, eid: bstr32, f: uint, seats: [{id: bstr32, ek: bstr1184}]` (ascending `id`), `startDay: u64, days: uint, tailDays: uint, beginsMs: u64, turnMs: uint` (`days ≥ 1`, `beginsMs` no later than the start day, `turnMs` at least 60,000) |
| `HeDeal` | `v, epoch: u64, seat: uint, deal: uint, commits: [[rank: uint, C: bstr32]], boxes: [[to: uint, box: bstr]]` |
| `HeCheck` | `v, epoch, seat, seen: bstr32` |
| `HeComplain` | `v, epoch, seat, dealer: uint, deal: uint` |
| `HeOpen` | `v, epoch, dealer: uint, deal: uint, to: uint, coins: bstr32, box: bstr` |
| `HePass` | `v, epoch, seat, dealer: uint, on: {ranks: [uint]} \| {deal: uint, to: uint}`: no deal of these subsets came, or no opening of this box. Counted for each `(rank, dealer)` and each box. Ranks that are dealt or not the dealer's turn (any more, or yet) are passed over and the others count; for those it is no post. Refused if none counts |
| `HeLack` | `v, epoch, seat, ranks: [uint]` |
| `HeHand` | `v, epoch, seat, to: uint, ranks: [uint], box: bstr` |

What programs ask, as rows of their own state:

| Record | Fields |
|---|---|
| `KeyRequest` | `v, eid: bstr32, set: "B12" \| "B13", scope: {domain: bstr32, topic: text, program: bstr32}, nonce: bstr32, dmax: uint (1 to 2^24), jobs: uint (≥ 1), life: u64 (1 to 30 days), minContributions: uint (≥ 1)` |
| `LabelRequest` | `v, eid: bstr32, scope, label: bstr(1..64), cond: {kind: "row", topic: text, path: bstr, digest: bstr32} \| {kind: "final", domain: bstr32, at: u64}` |
| `Contribution` | `v, ctx: bstr32, ctid: bstr32, pred: bstr` (the canonical bytes of the `Predicate`), `cas: text, proof: text` |
| `Job` | `v, kid: bstr32, inputs: {prefix: bstr, begins?: bstr \| text} \| {list: [bstr]}` (paths as in `jobRef`; `begins` is not empty), `circuit: [[op: text, …args]], outputs: [[register: uint \| "each", J: [uint]]]` (at least one output) |

What seats and members post in the `he` domain:

| Record | Fields |
|---|---|
| `HeSeen` | `v, seat, kind: "key" \| "label" \| "job", domain: text, topic: text, path: bstr, row: bstr` (the row's bytes) |
| `HeSubsetMsg` | `v, kind: "lk-part" \| "bgv-part" \| "rkg1" \| "rkg2" \| "reseal", ref: bstr32, seat, items: [[rank: uint, digest: bstr32]], content: text` |
| `HeConfirm` | `v, kind: "lk" \| "bgv" \| "rkg1" \| "rlk", ref: bstr32, seat, digest: bstr32, content: text` |
| `HeDayRoot` | `v, epoch: u64, seat, domain: bstr32, windowMs: uint, day: u64, root: bstr32` |
| `HeWant` | `v, domain: bstr32, windowMs: uint, day: u64, window: uint` |
| `HeReveal` | `v, seat, labels: [[lid: bstr32, [[rank: uint, seed: bstr32]]]]` (ascending `lid`, at least one, all of one epoch) |
| `HeUnseal` | `v, kems: [LkemCt]` (1 to 8) |
| `HeHeader` | `v, job: bstr32, seat, header: bstr32, content: text, inputs: uint, included: uint, bits: bstr, coefficients: uint` |
| `HeRefuse` | `v, job: bstr32, seat` |
| `HeShare` | `v, job: bstr32, seat, header: bstr32, items: [[rank: uint, digest: bstr32]], content: text` |
| `HeResult` | `v, job: bstr32, seat, header: bstr32, values: [[int]]` (one list per output; each value in `[−2^15, 2^16)`) |

Cryptographic objects:

| Record | Fields |
|---|---|
| `PublicKey` | `v, set: text, kid: bstr32, t: uint, s: uint, b: bstr` (`s`: the number of subsets, 1 for a person's key) |
| `Ciphertext` | `v, set: text, kid: bstr32, t: uint, s: uint, level: uint, nu: bstr16` (big-endian), `c: bstr` (`ĉ0` then `ĉ1`, each prime-major) |
| `SecretKey` | `v, set: text, t: uint, seed: bstr32` (a person's own key) |
| `Plaintext` | `v, set: text, t: uint, coeffs: bstr` (`N` values, `i32` little-endian, centered) |
| `RelinKey` | `v, kid: bstr32, r: bstr` (`rlk_j0, rlk_j1` for `j = 0..4`, over `QP`) |
| `LkemCt` | `v, lid: bstr32, c1: bstr3328, c0: bstr832` |
| `SealedPayload` | `v, day: u64, window: uint, kem: LkemCt, body: bstr` |
| `SealedContent` | `v, kem: LkemCt, body: bstr` (§7.2) |
| `WindowOpen` | `v, day: u64, window: uint, seeds: [bstr32]` (`S` of them, by rank; §7.3) |
| `Predicate` | `v, kind: text`, and the fields of §9.3 as `uint` or `int` |
| `SealInput` | `v, pk: bstr, m: bstr, seed: bstr32, pred: bstr, ctx: bstr32` (`pk`, `m`, `pred` are the canonical bytes of those records) |
| `JobHeader` | `v, job: bstr32, kid: bstr32, inputs: uint, included: uint, inputsDigest: bstr32, bits: bstr, outputs: [{ctid: bstr32, nu: bstr16, level: uint, signed: 0 \| 1, J: [uint], c0: bstr}]` |

`bits` has `⌈inputs/8⌉` bytes; bit `i mod 8` of byte `⌊i/8⌋` says that input `i` counted, and the bits beyond the last input are 0.

### 11.2 Digests and contents

```text
pkid, ctid, predid = H("pk", bytes(PublicKey)), H("ct", bytes(Ciphertext)), H("pred", bytes(Predicate))

subset message, for the payload x of subset A_r:
      lk-part   H("lk-part",    u16le(r) ‖ x)     x = pack_26(b̂_A)
      bgv-part  H("bgv-part",   u16le(r) ‖ x)     x = pack of b̂_A
      rkg1      H("rkg1",       u16le(r) ‖ x)     x = the five pairs of round 1
      rkg2      H("rkg2",       u16le(r) ‖ x)     x = the five pairs of round 2
      reseal    H("reseal-msg", u16le(r) ‖ x)     x = bytes(LkemCt) ‖ (seed_{A,lid} ⊕ first 32 bytes of XOF("reseal-stream", K))
      share     H("share",      u16le(r) ‖ x)     x = the subset's residues of every output, output after output
confirmation:
      lk        pkid of §6.1                      content = pack_26(b̂)
      bgv       pkid of §8.1                      content = bytes(PublicKey)
      rkg1      H("rkg-sum", content)             content = the five pairs of the sum
      rlk       H("rlk", content)                 content = bytes(RelinKey)
header digest = H("header", bytes(JobHeader))     content = bytes(JobHeader)
inputsDigest  = H("inputs", ctid_0 ‖ ctid_1 ‖ …)          32 zero bytes where there is no Contribution
post digest   = H("post", name ‖ 0x00 ‖ bytes(record with seat 0))    for what is settled as a whole
opened label  = H("seeds", seed_{A_0,lid} ‖ … ‖ seed_{A_{S−1},lid})
boxId         = H("lk-ct", bytes(LkemCt))
```

- `ref` is the `kid` or `lid` that the message belongs to; for `reseal` the old `lid`.
- The content of a subset message or of `HeShare` is the payloads of its items, in their order, one after the other. All payloads of one kind and one `ref` have the same length, so they can be cut apart. A seat may spread its subsets over several posts.
- Residues of a share and of `c0` in a header are `pack_w` values, prime after prime, in each the coefficients of `J` in order. **The residues of one output are one run of bits, filled up with zero bits to whole bytes;** the next output begins at a byte.
- In a `circuit` an operation is the array of its name and its arguments in the order of §10.1, registers as integers below 2^16; what is decrypted stands in `outputs` alone.

### 11.3 Tags

Every `T(tag)` of this document, all under `chronolog/he/v1/`:

`domain`, `roster`, `eid`, `kid`, `lid`, `lid-win`, `key`, `label`, `own`, `win-leaf`, `win-part`, `merkle`, `sk-s`, `sk-e`, `smudge`, `seed-commit`, `seen`, `seeds`, `box`, `box-stream`, `box-mac`, `lk-crs`, `lk-pk`, `lk-part`, `lk-coins`, `lk-ct`, `lk-key`, `reseal`, `reseal-msg`, `reseal-stream`, `bgv-crs`, `bgv-part`, `pk`, `ct`, `enc-u`, `enc-e0`, `enc-e1`, `rkg-crs`, `rkg-u`, `rkg-e0`, `rkg-e1`, `rkg-e2`, `rkg-e3`, `rkg1`, `rkg2`, `rkg-sum`, `rlk`, `pred`, `ctx`, `job`, `row`, `inputs`, `header`, `share`, `post`.

A tag has one meaning under `H` and `XOF`, and may have another under `PRF` with a secret key (`kid`). A new use takes a new tag. A change of any rule after the first release takes `v2`.

---

## 12. The `he` domain

### 12.1 Where it lives, and who reads it

A batch program of Chronolog's, `rust/he/program`, bound to a topic `he` that **begins a domain of its own**, with its own lane, finality and readers. It cannot be in the authority domain: that one holds statements about rights and no topics at all. To bind it, nothing has to change in Chronolog.

**One for each circle of readers.** Results, tallies and opened fields stand there in clear. With one public `he` the tally of a private domain's ballot would be public. So what a log has for its public domains is `he`, and a private domain `team` gets `team/he`, whose readers are those of `team`. The domains that an `he` domain serves, by scopes, conditions and windows, have the same readers as it has. The program cannot see that, and the seats see to it: they post no `HeSeen` and no `HeDayRoot` for another one. All seats of its roster are among these readers.

Each such domain has its roster, its ceremony and its keys; the same seats may serve several.

- **The config** (`HeConfig`, §11.1) names the epochs (§5.1) and the domains with windows (§6.3). Having windows is apart from being `sealable` (§7.1): a domain that seals only fields has the first alone. The program knows its log and its domain from its runner (`BatchPlace`).
- **Who may write:** every reader, for `HeWant` and `HeUnseal`. All else counts only from the seat that it names.

### 12.2 What goes in and what comes out

No fold of one domain reads the state of another (docs/CROSS_DOMAIN.md §2). Both ways across go by `f + 1` keyholders, so nobody is trusted beyond §2.1.

**In.** A program asks for a key, a label or a job by writing a row of its own state, and sends nothing. Each keyholder folds that domain as any member does. Once the row is final there, it posts `HeSeen` with the row's place and bytes, if the program that stands at that topic is the one that the request's scope names. The program of `he` takes it in when `f + 1` seats of the epoch posted the same. Which epoch that is, the row says itself: `eid` of a request, and the key's epoch for a job. If the key's row is not there, nothing names an epoch, and the seats of the epoch in force answer, so that the job gets its refusal. Only a label that is handed over (§6.7) is seen by the seats of the epoch in force.

**Out.** The log has a list of signers `roots:<he domain>`: the seats of the epoch in force, a weight of 1 each, `quorum: f + 1`, `liars: f`. An honest seat signs a root only once it has folded the domain itself. So a root with `f + 1` votes is what the program gives, and whoever could forge one could have posted the false result as well. An entry elsewhere shows rows under that root (`of: ['self', <he domain>]`, docs/SHOWN.md), and a program reads them there. This is the only way out, for results, for opened fields and for `WindowOpen`.

- A program that goes by a result writes down the `eid` at its beginning and holds `kid`, which has it, against the rows. So whoever is appointed later cannot pass for those to whom people sealed something.
- **The roster and that list change together.** Where the log cannot carry both out in one act, the list goes first, and the epoch begins after it. After any step of the signers the seats sign the root that they have once more, so older results stay showable.
- **A row that is missing says nothing.** It is no zero, no refusal and no box that did not open. Whoever waits has a time of their own after which everybody is where they were.

### 12.3 Rows that others read

Each is under a table and a key, as in docs/STATE_TREE.md. The program writes a row once, all but what is marked, and none has more than 4,096 bytes: no state keeps a list that can grow beyond it in one row.

| Table, key | Value | When |
|---|---|---|
| `epoch`, `u64be number` | `{eid, f, n, startDay, days, tailDays}` | ready (§5.4) |
| `failed`, `u64be number` | `{why}`: `convicted` or `dealers` | the ceremony has failed |
| `convicted`, `u64be number ‖ u8 seat` | `{dealer, deal, to}` | §5.4 |
| `root`, `domainId ‖ u64be day ‖ u32be windowMs ‖ u8 seat` | `{root}` | the seat's first `HeDayRoot` |
| `key`, `kid` | `{pkid, cas, endsMs}`, and `rlk` (a content name) for B13 | the public key counts |
| `label`, `lid` | `{kind: "named", eid, pkid, cas}` or `{kind: "window", eid, domain, day, window, windowMs, endsMs}`; then, once, `open`: the digest of §11.2 | the key counts, or the window is wanted; open |
| `open`, `boxId` | `{lid, key: bstr32 \| null}`. Null: it opens to nothing, for everybody alike | `HeUnseal` |
| `result`, `jobRef` | `{kid, header, inputs, included, bits, count}` | `f + 1` equal `HeResult` |
| `values`, `jobRef ‖ u16be c` | `[int]`, values `1,024·c …` of `count`, all outputs one after the other | with it |
| `refused`, `kid`, `lid` or `jobRef` | `{why}`: `scope`, `ended`, `bound`, `job`, `few` or `budget` | §8.1, §10.3 |
| `dissent`, `ref ‖ u8 seat` | 32 bytes: what the seat said first that differs from what settled. For what counts by subset, the digest or seed of that item; else the post digest (§11.2) | §5.5 |

An epoch's rows but for `convicted` and `dissent` go from a day after its tail on, when its seeds are erased (§5.8). Each later entry takes away some of them, since all would be too much for one; until its turn comes a row may still stand, and it is as true as before. At most 16 epochs are in the state at once, with those that are being taken away; another begins only when one is gone. A number never begins twice. What the program keeps besides (counts, commitments, boxes' hashes, seeds by rank) is its own matter.

**What a seat asks the program.** A batch program answers questions about its state by named interfaces (docs/BATCH_PROGRAMS.md). Question and answer are canonical CBOR:

| Interface | Asked | Answered |
|---|---|---|
| `he/read/1` | `[table: text, key: bstr]` of the table above | the row's bytes; empty if there is none |
| `he/ceremony/1` | the epoch's number | null if nobody posted anything of it; else `{phase: "dealing" \| "ready" \| "failed", convicted: [seat], checked: [seat], next: [uint], slots, complaints, lacks}` |
| `he/settled/1` | `[name: bstr32, kind: text]`: a `kid`, `lid` or `jobRef`, and `part`, `rkg1`, `rkg2`, `reseal`, `reveal`, `share`, `confirm`, `header` or `result` | null if it was not taken in; else a list with what settled, null where nothing did: by rank, for `confirm` of the public key, the sum of round 1 and the relinearisation key, for `header` and `result` one |

`next` has the number of each seat's next deal. `slots` has for each rank `[dealer, deal, C_A]`, or `[dealer]` whose turn it is, or `[]` if nobody is left. `complaints` are the open ones, `[dealer, deal, to, [seats that passed]]`, and `lacks` are `[seat, [rank]]`. So a seat keeps nothing but its seeds, and works out nothing again that the program has decided.

### 12.4 Entries and what the program does with them

| Entry | Takes it if | Then |
|---|---|---|
| `HeDeal` | `atMs` is not before `beginsMs`, the epoch is not ready and has not failed, `deal` is this seat's next number, every rank is its turn, and the boxes are those owed | keeps commitments and the boxes' hashes until ready |
| `HeCheck` | all the seat's subsets are dealt and `seen` is theirs | the check stands; the epoch may be ready; the seat's lack is over |
| `HeComplain` | not ready yet, that deal had a box for this seat, one of its subsets stands | the complaint is open; if the dealer is convicted, the box's subsets are voided at once |
| `HeOpen` | a complaint of that box is open and the box has the hash | opens the box, judges all of it by that deal's commitments, convicts one of the two, voids what still stands of it. That runs ML-KEM-768 encapsulation and BLAKE3, and is rare |
| `HePass` | the epoch is not ready, and the complaint or the turn of at least one rank is open | at `f + 1`: the next dealer's turn, or the box's subsets are voided |
| `HeLack`, `HeHand` | the epoch is ready and the seats are in the subsets; for `HeHand`, `to` lacks them | keeps the lack. A hand changes nothing: it is for its receiver |
| `HeSeen` | the seat is of the epoch that the row names | at `f + 1`: a request's epoch has to be ready with enough time left (`ended`), and the key possible (`bound`); a job has to stand in the domain and topic of its key's scope, and the key's row has to be there (else `scope`), and the key not ended (`ended`). **A request that stood elsewhere than its scope says is refused as an entry and leaves no row:** its `kid` or `lid` is that of the real one, so whoever copied it into a topic of their own could block that |
| `HeSubsetMsg` | its `ref` was taken in; for `rkg2`, the sum of round 1 is confirmed; for `reseal`, the tail has begun and `lid'` has its key | counts for each `(kind, ref, rank)` |
| `HeConfirm` | every subset of that kind is settled (`rlk`: `rkg2`) | at `f + 1`: the sum, the label's or the key's row |
| `HeDayRoot` | the config has the domain with this `windowMs`, the epoch is ready, the day is one of its days, and it is the seat's first | the row |
| `HeWant` | the day is one of a ready epoch whose tail has not ended, and `f + 1` of its seats have a root for the domain, day and `windowMs` | the label's row, if there is none |
| `HeReveal` | each label has its row | counts for each `(lid, rank)`; when all are settled, `open` in the label's row |
| `HeUnseal` | the label of each `kem` is open | opens each by §6.5 and writes `open/<boxId>`. The one place where the program does ring arithmetic: one key from `S` seeds, and a few NTTs of size 1,024 for each box |
| `HeHeader`, `HeRefuse` | the job was taken in and neither is settled | §10.3: takes the budget, or refuses |
| `HeShare` | the job is taken, and `header` is the settled one | counts for each `(job, rank)` |
| `HeResult` | every subset's shares are settled, and `header` is the settled one | at `f + 1` the rows of the result |

Seats act only on what is closed: in the domain they serve, and in `he` itself. They show what they refuse to do by not doing it, and the program refuses whatever it can see by itself.

### 12.5 What time the program knows

It knows the `atMs` of the entry it is called with, and what that is depends on how the domain is ordered (docs/SOVEREIGN_DOMAINS.md §2):

- **ordered by batches:** the time of the batch, which only goes up. A batch can be dated ahead by `maxLeadMs` in a committee, by `maxFutureSkewMs` elsewhere, and back to just after the one before it. So while nobody orders, the time stands still;
- **authored order:** the date that the author wrote, as far back as the voters have not closed yet, and as far ahead as `maxFutureSkewMs`. While voters are away, back means far back.

So this design works in both, by two rules. **What costs a seat or a person something is never decided by `atMs`:** who was too late (§5.4) and whether a window or a condition is due (§6.2, §6.3) are said by `f + 1` seats, each from what it saw closed and by its own clock. **`atMs` decides only whether something can still begin:** a deal from `beginsMs` on, a request that fits in the tail, a job before its key's `endsMs`, a re-sealing in the tail, and when an epoch's rows go. These are counted in days. A corrupt seat whose post is the one that settles can stretch such an end by no more than the bounds above, and `dmax` and `jobs` hold all the same.

A seat erases what has ended by its own clock, a day after the end (§5.8). A job that is taken with an old date after that gets no shares and no result. That harms nobody but who asked, and whoever waits has a time of their own (§12.2).

---

## 13. Applications, ranked

| Rank | Application | Value | Feasible | Needs |
|---|---|---|---|---|
| 1 | Sealed offers and entries that open when their time is closed (one step, no front-running) | high | high | L10 windows |
| 2 | Secrets that open on a condition (sealed cells, time capsules, disclosure in escrow, inactivity release) | medium-high | high | L10 named labels |
| 3 | Secret ballots, only the tally revealed | high | medium: proof cost | B12, `choose` |
| 4 | Uniform-price auction, only fills revealed | high | medium-low: proofs, several rounds | B12, `monotone` |
| 5 | Private statistics and joint limits: aggregates only | medium | medium | B12, `monotone`, `choose`, `square` |
| 6 | Encrypted scoring for agents and search, under a person's own key | medium | high: no committee, no proofs | B12, single key |
| 7 | Private matching: dot product of two encrypted vectors | low-medium | low | B13 and its key |
| 8 | PIR for Chronolog OS | medium | do not build here | an audited library, natively |
| 9 | Guardian recovery | low | – | Shamir stays |

This section says what each asks of the scheme. The ledger's contracts, their records, turns and laws are its own (chronolog-ledger, `docs/specs/30-SEALED-COMPUTATION.md`).

### 13.1 Sealed entries and offers

Author: window of its author time, or the one in which the round ends → fetch the `S` subset parts → check each under the roots of `f + 1` members → sum → `Encaps` → seal the payload, or the field, with `K` → post. Keyholders: reveal when the window is closed and wanted. Then a sealable domain takes a `WindowOpen` and folds (§7.3), and a program with sealed fields is shown `open/<boxId>` (§7.5).

An offer in a ledger is the second kind: the entry pays its deposit in the open, and what is hidden is the price.

### 13.2 Condition release

Owner: a program of theirs writes a `LabelRequest` with the condition → wait for the label's row → `Encaps` to its key → store the sealed content anywhere. Keyholders reveal when the condition holds. Anybody opens. Inactivity release is a condition on a row that a small contract sets once the owner has been silent for its period.

### 13.3 Secret ballot

1. Open: the program writes a `KeyRequest` (B12, `dmax` the number of options, `jobs = 1`, `minContributions` as it says) and fixes who may vote, with weights.
2. Vote: the device builds `m` with the voter's weight `w` at each chosen option, runs `he-seal` with `choose(k, w, least, most)`, proves it, and sends the contribution with both contents declared. The program works out `ctx` and the predicate itself, and keeps the latest of each voter.
3. Close: a `Job` over the votes' rows, circuit `[sum 0]`, outputs `[[0, [0..k−1]]]`.
4. The result has the tally, and its `bits` say to each voter whether their vote counted.

- **Weights fit one job,** since each vote has its own predicate. The bound of §8.4 adds up every vote's weight, whatever was chosen: all weights together may be at most 65,535. A larger electorate is tallied in several jobs, and then the partial tallies are public.
- What the program has to keep: each voter counted at most once, with their last vote; the tally is the only release; nothing before the close.

### 13.4 Uniform-price auction with only fills revealed

1. Open: a price grid of `levels` prices, a lot `Q`, at most `B` bidders, `B` a power of two.
2. Bid: a demand curve `d_p` over the grid, non-increasing, in limbs of `min(15, 16 − log2 B)` bits: sums of limbs are not signed, so they may come up to `2^16 − 1`. Proof with `monotone`, whose `budget` is what the bidder paid in.
3. Clearing price: jobs with circuit `[sum 0]` and as outputs the limbs of a few levels. Each narrows the range; with one level a job it takes `⌈log2(levels + 1)⌉` jobs. `p* = max{p : D(p) ≥ Q}`. There may be none, and then the lot is not sold out even at the lowest price, and level 0 fills everybody.
4. Fills: one job with the output `["each", J]`, `J` the limbs of `p*` and, where the grid has it, of `p* + 1`.

- What comes out: some points of the aggregate curve, and each bidder's demand at two prices. Nothing else.
- Example, `n = 7`: 255 levels, 256 bidders, limbs of 8 bits, 3 limbs (quantities below 2^24), 15 levels a job, so 2 jobs for the price: `dmax = 3·(30 + 512) = 1,626`, `κ = 51`, room for 1,382 sums. 256·255 = 65,280 < 65,536. For `n = 10` the same key has room for 30 sums only.

### 13.5 Private statistics and joint limits

A number of any size comes in limbs, as a bid does (`monotone` with one level), a histogram with `choose`, a variance with `square`. The program releases aggregates once at least `minContributions` are in. A joint limit is checked on the revealed aggregate: individual positions stay hidden, the total does not. A one-bit answer ("under the limit or not") needs comparison under encryption, which this design cannot do.

### 13.6 Encrypted scoring under one's own key

The person's device makes a single-person B12 key. A query vector `q` of dimension `d` goes into the coefficients in reverse. The server lays item vectors in blocks: `V(X) = Σ_i v_i(X)·X^{i·d}`, and returns `mul_plain(Enc(q), V)`; coefficient `i·d + d − 1` holds `⟨q, v_i⟩` exactly, since neighbouring blocks stop short of it. One product scores `N/d` items. With `t = 2^16`, int4 entries fit for `d ≤ 511`; `t = 2^24` or `2^32` takes int8. Answers are 106 KB per `N/d` items **[est.]**; no proof by the person, no committee.

The server can answer with what it likes, and the noise does not show it. §8.9 says what does: an index that is content is scored by a derivation, and its answer is checked before it is decrypted; otherwise a new key for each session, and a device whose next request does not depend on what it found.

### 13.7 Private matching

Two parties encrypt vectors under a B13 key with `range` proofs; the job is `mul`, two primes dropped, and as output the one coefficient that holds the dot product. With vectors of `d` entries the bound of §8.4 is `d·μ1·μ2`, signed, below `2^15`. 3,879 products can be summed with `n = 7`, `κ = 44`. Costly (B13 key creation, 300 KB ciphertexts); built last.

### 13.8 PIR

Members hold the state; PIR is for light clients asking one member. A PIR server is not replayed, so it needs no determinism, and the research shows home-made PIR failing in public (a missing error term). **Build none in `chronolog-he`.** An OS tool wraps an audited library (Valar's IPIR+SP or Poulpy's InsPIRe, both open) as a native service, and answers are checked by Merkle proofs against a signed state root.

### 13.9 Guardian recovery

Shamir over GF(256) with sealed shares (`packages/crypto/src/shamir.ts`) does the job. Homomorphic encryption adds nothing. What could be added, if wanted: a recovery that waits, as a named label whose condition is "a recovery request has been final for 72 hours without a cancel", with the guardians as keyholders and the owner as dealer of every subset.

---

## 14. Where each piece lives

### 14.1 Chronolog

| Path | What | Built as |
|---|---|---|
| `rust/he` (`chronolog-he`) | the crate: everything in §4 to §10 that computes | `no_std` + `alloc`; native, `wasm32-unknown-unknown`, `wasm32-wasip1` |
| `rust/he/seal` | `he-seal` (§9) | WASI module, pinned by hash |
| `rust/he/eval` | `he-eval` (§10.2) | WASI derivation |
| `rust/he/program` | the program of the `he` domain (§12) | batch module |
| `rust/he/ref` | the independent reference (§16.1), Python | never in a package |
| `packages/he` (`@chronolog/he`) | `he.wasm` with no imports, the TypeScript API (§15.3), the keyholder's duties | npm |
| `packages/materializer` | the word `declared(hash) → 0 \| 1`: whether this fact's entry declares that content (`BatchFact.content`), for `PRICE.word` and 32 bytes; in a judged step answered from the step's own list. `tx.declared(hash)` for reducers | existing package |
| `packages/peer-session` | sealed entries: envelope, `WindowOpen`, the two cuts, `factStatus: 'sealed'`, `queryFinal`; a preset that makes an `he` domain, its binding and its list `roots:<he domain>` | existing package |
| `packages/crypto` | nothing new: the envelope of §7.2 reuses `epoch.ts`; ML-KEM stays where it is | |
| Chronolog OS | `he` (single-person keys, encrypt, decrypt, score, seal, open, prove), `he-keyholder` (a service that folds the domains it serves and does a seat's duties) | WASI commands |

Dependencies of the crate, all pinned and `no_std`: `blake3`, `ml-kem` of RustCrypto (deterministic encapsulation), `sha2` (for `SHA-256` of ML-KEM keys and ciphertexts, §5), and `chronolog-tree`, whose reader of CBOR heads it uses. No other cryptography is written by hand. `chronolog-he` is what both Chronolog and anything else needs; it has one owner, Chronolog.

### 14.2 The ledger

- **No copy of the crate.** Contracts never hold or add ciphertexts: those are content, evaluated by the derivation, and contracts read results. To name a key or a job and to open a sealed field a contract needs hashes alone.
- **Contracts, their laws and the kit** are the ledger's Spec 30. Its domain has windows and is not `sealable` (§7.1): all its entries are held to what follows from their bytes, and no payment should wait for keyholders.
- A checkable ledger, whose steps a watch elsewhere judges, can use none of this until that watch can look up rows of the `he` domain. That is the ledger's to solve.

Text to change elsewhere, by the owners of those files (not done here): ledger `AGENTS.md` principle 3 (the ledger uses `@chronolog/he` from the npm release, copies nothing new) and Spec 30 where it differs from this text; Chronolog `ENTRY_FORMAT.md` (sealed payload), `FINALITY.md` (the two cuts), `SOVEREIGN_DOMAINS.md` (`privacy.sealable`), `BATCH_PROGRAMS.md` (the word `declared`), `WASM_NATIVE_PROOFS.md` (`he-seal` as a known program).

### 14.3 Own crate, not Poulpy or fhe.rs

See §3. In short: what must be exact here (samplers from seeds, encodings, bound rules, subset messages) is protocol, and neither library has it or promises to keep its bytes. What is needed is small. Both libraries, and node-seal's BGV, are used as oracles in the tests.

### 14.4 A `ring` word in the runner

A host word for the negacyclic NTT and pointwise multiply-add over fixed primes, priced by formula (`c_ntt·N·log2 N·L`, `c_pw·N·L`), would speed up replay. **Not now**, because:

- replay is already cheap here: B12 sums are additions, products are pointwise in the NTT domain, and the heavy work (decryption shares, opening windows) runs natively on devices, not in metered programs;
- the real cost is in proofs of `he-seal` (§9.4), and a host word does not exist inside a `wasm-native` proof.

**What decides it:** the measurement of phase 3. If `he-seal` is too slow, the right lever is a chip in `wasm-native` that proves an NTT layer or a row of butterflies at once, with the same word exposed to programs so that the proved and the replayed code are one. If replay of `he-eval` turns out to dominate somewhere (B13 key switching), the word alone may follow. Either is then a change of the runner's rules (`chronolog-wasm-rules/v4`) with a corpus.

---

## 15. Interfaces

### 15.1 Rust

```rust
// params.rs
pub enum Set { L10, B12, B13 }
pub struct Params { pub set: Set, pub n: usize, pub q: &'static [u32], pub p: Option<u32>, pub psi: &'static [u32], pub l_s: u32, pub l_e: u32 }
pub fn params(set: Set) -> &'static Params;
pub struct Committee { n: u8, f: u8 }
impl Committee {
    pub fn new(n: u8, f: u8) -> Result<Self, HeError>;          // n = 3f + 1, n ≤ 13
    pub fn subsets(&self) -> u32;                                // C(n, f)
    pub fn members(&self, rank: u32) -> Vec<u8>;
    pub fn ranks_of(&self, seat: u8) -> Vec<u32>;
    pub fn dealer(&self, rank: u32, skip: &[u8]) -> Option<u8>;  // the next in turn: skip who was convicted, has dealt it or was passed over
}

// hash.rs
pub fn h(tag: &str, x: &[u8]) -> [u8; 32];
pub fn prf(k: &[u8; 32], tag: &str, x: &[u8]) -> [u8; 32];
pub fn xof(tag: &str, x: &[u8]) -> Xof;
pub fn prf_xof(k: &[u8; 32], tag: &str, x: &[u8]) -> Xof;

// ring.rs
pub struct Poly { pub set: Set, pub level: u8, pub ntt: bool, pub r: Vec<u32> }  // prime-major residues; level 6 of B13 is QP, and no ciphertext has it
pub fn ntt(p: &mut Poly); pub fn intt(p: &mut Poly);
pub fn add(a: &Poly, b: &Poly) -> Poly; pub fn sub(a: &Poly, b: &Poly) -> Poly; pub fn pointwise(a: &Poly, b: &Poly) -> Poly;
pub fn pack(p: &Poly) -> Vec<u8>; pub fn unpack(set: Set, level: u8, ntt: bool, b: &[u8]) -> Result<Poly, HeError>;

// sample.rs
pub fn uniform_ntt(set: Set, prime: usize, x: &mut Xof) -> Vec<u32>;
pub fn ternary(n: usize, x: &mut Xof) -> Vec<i8>;
pub fn cbd21(count: usize, x: &mut Xof) -> Vec<i8>;
pub fn smudge(bits: u32, x: &mut Xof) -> i128;
pub fn subset_secret(set: Set, seed: &[u8; 32]) -> (Vec<i8>, Vec<i8>);       // s_A, e_A, capped

// ceremony.rs
pub fn domain_id(log: &[u8; 32], name: &str) -> [u8; 32];
pub fn eid(he_domain: &[u8; 32], epoch: u64, roster_digest: &[u8; 32]) -> [u8; 32];
pub fn seed_commit(eid: &[u8; 32], rank: u32, seed: &[u8; 32]) -> [u8; 32];
pub fn box_seal(eid: &[u8; 32], from: u8, to: u8, ek: &[u8; 1184], coins: &[u8; 32], seeds: &[[u8; 32]]) -> Result<Vec<u8>, HeError>;   // refuses an ek that is none
pub fn box_open(eid: &[u8; 32], from: u8, to: u8, dk_seed: &[u8; 64], bx: &[u8], count: usize) -> Result<Vec<[u8; 32]>, HeError>;
pub fn box_open_with_coins(eid: &[u8; 32], from: u8, to: u8, ek: &[u8; 1184], coins: &[u8; 32], bx: &[u8], count: usize) -> Result<Vec<[u8; 32]>, HeError>;
pub fn key_seed(seed_a: &[u8; 32], kid: &[u8; 32]) -> [u8; 32];
pub fn label_seed(seed_a: &[u8; 32], lid: &[u8; 32]) -> [u8; 32];
pub fn window_lid(eid: &[u8; 32], domain: &[u8; 32], window_ms: u32, day: u64, window: u32) -> [u8; 32];
pub fn day_path(leaves: &[[u8; 32]], at: usize) -> ([u8; 32], Vec<[u8; 32]>);                 // root, and the nodes beside the way, from the leaf up
pub fn part_counts(c: &Committee, rank: u32, window: u32, per_day: u32, part: &[u8], proofs: &[PartProof]) -> bool;    // f + 1 different members

// lkem.rs
pub fn lk_part(lid: &[u8; 32], seed: &[u8; 32]) -> Poly;                      // b̂_A
pub fn lk_public(lid: &[u8; 32], parts: &[Poly]) -> LkPublic;
pub fn lk_secret(lid: &[u8; 32], seeds: &[[u8; 32]]) -> (LkSecret, LkPublic);
pub fn lk_encaps(pk: &LkPublic, m: &[u8; 32]) -> (LkemCt, [u8; 32]);
pub fn lk_decaps(sk: &LkSecret, pk: &LkPublic, ct: &LkemCt) -> Option<[u8; 32]>;
pub fn day_leaves(eid: &[u8; 32], domain: &[u8; 32], window_ms: u32, day: u64, seeds: &[(u32, [u8; 32])]) -> Result<Vec<[u8; 32]>, HeError>;   // the seat's ranks with seed_A
pub fn lk_reseal(seed_a: &[u8; 32], lid: &[u8; 32], next: &LkPublic) -> Vec<u8>;
pub fn lk_reseal_open(sk: &LkSecret, pk: &LkPublic, sealed: &[u8]) -> Option<[u8; 32]>;

// bgv.rs
pub struct Nu(pub u128);
pub struct PublicKey { .. } pub struct Ciphertext { .. } pub struct Plaintext { .. } pub struct RelinKey { .. }
pub struct KeyShape { pub set: Set, pub t: u64, pub s: u32, pub kappa: u32 }  // s = subsets, 1 for a person's key
pub fn bgv_part(shape: &KeyShape, kid: &[u8; 32], seed: &[u8; 32]) -> Result<Poly, HeError>;
pub fn bgv_public(shape: &KeyShape, kid: &[u8; 32], parts: &[Poly]) -> Result<PublicKey, HeError>;
pub fn single_keygen(set: Set, t: u64, seed: &[u8; 32]) -> Result<(SecretKey, PublicKey), HeError>;   // by σ of §8.9
pub fn encrypt(pk: &PublicKey, m: &Plaintext, seed: &[u8; 32]) -> Result<Ciphertext, HeError>;
pub fn add(a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext, HeError>;
pub fn sub(a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext, HeError>;
pub fn add_plain(a: &Ciphertext, p: &Plaintext) -> Result<Ciphertext, HeError>;
pub fn mul_scalar(a: &Ciphertext, k: i32) -> Result<Ciphertext, HeError>;
pub fn mul_plain(a: &Ciphertext, p: &Plaintext) -> Result<Ciphertext, HeError>;
pub fn mul(a: &Ciphertext, b: &Ciphertext, rlk: &RelinKey) -> Result<Ciphertext, HeError>;
pub fn mod_switch(a: &Ciphertext, drop: u8) -> Result<Ciphertext, HeError>;
pub fn nu_max(shape: &KeyShape) -> Nu;
pub fn share(shape: &KeyShape, ct: &Ciphertext, seed_k: &[u8; 32], j: &[u16]) -> Result<Vec<u32>, HeError>;
pub fn combine(ct: &Ciphertext, j: &[u16], shares: &[&[u32]]) -> Result<Vec<i32>, HeError>;   // one per subset, in rank order; representatives in [−t/2, t/2)
pub fn decrypt_single(sk: &SecretKey, ct: &Ciphertext) -> Result<(Vec<i64>, u128), HeError>;  // values, measured noise: no defence against made-up answers (§8.9)

// rkg.rs (B13)
pub fn rkg_round1(kid: &[u8; 32], seed_k: &[u8; 32]) -> Rkg1;
pub fn rkg_sum1(parts: &[Rkg1]) -> Result<Rkg1, HeError>;
pub fn rkg_round2(kid: &[u8; 32], seed_k: &[u8; 32], sum1: &Rkg1) -> Result<Rkg2, HeError>;
pub fn rkg_finish(sum1: &Rkg1, parts: &[Rkg2]) -> Result<RelinKey, HeError>;

// pred.rs, seal.rs, circuit.rs
pub enum Predicate { Range { lo: i32, hi: i32, count: u16 }, Choose { k: u16, w: u16, least: u16, most: u16 },
                     Monotone { levels: u16, limbs: u8, bits: u8, most: u32, first: u64, step: u64, scale: u64, budget: u64 },
                     Square { bits: u8, limbs: u8 } }
pub fn holds(p: &Predicate, m: &Plaintext) -> bool;
pub fn seal_statement(input: &[u8]) -> Result<([u8; 128], Ciphertext), HeError>;             // what he-seal runs
pub struct Message { pub most: u128, pub signed: bool, .. }                                   // μ, signed, len of §8.4
impl Job { pub fn messages(&self, set: Set, inputs: &[Option<Predicate>]) -> Result<Vec<Message>, HeError>; }        // one for each output; None: left out
pub struct Input<'a> { pub row: Option<&'a Contribution>, pub content: &'a [u8], pub proved: Option<[u8; 128]> }     // what the accepted proof opens, or none
pub fn eval(job_ref: &[u8; 32], job: &Job, shape: &KeyShape, pk: &PublicKey, rlk: Option<&RelinKey>, inputs: &[Input]) -> Result<(JobHeader, Vec<Ciphertext>), HeError>;
impl OutputHeader { pub fn combine(&self, shape: &KeyShape, shares: &[&[u32]]) -> Result<Vec<i32>, HeError>; }       // read as its `signed` says

// codec.rs: encode/decode of every record in §11.1, strict
```

`KeyShape` of a threshold key follows from its `KeyRequest` and the epoch's `n` alone. `HeError` is one enum with a reason for each refusal (`NotCanonical`, `Bound`, `Budget`, `Level`, `Set`, `Box`, `Committee`, `Predicate`, `Job`). Whatever reason `eval` gives, the seat posts the same `HeRefuse`.

### 15.2 The module `he.wasm`

No imports; exports its memory and:

```text
he_alloc(len: u32) -> u32
he_free(ptr: u32, len: u32)
he_call(op: u32, in_ptr: u32, in_len: u32) -> i32          0 ok, < 0 an HeError code
he_out_ptr() -> u32
he_out_len() -> u32
```

Input and output of each op are canonical CBOR. **Inputs are maps** with no `v`, and an unknown field is refused. **A record inside an input or an answer is a byte string that holds its canonical bytes**, so its hash is over the very bytes that were given; a record that is the whole answer is those bytes. A `Poly` is the byte string of its `pack`, in the NTT domain. Residues at single coefficients are packed as in §11.2, one output at a time. `shape` is `{set, t, s, kappa}`. No randomness inside: callers pass seeds and coins. What the crate's functions would stop on is refused before.

| op | name | in | out |
|---|---|---|---|
| 1 | `single_keygen` | `{set, t, seed}` | `{sk, pk}` |
| 2 | `encrypt` | `{pk, m, seed}` | `Ciphertext` |
| 3 | `decrypt_single` | `{sk, ct, allowed?: bstr16}`: with `allowed`, more noise is refused | `{values: [int], noise: bstr16}` |
| 4, 5 | `add`, `sub` | `{a, b}` | `Ciphertext` |
| 6, 8 | `add_plain`, `mul_plain` | `{a, p}` | `Ciphertext` |
| 7 | `mul_scalar` | `{a, k: int}` | `Ciphertext` |
| 9 | `mul` | `{a, b, rlk}` | `Ciphertext` |
| 10 | `mod_switch` | `{a, drop}` | `Ciphertext` |
| 11 | `seal_statement` | `SealInput` itself | `{stdout: bstr128, ct}` |
| 12 | `box_seal` | `{eid, from, to, ek, coins, seeds}` | `bstr`; refused for an `ek` that is none |
| 13 | `box_open` | `{eid, from, to, dk: bstr64, box, count}` | `[bstr32]` |
| 14 | `box_open_with_coins` | `{eid, from, to, ek, coins, box, count}` | `[bstr32]` |
| 15 | `derive` | `{kind: "key", seed, kid}` or `{kind: "label", seed, lid}` | `bstr32` |
| 16 | `bgv_part` | `{shape, kid, seed}` | `Poly` |
| 17 | `bgv_public` | `{shape, kid, parts}` | `PublicKey` |
| 18 | `lk_part` | `{lid, seed}` | `Poly` |
| 19 | `lk_public` | `{lid, parts}` | `{b: Poly, pkid}` |
| 20 | `lk_encaps` | `{lid, b: Poly, m}` | `{ct, K}` |
| 21 | `lk_decaps` | `{lid, seeds, cts}`: the seeds of all subsets, and everything that was sealed to the label | `[K or null]` |
| 22 | `share` | `{shape, ct, seed, J}` | `bstr`, residues |
| 23 | `combine` | `{ct, J, shares: [bstr]}` | `[int]`, in `[−t/2, t/2)` |
| 24 | `rkg_round1` | `{kid, seed}` | `bstr`, the payload |
| 25 | `rkg_sum1` | `{kid, parts}` | `bstr` |
| 26 | `rkg_round2` | `{kid, seed, sum1}` | `bstr` |
| 27 | `rkg_finish` | `{kid, sum1, parts}` | `RelinKey` |
| 28 | `eval` | `{ref, job, shape, pk, rlk?, inputs: [{row: bstr or null, content, proved: bstr128 or null}]}`, `row` being the row's bytes as they stand, null where there is none. Bytes that are no `Contribution` are no error here: that input is left out (§10.2), and its `content` is empty | `{header, outputs: [Ciphertext]}` |
| 29 | `result` | `{shape, header, output, shares: [bstr]}`: the values of one output, read as its `signed` says | `[int]` |
| 30 | `nu_max` | `{shape}` | `bstr16` |
| 31 | `hash` | `{tag, x}` | `bstr32`, `H(tag, x)`: every name, commitment and digest that no other op gives |
| 32 | `day_leaves` | `{eid, domain, windowMs, day, seeds: [[rank, bstr32]]}`: the seat's ranks, ascending, with `seed_A` of each | `bstr`, 32 bytes for each leaf |
| 33 | `day_path` | `{leaves: bstr, at}` | `{root, path: [bstr32]}` |
| 34 | `window_public` | `{n, f, eid, domain, windowMs, day, window, parts: [[Poly, [[seat, root, path]]]]}`: for every rank in order its part and the proofs of `f + 1` members | `{b: Poly, pkid}` |
| 35 | `reseal` | `{seed, lid, next, b: Poly}`: `seed_A`, the old label, the next one and its key | `bstr` |
| 36 | `reseal_open` | `{lid, seeds, sealed}`: the next label, the seeds of all its subsets, what was sealed to it | `[bstr32 or null]` |

### 15.3 TypeScript (`@chronolog/he`)

```ts
export function loadHe(module?: WebAssembly.Module): Promise<He>
export interface He {
  // a person's own key
  keygen(opts: { set: 'B12'; t?: 65536 | 16777216 | 4294967296; seed?: Uint8Array }): { secretKey: Uint8Array; publicKey: Uint8Array }
  encrypt(publicKey: Uint8Array, coefficients: Int32Array, seed?: Uint8Array): Uint8Array
  /** `allowed`: refuses an answer whose noise has grown beyond it. That says nothing of a server that makes answers up (§8.9). */
  decrypt(secretKey: Uint8Array, ciphertext: Uint8Array, allowed?: bigint): { values: BigInt64Array; noise: bigint }
  add(a: Uint8Array, b: Uint8Array): Uint8Array
  mulPlain(a: Uint8Array, coefficients: Int32Array): Uint8Array
  // sealing
  windowOf(epoch: HeEpoch, domain: Uint8Array, windowMs: number, timeMs: bigint): WindowAt               // { day, window, lid }
  windowKey(epoch: HeEpoch, at: WindowAt, parts: PartWithProofs[]): LabelKey                             // refuses a part without f + 1 roots
  sealEntry(key: LabelKey, at: WindowAt, payload: Uint8Array, aad: Uint8Array): Promise<Uint8Array>      // SealedPayload; `aad`: the entry's header
  encaps(key: LabelKey): { kem: Uint8Array; K: Uint8Array; boxId: Uint8Array }                           // for a sealed field (§7.5)
  openWindow(at: WindowAt, seeds: Uint8Array[], sealed: Sealed[]): Promise<(Uint8Array | null)[]>        // Sealed: { payload, aad }; null: void
  sealToLabel(key: LabelKey, content: Uint8Array, aad: Uint8Array): Promise<Uint8Array>                  // SealedContent
  openLabel(lid: Uint8Array, seeds: Uint8Array[], sealed: Sealed[]): Promise<(Uint8Array | null)[]>
  // contributions
  contribution(opts: { publicKey: Uint8Array; coefficients: Int32Array; predicate: Predicate; ctx: Uint8Array }):
    { ciphertext: Uint8Array; ctid: Uint8Array; run: { stdin: Uint8Array; stdout: Uint8Array } }       // for the prover: `he-seal` gives stdout for stdin, which has the plaintext
  // a keyholder's duties
  keyholder(epoch: HeEpoch, seat: KeyholderSeat): Keyholder
}
type Commits = (Uint8Array | null)[]                                                                     // by rank, what stands now
interface Post<T> { message: T; content: Uint8Array }                                                    // the entry declares the content
/** One seat in one epoch. Where `ranks` may be given, those that are settled already are left out. */
export interface Keyholder {
  deal(ranks: number[], deal: number): HeDeal                                                            // asked again, the same
  check(commits: Commits, deals: HeDeal[]): { check: HeCheck | null; complaints: HeComplain[] }
  open(complaint: HeComplain): HeOpen
  lack(commits: Commits): HeLack | null
  hand(lack: HeLack, commits: Commits): HeHand | null
  handed(hand: HeHand, commits: Commits): void
  keyParts(request: KeyRequest, ranks?: number[]): Post<HeSubsetMsg>
  labelParts(request: LabelRequest, ranks?: number[]): Post<HeSubsetMsg>
  relinParts(request: KeyRequest, sum: Uint8Array | null, ranks?: number[]): Post<HeSubsetMsg>           // round 1, or 2 with the sum
  confirm(kind: 'lk' | 'bgv' | 'rkg1' | 'rlk', of: KeyRequest | LabelRequest, settled: Uint8Array[], sum1?: Uint8Array): Post<HeConfirm>
  dayRoot(domain: Uint8Array, windowMs: number, day: bigint): { root: HeDayRoot; part: (rank: number, w: number) => Uint8Array; proof: (rank: number, w: number) => Uint8Array[] }
  reveal(labels: { lid: Uint8Array; ranks?: number[] }[]): HeReveal
  reseal(lid: Uint8Array, next: { lid: Uint8Array; b: Uint8Array }, ranks?: number[]): Post<HeSubsetMsg>
  evaluate(ref: Uint8Array, job: Job, key: EvalKey, inputs: EvalInput[], plaintext: (name: string) => Uint8Array): Evaluated | null    // null: refused
  header(ref: Uint8Array, run: Evaluated | null): { message: HeHeader | HeRefuse; content: Uint8Array | null }
  shares(request: KeyRequest, run: Evaluated, ranks?: number[]): Post<HeShare>                           // for a job that is taken
  result(request: KeyRequest, header: Uint8Array, settled: Uint8Array[]): HeResult
  erase(): void                                                                                          // the whole epoch (§5.8)
}
```

`HePass` and `HeSeen` need no secret. `Duties` makes them, and says from the program's state and the device's clock what a seat posts when.

Seeds live in the device's key store, never in page storage, and are erased by §5.8.

---

## 16. Tests

### 16.1 An independent reference

`rust/he/ref`: Python, integers only, written **by somebody who has not read the Rust**, from this document alone. It implements the samplers, the NTT both by definition (the sum in §4.4) and by a fast transform, schoolbook negacyclic products, BGV, LKEM, the box (with an ML-KEM written apart and held against fixed answers of a separate library), the rules for noise and message, CRT, subsets and dealers, the labels of windows and the Merkle roots. It writes vectors: for fixed seeds, the bytes of every record and every intermediate value. The crate must match them byte for byte on x86-64, aarch64, `wasm32-unknown-unknown` with and without `simd128`, and `wasm32-wasip1`, in Node, Chromium and workerd. Any mismatch is a bug in the crate or in this text, and the text is fixed first.

### 16.2 Noise and message bounds

- Random circuits with every op at every level, secrets known to the test: measured `‖v‖∞ ≤ ν` after every step, a million steps per set.
- Worst cases: plaintexts all `2^15 − 1` or `−2^15`, signs aligned with the secret, Choe-Kang-Stehlé's constructions; again measured `≤ ν`.
- Decryption correct at every `ν ≤ ν_max`, and every op refused where `2t·ν + t ≥ Q_level`, or where `ν` has saturated, at level 5 of B13 as well.
- The same circuits over the integers: no coefficient passes `μ`, none beyond `len` is other than 0, and none is negative where it is not signed. With products that go around: `X^(N−1)·X` is signed and decodes to −1.
- The rules themselves against a second implementation in Python with exact integers.

### 16.3 Oracles

Decrypted results of the same circuits equal those of Poulpy, fhe.rs (BFV, at the level of values) and node-seal's BGV, with fresh randomness on their side.

### 16.4 Attacks (each must fail, and the test says how)

- `(0, 1)` and `(0, Δ)` submitted as contributions without a proof, and with a proof of another ciphertext, key, predicate or context.
- A copied ciphertext and proof under another contributor's context. A contribution whose content was not declared (the program refuses it), and one whose content is not what its name says.
- One bad input in a job that names each: the others' outputs are as without it, and its bit is 0.
- A dealer that gives two members different seeds; a false complaint; a complaint of a box that there never was, and one after ready (neither is taken); a box whose `kemct` is not from the coins; an opening with the box of another deal. An honest dealer that is away when it should open: passed over, not convicted. A complaint dated back by more than `turnMs`, and `f` passes: the dealer still opens. A box with a wrong seed for one subset and a right one for another, where another complaint voids the first one before: the dealer is convicted, and not who complained.
- A seat with a wrong box after ready: gets the seed from another member, also where one of them answers with a wrong box. A seat that lacks a subset it is not in: refused.
- A corrupt seat posting a wrong part, sum, header, share, result, reveal or re-seal; `f` corrupt seats posting the same wrong value (never settles); `f + 1` (settles: the test documents the limit).
- Shares asked twice for the same ciphertext: identical bytes. Two jobs at once of which one fits the budget: one is taken, and no share is given for the other. Shares beyond `jobs`, after the key's end, outside the scope, for a ciphertext with `ν > ν_max`, at the wrong level: refused.
- Two requests that differ in `dmax`, `set` or condition alone: two ids and two secrets. Two `windowMs`, and two `he` domains with one roster: no label in common.
- A sealed entry in the wrong window; crafted LKEM ciphertexts (void for every replica); a part with fewer than `f + 1` roots behind it (refused by the author); a part chosen after seeing the others (never gets `f + 1`); an early reveal by `f` seats (window stays shut); a `WindowOpen` with a seed that is not the settled one.
- One seed for two `t` and for two sets: different `s`, `e` and `kid`. The test shows with the old rule how the difference of two keys gives `e`.
- A server answering a person's scoring query with `(0, 1)`: **the noise check passes it, with noise 0, and it decrypts to `s`**. What refuses it is the check of the answer against the derivation. Without that, the device's next request is the same as for a good answer.

### 16.5 Protocol

- **TLA+** (`specs/tla`, TLC and TLA-ts, as Chronolog's other models), each rule with a mutant that leaves it out and breaks an invariant. *Ceremony:* whoever is convicted is corrupt, also where a box is judged after some of its subsets were voided; no honest dealer that is there is passed over; honest holders agree; from ready on no seed is public or replaced and each subset has an honest holder; with `2f + 1` honest seats there it gets ready, and every honest seat that is back holds all its seeds. *Labels:* at most one value settles for a subset, the honest one; nobody encrypts to a key with a chosen part; no window opens before an honest seat saw it closed; everything that is wanted opens. *Jobs:* no more is decrypted than the budget; as many jobs as fit come to their result.
- `he-seal` proofs: accepted for each predicate at its edges, refused one past every edge; sizes and times recorded.
- End to end on two real logs: a sealed auction round, a ballot of 1,000 votes with `n = 7`, a private domain whose tally no outsider can read, a window with `f` seats absent and one whose seat posts a wrong root.

### 16.6 Measurements to record here

`he-seal` (B12, B13) natively and in a browser: time, memory, proof size; `he-eval` for 1,000 and 10,000 B12 inputs with their proofs; keyholder work per day for `windowMs = 10,000` and `60,000`; the fuel of `HeUnseal` and of a `HeReveal`, for each `n`; opening a window on a phone.

---

## 17. Build order

| Phase | What | Waits for | Parallel with | Done when |
|---|---|---|---|---|
| **0** | Review of this text by a lattice cryptographer (R2 to R5); lattice estimator on L10, B12, B13 | – | 1 | written answers, numbers in §4.5 |
| **1a** | Crate core: params, hashes, samplers, NTT, packing, codec, LKEM, box, B12, B13 | – | 1b, 1c | vectors of 1b match |
| **1b** | Python reference | this text | 1a | vectors written |
| **1c** | `he` program: entries of §11, settlement by `f + 1`, rows of §12.3; the word `declared`; the preset with `roots:<he domain>`; TLA+ models | – | 1a | models pass; a made-up result is shown to a program on a real log |
| **2** | Ceremony, named labels, windows, `HeUnseal`; `he-keyholder`; the ledger's offers in one step | 1a–1c | 3a | a sealed auction round on two logs |
| **2b** | Sealable domains in `peer-session`: envelope, two cuts, `WindowOpen` | 2 | 3 | a sealed entry opens and folds on two logs |
| **3a** | Single-person keys; keys, shares and combination with the program | 1a, 1c | 2 | §16.2 passes |
| **3b** | `he-seal`, predicates, measurement gate (§9.4) | 1a | 3c | numbers recorded, gate decided |
| **3c** | `he-eval`, jobs, results; ledger `ballot` and `stats` with their laws | 3a | 3b | a ballot end to end |
| **4** | The ledger's auction with only fills out; scoring in the OS and the kit | 3c | – | an auction with only fills out |
| **5** | B13 in the program: the relinearisation key, private matching | 3a, review of R3 | 4 | §16 for B13 |
| **6** | If the gate failed: NTT chip in `wasm-native` and the `ring` word, or a lattice proof. PIR tool around an audited library. Waiting recovery, if wanted | 3b | – | as decided |

Nothing here is offered for real value before phase 0's review is answered, §16.4 passes and R1 is decided.

---

## 18. Open risks and decisions

| | Risk | What would settle it |
|---|---|---|
| **R1** | **Who is a keyholder. Not decided; the owner decides.** (a) Governance names the seats, and can exchange them at each epoch. Everything here can be built so. (b) No fixed list of operators: then a roster is drawn or open to all, and at 4 to 13 seats a draw is not safe (§4.5). That needs a threshold scheme for large committees (Shamir with short coefficients, the 2026 asynchronous constructions), built later in Chronolog when reviewed code exists | the owner's word. The scheme takes any roster of which at most `f` are corrupt. What programs and contracts see (§11.1 requests, §12.2, §12.3) names no seat and would stay under (b) |
| R2 | Statistical smudging at 2^-41 per key, worst-case bounds | review; a Rényi-divergence argument could cut `κ` by half and multiply capacity, but only with a proof that covers decisional security |
| R3 | The two-round relinearisation protocol run with subsets as parties | review, and the circular-security assumption stated |
| R4 | The composition as a whole: RSS with `f + 1` settlement, labelled keys revealed by seed, window parts attested by Merkle roots | review; the TLA+ models cover the protocol, not the cryptography |
| R5 | `wasm-native` is reviewed by nobody outside, and `he-seal` may be too slow for phones and its proofs too large for big ballots | the measurement gate, and the review of `wasm-native` that Chronolog wants anyway |
| R6 | Keyholders' work for short windows (129,600 leaves a day each for 10 s windows with `n = 7`, and parts served when asked) | measure; only for domains that have windows, and nothing is posted for a window that nobody wants |
| R7 | Side channels on devices that hold seeds | the constant-time rule of §4.3, and a review of the crate's secret paths |
| R8 | Liveness when more than `f` keyholders are away: jobs and windows wait | programs have a time after which everybody is where they were; governance can void a window of a sealable domain |
| R9 | Encrypted scoring by a server that nobody can check | rule 2 of §8.9 bounds the leak and does not end it; a proof of the answer would |
