# Computing on hidden data

Status: design. Built from an earlier text: the core of the crate (`rust/he/src`), the independent reference in Python (`rust/he/ref`), the program of the `he` domain, the TypeScript package, `he-seal`, `he-eval` and three TLA+ models (`specs/tla/Keyholder*`). **Contributions no longer are ciphertexts with a proof (§8, §9): no device can make that proof (§2.3).** What of the built code goes and what stays is in §17. Where a number is an estimate and not a measurement it says so: **[est.]**. No cryptographer has reviewed anything here. A review comes before anything of value rests on it (§17).

What it adds to Chronolog:

1. **Sealed entries and sealed fields that open by themselves** once their time is closed: one step instead of commit and reveal, with no bond and nobody who has to come back.
2. **Secrets that open on a condition**: a row that becomes final, a time. Sealed cells, escrowed disclosure, time capsules.
3. **Sums over inputs that nobody sees**, each checked to be a valid one, with only what a program names ever opened: secret ballots, uniform-price auctions in which only the fills come out, private statistics.
4. **Encrypted scoring under a person's own key**, for agents and search, with no committee at all.

The first three rest on one ceremony that gives a set of keyholders their seeds. Only the fourth is homomorphic encryption.

**Open, and for the owner to decide: who the keyholders are** (R1 in §18). This text says what a roster does, and not who is in it.

---

## 1. In short

- **One seed set, two uses.** The keyholders of an epoch share seeds by replicated secret sharing (§5). From them come *labelled keys* (§6), whose secret is published once their condition holds, and *rounds* (§8), in which people contribute numbers that are checked and added up while they stay hidden.
- **Keyholders are `n = 3f + 1` seats, `n ∈ {4, 7, 10, 13}`, default 7;** rounds need `n ≤ 10`. Any `f` of them learn nothing. Any `f + 1` can open everything. **Whatever seats say counts once `f + 1` of them have said the same** (§5.5). That is the only rule by which anything is settled, so there are no proofs on the keyholders' side, and the one dispute is about a box in the ceremony, which a program can open.
- **A contributor splits their numbers into shares and proves to the shareholders together that they are valid.** That is Prio3 of the [IETF's VDAF draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-vdaf/), unchanged. Its aggregators are not the seats but their *subsets*: each subset of `2f + 1` seats plays one of them, from a seed that all its members have. So up to `f` lying or absent seats can neither see a number, nor falsify a sum, nor stop one.
- **It costs milliseconds and a few kilobytes.** A vote among 8 options is 1.1 KB and 0.4 ms in WebAssembly on a laptop, and once in an epoch 23 KB of keys with `n = 7` (§8.6). There is no noise, no smudging and no budget that runs out.
- **Programs see results.** Shares are content, known by name. What a program gets is rows with the numbers it asked for (§9).
- **Rounds are bound to one program.** A round names the topic and program that may ask for openings (its *scope*), what a contribution is, whether single ones may ever be opened, how many numbers may come out and how long it lives. All of that is in its id, and a contribution opens under that id alone.
- **Keyholders work in a domain of its own, one for each circle of readers** (§12). They fold the domains that they serve and say there what they saw. What comes out of it is shown elsewhere as a row, under the same `f + 1`. No domain reads another.
- **Homomorphic encryption is left for one thing:** a server that computes on the query of one person, who alone has the key (§10).

---

## 2. Threat model and honest limits

### 2.1 Who is trusted with what

| Party | May | Is trusted not to |
|---|---|---|
| Keyholders of an epoch (`n = 3f + 1`) | be offline, up to `f` of them; lie, up to `f` of them | collude with more than `f` in one epoch. **Both secrecy and the correctness of results rest on this.** `f + 1` corrupt keyholders decrypt everything under the epoch's keys and can post false results |
| Contributors to a round | be arbitrary and malicious, any number of them, together with `f` keyholders | nothing. What they give is checked before it counts, and a round takes none whose content is not there (§8.4) |
| Programs that ask for labels and rounds | ask for anything within their scope | nothing by others. People who contribute trust the program that the round is scoped to: what it opens, within what the round says, is open |
| Authors of sealed entries and boxes | be arbitrary and malicious | nothing. What does not open is void |
| Members who replay and vote | anything Chronolog allows them | nothing beyond Chronolog's own assumptions. They learn only what is revealed |
| The service, the network | see everything that is sent | nothing |
| A server that answers a person's encrypted query | see the query encrypted, answer anything | **what the person does next** (§10.3) |
| A quantum adversary | exist | nothing: ML-KEM-768, RLWE, SHA-256, BLAKE3 and TurboSHAKE128 only. That a round hides what its shares say, and the check of §9 itself, rest on no assumption about hardness beyond these |

Liveness needs `2f + 1` keyholders online and honest. If more than `f` are away, sealed windows wait and rounds wait. Nothing is decided differently.

### 2.2 What this does not give

- **No protection once `f + 1` keyholders collude.** This is what any threshold scheme gives. Seeds are erased with their epoch (§5.8), so a later collusion cannot read what was sealed or given before.
- **Keyholders are few.** Replicated sharing costs `C(n, f)` secrets, so `n` stays at 13 or below, and at 10 for rounds (§4.5). A roster of that size drawn at random from members is not safe: with 5% of members corrupt, 7 drawn seats have more than 2 corrupt ones with probability 3.8·10^-3 per draw, and 2.6·10^-2 with 10% corrupt. So with this scheme somebody has to say who the seats are. That stands against "never a fixed list of operators" and **is not decided here** (§18, R1).
- **A result is the word of `f + 1` keyholders.** Anybody with the content can check which contributions counted, and that the posted shares add up to the values (§9.2). Whether a share is right only those with its seed can say. Nobody can run the whole of it again, and nothing on the log checks it before it counts.
- **No receipt-freeness.** A voter can prove how they voted by showing their secrets. Coercion is not defended.
- **Metadata stays visible** to the readers of the domain: who contributed, when, to which round, and the size of everything. Whoever uses the same intake secrets twice (§8.3) shows that both are from one person.
- **Adaptive corruption inside an epoch is not defended** beyond the bound `f`. Keyholders are known while they serve.
- **Differencing is the program's business.** The keyholders enforce scope, how many numbers come out, whether single contributions may be opened, one fixed set of inputs for each round and a least number of them. Whether two releases together say more than each alone is decided by the program that the round is scoped to.
- **`minContributions` counts contributions, not honest people.** Whoever brings all but one of them knows their own, and takes them off the sum: what is left is the one honest contribution. A least number helps only as far as the program sees to who may contribute and how often, and even then not against that many who collude.
- **Only sums.** What comes out of a round is linear in what was checked: sums, weighted sums, sums of neighbouring places. No product of two people's numbers, no comparison, no answer of one bit ("under the limit or not") without the sum. §13.7 says what a product would take.
- **A contribution is good for one round and one epoch.** What is asked of it is fixed before it is given.

### 2.3 Why people do not encrypt to a shared key

The obvious design is a public key whose secret the keyholders share: everybody encrypts, anybody adds up the ciphertexts, and the keyholders decrypt the sum. An earlier version of this text had it, with BGV. It fails on the contributors.

**Each ciphertext would need a proof.** Take a public key `b = −a·s + t·e`. The pair `(c0, c1) = (0, t')` with a constant `t'` decrypts to `t'·s`. Added to a tally of honest ballots, it puts the secret key into the result. Smudging does not help, since the leak is in the message and not in the noise, nor does opening less: two crafted ciphertexts give sign and size of every coefficient of a ternary secret. So nothing may be added that is not proved to be an honest encryption of a valid plaintext.

**No device here can make that proof.** `tools/measure-he-seal.ts` ran the encryption under `wasm-native` (commit `af4b6ae2d`):

| Case | Steps | Shards | Proved |
|---|---|---|---|
| B12 (`N = 4096`), a vote, a bid, a range | 18.1 million | 256 | no: a page stops with `OutOfSteps` |
| B13 (`N = 8192`), a range | 46.7 million | no folded proof has room for it | no |

The gate was 30 seconds on a laptop. An i7-1360P makes no proof at all in any of the four cases; a large machine was not tried. A reduction three times cheaper, or a chip for the NTT, would still be far from the one shard that a phone could do. A proof system for lattice relations of its own would be smaller and faster, but it is a second one to write and review, and we found no reviewed implementation for this relation, and no measured time on a phone.

**So the proof is made to fit who checks it.** The contributor does not have to convince everybody, only the keyholders, and these have the contribution in shares already. A proof to shareholders is a few hundred bytes of field arithmetic (§8, §9). What is lost by it is in §8.7.

---

## 3. Choices and what was rejected

| Question | Chosen | Rejected, and why |
|---|---|---|
| Contributions | **Shares, checked by the shareholders together: [Prio3](https://datatracker.ietf.org/doc/draft-irtf-cfrg-vdaf/)**, draft 22 of August 2026 | *Threshold encryption with a proof of each ciphertext* (`he-seal` under `wasm-native`): no device can make the proof (§2.3). *A lattice proof* (LNP22, Ligero): a second proof system to write and review. *No check at all*: one contributor breaks every sum |
| Who is an aggregator | **Each subset of the replicated sharing**, and one that is public | *Each seat is one*: Prio3 hides with one honest aggregator, but gives right sums only if all of them follow the protocol, and stops if one is away. The draft says so itself (its §9). Letting several parties do the same work and comparing is the known remedy: [DPRS23](https://petsymposium.org/popets/2023/popets-2023-0126.pdf) names the "duplicate aggregator" of PLASMA for it, with an honest majority. Replicated seeds give just that, for any `n = 3f + 1`. *Robust protocols with Shamir shares* (Mario, eprint 2024/1428): newer, without reviewed code that we know of, but the way to larger committees (R1) |
| Code for it | **`prio` 0.18.1** of ISRG, pinned, with one function made public (§14.3) | *Our own*: the one part with hard algebra would be ours to get right. It stays small enough to check against two others (§16.3) |
| Encryption under one person's key | **BGV**, own code, `t = 2^16` or more, one parameter set | *BFV, CKKS*: rescaling with floats, or approximate answers. *fhe.rs, Poulpy*: formats that change, more than is needed; they are oracles in the tests (§16.3) |
| Products and comparisons of several people's hidden numbers | **none**. For one person's own there is [HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md) | Threshold BGV with a relinearisation key could do one product of two contributions. It needed the proof that nobody can make, 234 MB of key material for `n = 7`, and a protocol that nobody reviewed in this composition. §13.7 |
| Sharing of seeds | **Replicated** (RSS) over `n = 3f + 1`, subsets of size `2f + 1` | *Shamir*: seeds that all members of a subset have make equal bytes, and so the one rule of `f + 1`. With Shamir each seat has another share, and wrong ones must be found by decoding |
| Robustness | **`f + 1` identical posts per subset** | *Equality among "members of A"* as the sketch had it: a corrupt dealer can give two honest members different seeds, and corrupt members can then back both values. Commitments to seeds (§5.4) and the `f + 1` rule close that |
| Seeds | **One dealer per subset**, a public commitment, a box to each other member, opened on complaint | *Everybody contributes, commit then reveal*: all members of a subset learn its seed anyway, so joint randomness adds nothing to secrecy. A corrupt dealer can only pick a seed that the adversary knows already (§5.9) |
| Seeds of windows | **one `PRF` for each window, revealed when somebody wants it** | *A hash chain over the day*, in which one reveal opens all earlier windows: it opens also what nobody asked for, makes the program hash thousands of steps to compare two reveals, and opens later windows early if the length of windows changes during a day |
| Where keyholders post | **a domain `he` for each circle of readers** (§12.1) | *A topic of the authority domain*: that one holds no topics, and everybody who may read rights would read every tally |
| Resharing at a change of keyholders | **none: new keys.** Labels are re-sealed to the successors (§6.7); rounds finish under their own keyholders | Resharing an RSS secret makes the new shares sums of old ones, so they are no longer short, as labelled keys need them |
| PIR | **not in this crate** (§13.8) | A PIR server is not replayed, so it needs no determinism, and home-made PIR has failed in public |

---

## 4. Notation, primitives and parameters

### 4.1 Rings, integers, representatives

This part is for labelled keys (§6) and a person's own key (§10). Rounds need none of it: their field, encodings and hashes are those of the draft.

- `R_q = Z_q[X]/(X^N + 1)`, `N` a power of two. A polynomial is its `N` coefficients, index 0 first.
- For odd `q`, `[x]_q` is the representative of `x mod q` in `[−(q−1)/2, (q−1)/2]`. For `t = 2^16`, `[x]_t` is the representative in `[−2^15, 2^15 − 1]`.
- `‖x‖∞ = max |x_j|`, `‖x‖_1 = Σ |x_j|`, over centered coefficients.
- RNS: a polynomial modulo `Q = q_0·…·q_{L−1}` is stored as its `L` residue polynomials, prime 0 first.
- All integers on the wire are little-endian. `u16le`, `u32le`, `u64le` are 2, 4, 8 bytes.
- Rust `u128` is allowed: it compiles to 64-bit instructions in WebAssembly. No floats anywhere in the crate.

### 4.2 Hashes and tags

Every hash of this document's own is BLAKE3, in three forms, following the pattern of `member-secret.ts`:

```text
T(tag)          = BLAKE3( utf8("chronolog/he/v1/" ‖ tag) )                 32 bytes
H(tag, x)       = BLAKE3-keyed( key = T(tag), x )                          32 bytes, for public data
PRF(k, tag, x)  = BLAKE3-keyed( key = k, T(tag) ‖ x )                      32 bytes, k secret (32 bytes)
XOF(tag, x), PRFX(k, tag, x)                                                the same, read as BLAKE3's extendable output
```

`x` is always a concatenation of fixed-width fields and of variable fields, each of these preceded by its `u32le` length unless it is the last field. §11.3 lists every tag. SHA-256 appears where Chronolog already uses it (content ids `cas:sha256-…`, entry and fact ids) and for ML-KEM keys and ciphertexts (§5.1, §5.3). ML-KEM-768 is FIPS 203, with the seed form that `packages/crypto` keeps.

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
| `Capped(S, cap, k, tag, x)` | for `c = 0, 1, …`: `y = S(PRFX(k, tag, x ‖ u32le(c)))`; return the first `y` with `‖y‖_1 ≤ cap` |

The ℓ1 caps make worst-case bounds tighter without leaving the distribution in any way that matters: each cap lies 8 standard deviations above the mean, so a resample happens with probability below 10^-15.

| `N` | `L_s` (cap of a ternary secret) | `L_e` (cap of a `Cbd21` error) |
|---|---|---|
| 1024 | 804 | 3,137 |
| 4096 | 2,973 | 11,538 |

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
| **B12** | a person's own key (§10) | 4096 | `67043329, 65929217, 65077249, 64946177` (26 each) | 21389, 17863, 29916, 33917 | 103.9 | 106 |

All primes were checked prime. L10's `q ≡ 1 mod 2048`; every B12 prime `≡ 1 mod 65536`. Secrets are ternary, errors `Cbd21`, as the guidelines assume. The secret of a label is a sum of subsets' secrets (§5.6), which is at least as hard; what an adversary with `f` seats faces is one subset's secret, ternary, under its own RLWE sample. **To do in phase 0:** run the lattice estimator on each set, with the hidden subset's ternary secret and the actual `Cbd21`, and record the result here.

**Keyholder counts.** `S = C(n, f)` subsets. A member holds `C(n−1, f)` seeds.

| `n` | `f` | `S` | seeds per member | L10 worst noise / bound `⌊q/4⌋` | rounds |
|---|---|---|---|---|---|
| 4 | 1 | 4 | 3 | 2^16.3 / 2^24.0 | 5 shares |
| 7 | 2 | 21 | 15 | 2^18.7 / 2^24.0 | 22 shares |
| 10 | 3 | 120 | 84 | 2^21.2 / 2^24.0 | 121 shares |
| 13 | 4 | 715 | 495 | 2^23.8 / 2^24.0 | none: Prio3 names a share in one byte, and `prio` takes at most 254 |

`n = 16` does not fit L10 (2^26.4). **Default `n = 7`.**

**Drawn committees** (probability that more than `f` of `n` drawn seats are corrupt, each independently with probability `p`):

| `p` | `n = 4` | `n = 7` | `n = 10` | `n = 13` |
|---|---|---|---|---|
| 0.01 | 5.9·10^-4 | 3.4·10^-5 | 2.0·10^-6 | 1.2·10^-7 |
| 0.05 | 1.4·10^-2 | 3.8·10^-3 | 1.0·10^-3 | 2.9·10^-4 |
| 0.10 | 5.2·10^-2 | 2.6·10^-2 | 1.3·10^-2 | 6.5·10^-3 |

---

## 5. Keyholders and their seeds

### 5.1 Roster and epoch

A seat of a roster is one device with its ML-KEM-768 wrap key, its *keyholder device*: seeds should not spread over all of a person's devices. An **epoch** is a whole number of UTC days (`86,400,000` ms each) with a fixed roster. The record `HeEpoch` (§11.1) has its number, the seats, `f`, the days, `tailDays` (default 7: how long its keyholders go on serving its labels and rounds after it ends), `beginsMs` (when its seats begin the ceremony, some days before the first day) and `turnMs` (default 600,000: how long they wait for a dealer, §5.4).

The epochs stand in the config of the `he` program (§12.1), with rising numbers and days that do not overlap, and change as any program changes: by a rebind. So there is no right `keyholder`. A program is told an entry's author and no rights, and looks the author up in the roster: an entry for seat `i` counts only if seat `i`'s device signed it. What an epoch was when its ceremony began is kept in the state, and no later config changes it.

- **No epoch begins, or gets ready, that shares a day with a ready one.** So each day has one epoch in force at most, whatever later configs say.
- **A ready epoch stays in the config until a day after its tail.** The program reckons from the config how much work an entry may make, before it sees any state. If a larger committee is taken out too early, entries for it may be stopped for lack of fuel; nothing false comes of it. The preset that changes the config refuses that.
- **One that failed, or is not ready, may be taken out at once,** and has to be before another with the next number takes its days.

```text
rosterDigest = H("roster", u8(f) ‖ for each seat in order: seatId[32] ‖ SHA-256(ek)[32])
eid          = H("eid", domainId(the he domain)[32] ‖ u64le(epochNumber) ‖ rosterDigest)
```

Seats are numbered `0..n−1` in ascending order of their seat ids. Every `ek` passes the check of FIPS 203 §7.2, or the record is refused. `eid` names the log and the `he` domain through `domainId`: two such domains of one log never share a label or a round, even with the same roster.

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
5. **Ready**: every subset is dealt, **no complaint is open**, and at least `n − f` seats have a check that stands. Of these, `f + 1` or more are honest, and any `f + 1` seats meet every subset: so each subset has an honest member with its seed. From then on nothing voids a seed, for labels and rounds rest on them.
6. **Hand on** (`HeLack`, `HeHand`). After that a seat may still lack a seed: its box was wrong and it found out too late. It posts the ranks it lacks. Members of those subsets that hold the seeds answer with a box of §5.3 from themselves, in the order of their seat numbers and a minute apart, until the lack is gone. The seat holds each seed against its commitment, so a wrong answer is as none, and then posts its `HeCheck`, which ends the lack. Nobody learns a seed by it that they were not owed: the program takes a lack only of subsets that the seat is in, and an honest member looks at that again. A seat that was away needs none of this: its boxes lie in the log.
7. **Erase**: each dealer erases its box coins at ready. Each seat keeps only its `C(n−1, f)` seeds.

What a convicted seat posts is ignored for the rest of the epoch, and its check is none. The conviction is a row for governance. If more than `f` seats are convicted, or a subset has no dealer left, the ceremony has failed (`failed`, §12.3), and there has to be an epoch with the next number. With `2f + 1` honest seats present throughout that does not happen. A subset has `2f + 1` turns. At most `f` of them are of seats that are corrupt or away. An honest dealer that is there is not passed over, and its deal is voided only by a complaint that convicts who made it, so at most `f` times.

**What `turnMs` has to cover:** the time by which one seat sees an entry closed later than another, and then the dealer's answer on its way to all. With closing in seconds the default leaves much room. If the log or the network stands still for longer, honest dealers can lose turns. That convicts nobody and gives away no seed. At worst the ceremony fails and is held again.

Sizes: a box has `1,120 + 32k` bytes. For `n = 7` a dealer deals 2 to 4 subsets and a Deal entry has up to 6 boxes of a few seeds, about 7 KB; for `n = 13` it deals 55 subsets, 12 boxes of about 37 seeds, about 30 KB.

### 5.5 The rule of `f + 1`

Whenever every member of a subset `A` is to compute the same bytes from `seed_A` and public inputs, each posts its value, or the name of the content that holds it. **The value of `A` is settled once `f + 1` members of `A` posted the same bytes.** At most `f` seats are corrupt, so `f + 1` posters include an honest one, and all honest members hold the same seed (§5.4): a settled value is the correct one, and at most one value settles. What all seats say together (a sum, who counted in a round, a row they saw) is settled the same way among all `n`, on the whole of the post but its `seat`.

Four things make it work, and hold for every post:

- **A seat backs only what it computed or saw itself.** It never repeats what others posted.
- **`f + 1` and not more.** With `2f + 1` needed, one silent seat would stop everything.
- **Named content is declared by the same entry.** A log orders an entry once its content is there, so what was settled can be had. A seat leaves out the subsets that are settled already, so there are `f + 1` copies of each and not `2f + 1`.
- **Posting once.** A seat's first post on a subject counts. An entry that the program refused is no post. If it differs from what settles, it is a signed contradiction, and the program keeps it (`dissent`, §12.3).

### 5.6 What the seeds give

```text
rid               = H("rid", bytes(Round))                                         round (§8.1)
lid               = H("lid", bytes(LabelRequest))                                  named label (§6.2)
lid_{D,d,i}       = H("lid-win", eid ‖ domainId(D) ‖ u32le(windowMs) ‖ u64le(d) ‖ u32le(i))      window (§6.3)
seed_{A,lid}      = PRF(seed_A, "label", lid)                                      either kind of label
coin_{A,rid}      = PRF(seed_A, "check", rid)                                      the subset's part of a round's check key (§9.1)
d_A ‖ z_A         = the first 64 bytes of PRFX(seed_A, "intake", ε)                the seed of its intake key (§5.7)
```

Both requests name the epoch by its `eid`. **All that a label or round was asked for with is in its id.** So there cannot be two sets of terms or two conditions for the same secret, and whoever has checked an id against a request knows what it is for.

From the seed `σ = seed_{A,lid}` of a label a subset's secret and error are

```text
s_A = Capped(Ternary, L_s, σ, "sk-s", ε)           ε: empty input
e_A = Capped(Cbd21(·, N), L_e, σ, "sk-e", ε)
```

and the label's secret is `s = Σ_A s_A`, its error `e = Σ_A e_A`. So `‖s‖∞ ≤ S`, `‖s‖_1 ≤ S·L_s`, `‖e‖∞ ≤ 21·S`, `‖e‖_1 ≤ S·L_e`.

### 5.7 Intake keys

What a contributor gives to subset `A` is encrypted to a key of the subset and not of its seats:

```text
(ek_A, dk_A) = ML-KEM-768.KeyGen_internal(d_A, z_A)                          FIPS 203
```

Every member has the same `dk_A`, so all of them decapsulate the same ciphertext to the same 32 bytes, also where it is no honest one: FIPS 203 then gives a value that follows from `z_A`. **So no contributor can give two members of a subset different things,** and nobody has to complain about what they got.

When an epoch with `n ≤ 10` is ready, each seat posts the `ek_A` of its subsets (`HeSubsetMsg`, kind `intake`, by the rule of §5.5), and then confirms the list `ek_{A_0} ‖ … ‖ ek_{A_{S−1}}` (`HeConfirm`, kind `intake`). That happens once in an epoch. The list has `1,184·S` bytes, 24.9 KB for `n = 7`.

### 5.8 Erasure

A seat stores the seeds `seed_A` and nothing that follows from them: what it needs for a round or a label it derives anew. So there is one erasure, of the whole epoch: a day after its tail has ended, by the seat's own clock (§12.5), and once every opening that was taken is answered. To erase less earlier would gain nothing, as `seed_A` gives it all. Nothing checks erasure. It bounds what a later collusion gets.

### 5.9 Why one dealer is enough, and why there is no rogue key

- All members of `A` learn `seed_A`. Joint randomness would hide it from nobody who matters.
- A corrupt dealer of `A` can choose `seed_A`. It then knows `s_A`, which it knew anyway. The sampler makes `s_A` short whatever the seed.
- A public part counts only with `f + 1` members behind it, each of whom computed it from the committed seed. So nobody can choose a part after seeing another, whenever it is posted, and no combination of chosen parts cancels the hidden subset `H`: it is the complement of the corrupt seats, all of its members are honest, its dealer is honest, and its `b_H` is a fresh RLWE sample. Subtracting everything the adversary knows from the combined public key leaves exactly that sample.
- For rounds the same subset `H` is the one honest aggregator that Prio3 needs (§8.5). That a dealer chose some of the others' seeds is no more than that it knows them.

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

Each seat posts the parts `b̂_A` of its subsets (`HeSubsetMsg`, kind `lk-part`). Once every subset is settled each seat adds the parts up and confirms the sum with its `pkid` (`HeConfirm`, kind `lk`). The label's public key counts when `f + 1` seats confirmed the same. `S` parts of 3,328 bytes lie in content; the log holds their names.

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

### 6.8 Epoch beacons

A labelled key's revealed seeds also provide an **ungrindable randomness beacon** with no new primitive and no extra ceremony:

```text
beaconLabel(domain, epoch, context) = H("beacon-label", domain[32] ‖ u64le(epoch) ‖ context)
beacon(domain, eid, lid, opened)    = H("beacon", domain[32] ‖ eid[32] ‖ lid[32] ‖ opened[32])
```

where `opened = H("seeds", seed_{A_0,lid} ‖ … ‖ seed_{A_{S−1},lid})` is the `open` digest written into `label/<lid>` once all `S` subsets settle under `f + 1` (§6.2, §6.3, §12.3). A caller binds a window (`windowLabelId`) or a named `LabelRequest` whose `label` is `beaconLabel(domain, epoch, context)` (committing e.g. to a prior Roll root or draw id). Because every subset seed is fixed when the epoch becomes ready and at least one subset `H` contains no corrupt seat (§5.9), `f` corrupt keyholders cannot predict the beacon before the condition holds and cannot bias it by reordering entries, choosing timestamps, or posting forged shares. Cross-log contracts reading `label/<lid>` via `ShownPart` derive the exact same 32 bytes as full `HeState` readers. If more than `f` seats are offline, the beacon waits and refuses rather than falling back to grindable hashes.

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

## 8. Rounds: numbers that nobody reads

### 8.1 A round

A scoped program asks with a `Round` (§11.1), a row of its own state (§12.2): the epoch, the scope (`domain`, `topic`, `program`), a `nonce`, and what every contributor can hold it to:

- `kind`: what a contribution is (§8.2);
- `each`: whether single contributions may be opened, or sums alone;
- `numbers`: how many numbers may ever come out;
- `minContributions`: with fewer that count, nothing comes out;
- `life`: how long openings may be asked for, 1 to 30 days and never beyond the epoch's tail.

`rid = H("rid", bytes(Round))`. **A round needs no key of its own, so contributions can begin with the entry that writes the row.** A round is refused (§12.3) if its epoch is not ready, or its tail is over before `life` is (`ended`), or if a field is out of range or `n > 10` (`bound`). Whoever contributes looks that up first. If they did not, nothing of theirs is ever opened.

### 8.2 Kinds

Each is a circuit of Prio3's proof system over `Field128`, whose encoded input has `M` elements and whose output is a vector. All have one gadget, `ParallelSum(Mul(), c)` with `c = ⌈√M⌉`, and `PROOFS = 1`. `bitlen(x)` is the number of bits of `x`.

| Kind | Fields | A contribution | Output | Circuit | `M` |
|---|---|---|---|---|---|
| `choose` | `k, most` | at most `most` of `k` options | `k` places, 0 or 1 | the draft's `Prio3MultihotCountVec(k, most, c)` | `k + bitlen(most)` |
| `numbers` | `len, most` | `len` numbers from 0 to `most` | these | the draft's `Prio3SumVec(len, most, c)` | `len·bitlen(most)` |
| `spread` | `bits` | a number `x < 2^bits` | `x, x²` | our own, codepoint `0xFFFF4801` | `bits + 1` |
| `order` | `levels, first, step, scale, most` | so many units, `q ≤ most`, at one price of a grid, covered by a budget | `levels` places: `q` at the chosen price, 0 elsewhere | our own, codepoint `0xFFFF4802` | `levels + bitlen(most) + g` |

Ranges: `1 ≤ most ≤ k`; `len ≥ 1`, `1 ≤ most < 2^64` for `numbers`; `1 ≤ bits ≤ 31`; `1 ≤ levels ≤ 1,024`, `1 ≤ most < 2^32`, `scale ≥ 1`, and the highest price `first + (levels − 1)·step` below `2^64`. `M ≤ 4,096` always.

- **Nobody is made to choose.** A blank vote is a valid one. How many were blank is the difference between who counted and the sum of the options (with `most = 1`).
- **Negative numbers** are moved by a constant that everybody knows, and the program takes it off again.
- **Weights** are no part of a contribution: the program writes them beside it and the opening multiplies by them (§9.3).

**Our two circuits** are written as the draft writes its own (its §7.3.2). Both are a list of `M` checks `a·b = z` with `a`, `b`, `z` affine in the input, and some affine values that have to be 0. The checks are cut into calls of `c`. With the joint randomness `r_i` of call `i`, output 0 of the circuit is

```text
Σ_i ( ParallelSum( (r_i^{j+1}·a_{ic+j}, b_{ic+j}) for j = 0..c−1 )  −  Σ_j r_i^{j+1}·z_{ic+j} )
```

where missing checks are `0·0 = 0`, and the affine values are the further outputs. Constants are divided by the number of shares, as the draft asks.

```text
spread:  input  x_0 … x_{bits−1}, y                     X = Σ 2^i·x_i
         checks x_i·(x_i − 1) = 0  for each i;   X·X = y
         truncated to (X, y)

order:   input  v_0 … v_{levels−1}, then q in the draft's range-checked encoding for [0, most], then g bits of a slack w
         checks b·(b − 1) = 0  for each bit b of q and w;   v_p·(v_p − q) = 0  for each p
         zero   Σ_p v_p − q;    Σ_p (first + p·step)·v_p + w − min( budget·scale, most·(first + (levels − 1)·step) )
         g = bitlen( most·(first + (levels − 1)·step) ),  at most 96
         truncated to v
```

Why `order` holds: each place is 0 or `q`, and together they are `q`. In a field of 128 bits with `q < 2^32` that means exactly one place, or `q = 0`. Price times quantity, and the slack, stay below `2^97`, so nothing wraps and the budget covers the order. `budget` differs from person to person and is a field of the contribution's row (§8.4).

### 8.3 What a contributor makes

**Once in an epoch, the intake secrets.** For each rank `r` a shared secret with the subset, `(kemct_r, K_r) = ML-KEM-768.Encaps(ek_{A_r})`. The ciphertexts `kemct_0 ‖ … ‖ kemct_{S−1}` are one content, `keys`, which every contribution of theirs in this epoch names. Whoever wants two contributions not to be linked makes two.

**For each contribution**, also for each change of an earlier one:

```text
give        = H("give", rid ‖ u64le(budget, or 0) ‖ path)            path: canonical CBOR of the steps of the contribution's row
nonce       = 16 fresh random bytes
seed_r ‖ blind_r = the first 64 bytes of PRFX(K_r, "give-seed", give ‖ nonce)           r = 0 … S − 1
rand        = seed_0 ‖ blind_0 ‖ … ‖ seed_{S−1} ‖ blind_{S−1} ‖ 64 fresh random bytes
(public, shares) = Prio3.shard(ctx = give, measurement, nonce, rand)                     SHARES = S + 1
share       = public ‖ shares[0]                                                          both as the draft encodes them
```

**`share` is content that everybody may read.** Prio3 gives its first aggregator long vectors and all others a seed of 64 bytes. Here the first aggregator is *nobody*: its share lies open, everybody computes its part, and it counts as one that the adversary has. Aggregator `r + 1` is the subset `A_r`, and its 64 bytes are sent to no one, since its members derive them from `kemct_r`. So a contribution is one content of a few kilobytes, whatever the size of the committee.

The nonce must be fresh: two contributions with the same seeds would show the difference of what they say. And it must be random and not chosen by anybody else (the draft's §9.2). Both hold, because the device draws it.

### 8.4 The contribution's row

`Contribution` (§11.1) in the scoped program's state: the round, the nonce, the weight, the budget where the kind has one, and the names of `keys` and `share`.

**The program writes it only if the entry that brings it declared both as its content.** A batch program asks with the word `declared(hash)` (§14.1), a reducer with `tx.declared(hash)`. A log orders an entry only once its declared content is there, so it can be had. Otherwise a contributor who names content and keeps it back would stop the whole round: no keyholder could say that it is invalid, only that they lack it. Declaring `keys` again with each contribution costs its name and no second upload.

The path of the row is in `give`. So a contribution copied into somebody else's row is noise there and does not count, nobody votes as somebody else voted without knowing how, and one person's ballot cannot be counted twice. The program has only to see to it that each person has one path.

### 8.5 Why this holds

*Hidden.* Prio3 hides every contribution if one aggregator is honest, whatever the others and the contributors do ([DPRS23](https://petsymposium.org/popets/2023/popets-2023-0126.pdf), Theorem 4.3). With `f` corrupt seats there is a subset `H` without any of them (§5.2). It is the honest aggregator. Its seed is unknown to the adversary, as `K_H` is hidden by ML-KEM under a key that only its members have. The public share is one more corrupt aggregator. The theorem lets the adversary choose the check key, but demands that it is fixed before contributions are made: here it follows from seeds that are fixed when the epoch is ready.

*Right.* Prio3 leaves every invalid contribution out if all aggregators follow the protocol and the contributors do not know the check key (Theorem 4.2). All follow it, since what a subset says is settled by `f + 1` equal posts and so is the correct value (§5.5), though `f` of its members may lie. The check key needs `coin_H`, which the adversary cannot have before an honest seat posts it, and that happens after the program has fixed the inputs (§9.1).

*Not stopped.* Every subset has `f + 1` honest members or more. What a contributor sends cannot split them: a key and a ciphertext give all of them the same bytes (§5.7), and content is the same for all.

*Once.* **A contribution is checked once, with one key.** A second check with another would be a second query to a proof that hides under one only. So a round's check key is a function of the round alone, and its inputs are fixed by its first opening. To ask again gives the same bytes.

*Later.* The secrets of intake are erased with the epoch. Shares, ciphertexts and posts stay, and say nothing without them, also to a quantum computer, as far as ML-KEM-768 holds. Cheating one needs 2^60 or so successive evaluations of TurboSHAKE by Grover's search within the life of the round, which is in every hash **[est.]**. If a reviewer finds that too little, `PROOFS = 2` squares the error and adds 208 bytes to a small ballot.

### 8.6 What it costs

Measured on an i7-1360P with `prio` 0.18.1 and `ml-kem` 0.3.8, one thread, natively and in WebAssembly under Node, as an experiment outside the repository with our two circuits written against `prio`'s traits. No phone was measured. If one takes five times as long, every number for a contributor stays below 0.1 seconds for `n ≤ 7` **[est.]**.

`n = 7`, for each contribution:

| | `share` | made in, native / wasm | what each of the 21 subsets posts | checked in, each share, native / wasm |
|---|---|---|---|---|
| `choose`, 8 options, one | 1,088 B | 0.16 / 0.4 ms | 160 B | 0.02 / 0.06 ms |
| `choose`, 256 options, one | 6,400 B | 1.0 / 3.3 ms | 608 B | 0.2 / 0.7 ms |
| `numbers`, one of 32 bits | 1,680 B | 0.3 / 0.6 ms | 256 B | 0.02 / 0.1 ms |
| `spread`, 16 bits | 1,408 B | 0.2 / 0.5 ms | 224 B | 0.03 / 0.1 ms |
| `order`, 64 prices | 3,760 B | 0.8 / 2.4 ms | 448 B | 0.1 / 0.4 ms |
| `order`, 255 prices | 7,584 B | 1.8 / 4.0 ms | 672 B | 0.2 / 0.9 ms |

Of `share`, `32·(S + 1)` bytes are the public part; the rest is the same for every `n`.

By committee:

| | `n = 4` | `n = 7` | `n = 10` |
|---|---|---|---|
| `keys`, once in an epoch: `1,088·S` | 4.4 KB | 22.8 KB | 130.6 KB |
| made in, native / wasm (45 / 137 µs each) | 0.2 / 0.5 ms | 0.9 / 2.9 ms | 5.4 / 16.5 ms |
| a vote among 8: `share` | 544 B | 1,088 B | 4,256 B |
| what all subsets post for it, each once: `160·S` | 640 B | 3.4 KB | 19.2 KB |
| a seat's work for one new voter, native (58 µs a decapsulation) | 0.2 ms | 1.2 ms | 8 ms |

**A ballot of 1,000, `n = 7`:** 1.1 MB of shares, 22.8 MB of keys (used again all through the epoch), 3.4 MB from the keyholders, and 1.2 seconds of work for each seat natively, 3.7 seconds in WebAssembly **[est.** from the rows above**]**. *With ciphertexts it was 106 MB, and up to 2 GB of proofs that nobody can make.* **An auction of 256 bids over 255 prices:** 1.9 MB and 5.8 MB of keys, 3.6 MB from the keyholders, 1.2 seconds a seat.

**On the log** a contribution is an entry with a row below 300 bytes. The round itself adds, from each seat that posts, one name of content for each of its subsets, at most 15 for `n = 7`, and a few small posts: some 20 KB in all **[est.]** whatever the number of voters, and their bits. Members who replay fold these rows and count posts. They fetch none of the content, compute nothing in `Field128`, and run no proof. Whoever wants to check more can (§9.2).

### 8.7 What is lost against ciphertexts

| | With ciphertexts | Now |
|---|---|---|
| What can be computed | any linear circuit, and one product | sums with public weights, and sums of neighbouring places |
| What a contribution may be | any predicate that a program in Rust can check | a circuit for each kind, two of them our own |
| When the terms are fixed | the predicate for each contribution, later than the key | with the round |
| `least` of `choose`: no blank votes | yes | no, but one sees how many |
| A whole demand curve in one bid | yes | one price and quantity in a contribution. A curve is several, each with its own budget (§13.4) |
| `n = 13` | yes, with room for few ciphertexts | no |
| Keyholders' steps | three before anybody can contribute (seen, parts, sum), then four (seen, header, shares, result) | none before, then six (seen, coins, checks, header, shares, result), and content for each contribution |
| Who can check that an input was valid | anybody, from its proof | keyholders. Others see that the posted shares say so |

The last line gives away less than it seems: with ciphertexts, too, a result was the word of `f + 1` keyholders, and `f + 1` who collude read everything in either design.

---

## 9. Checks, openings, results

### 9.1 From the first opening to a checked round

An **opening** is a row with the record `Opening` (§11.1): the round, its inputs, and what is to come out. **The first one of a round that is taken in closes it:** its inputs are those of every later one. Each step waits until the one before is settled and closed in the `he` domain.

1. **Seen.** When the opening's row is final, the seats say so (`HeSeen`, §12.2). With `f + 1` the program takes it in, and writes the first one of a round into the round's row (`first`, §12.3). That fixes the inputs (§9.3).
2. **The check key.** Once `first` is closed in the `he` domain, each seat posts `coin_{A,rid}` for its subsets (`HeReveal`), and not with its own `HeSeen`: until the program has taken one in, another opening may become the first, with inputs that were written since. When every subset's coin is settled, the round has its check key

   ```text
   check = H("check-key", coin_{A_0,rid} ‖ … ‖ coin_{A_{S−1},rid})                    Prio3's verify_key
   ```

   **No honest seat posts a coin before the inputs are fixed.** That the contributors did not know the key rests on it.
3. **Checked.** For each of its subsets `A_r` a seat derives `K_r`, and from it `seed_r`, `blind_r` for every input, runs `Prio3.verify_init` as aggregator `r + 1`, and posts the verifier shares of all whole inputs, one after the other, as one content (`HeSubsetMsg`, kind `verify`).
4. **Counted.** When all subsets are settled, everybody can say which inputs count (§9.2). Each seat posts that (`HeHeader`), and it is settled by `f + 1`.

### 9.2 Who counts

**An input is whole** if there is a row, it is a canonical `Contribution` of this round, it has a `budget` just if the kind takes one, `keys` has `1,088·S` bytes, and `share` has the kind's length and canonical field elements alone. What a program wrote down without looking at it can be anything, so the rest is no fault of the round: an input that is not whole does not count and has no place among the verifier shares.

**A whole input counts** if, with the verifier share that anybody computes for aggregator 0 and the settled ones of the `S` subsets, `Prio3.verifier_shares_to_message` accepts, and the joint randomness parts in the verifier shares are those in its public share. The second is what all aggregators together find in the draft's `verify_next`, where each compares with its own part put in.

**Which ones counted, the bits say:** bit `i` for input `i`, in the order of §9.3. So one bad contribution stops nobody, no place shifts, and each contributor sees whether theirs counted.

The header has the number of inputs, how many counted, the sum of their weights, a digest of the rows and the bits. All of it follows from public content and settled posts. Whoever doubts it works it out again.

### 9.3 Inputs, and what comes out

**What a prefix takes:** every row whose path begins with the steps of `prefix` and has more, in ascending order of the bytes of the paths' canonical CBOR (so of two keys the shorter comes first). These steps are compared whole, since a path's CBOR begins with its length and none begins with the bytes of a shorter one. With `begins`, the step after them also has to be of the same kind, text or bytes, and its bytes have to begin with those of `begins`. That is for programs whose rows have one step, a key such as `cast/<round>/<person>`, as the contracts of the ledger do: `prefix` is then the empty list and `begins` the bytes `cast/<round>/`. A program ends `begins` with a separator or after parts of fixed length, so that `cast/1` does not take the rows of `cast/10`, and puts what people choose only behind it. Then nobody gets a row under the prefix of another round.

**Inputs are read from one state: the final one right after the entry that wrote the first opening's row,** in the same topic. (If several entries wrote that row with the same bytes, the earliest in the order.) Many later states have the row as well, and may have other contributions. So a row that is not there is missing and not late, and what changes afterwards changes no input. A program still leaves the rows that an opening names as they are until its result or refusal is there, so that a seat that comes later finds them. A round has at most 16,384 inputs; with more, or none, the header says that none counted.

```text
openRef = H("opening", u32le(len topic) ‖ topic ‖ u32le(len path) ‖ path ‖ H("row", bytes of the row's value))
```

`topic` is the topic's whole name, and `path` canonical CBOR of the list of the row's steps below it.

**What comes out** is a list of ranges `[lo, hi]` of places in the output vector `o_i` of each input, and whether they are wanted of all together or of each:

```text
sum:    Σ_i weight_i · Σ_{j = lo..hi} o_i[j]          over the inputs that count; one number for each range
each:   Σ_{j = lo..hi} o_i[j]                          for input 0, 1, …: one number for each range, 0 where it does not count
```

A single place is `[j, j]`. A range says how many stand at a price or above without saying how many at each.

### 9.4 From an opening to its result

5. **Taken.** Once the round has its header, the program judges every opening that was seen, in the order of the log. It refuses it if the inputs are not those of the first (`inputs`), if fewer than `minContributions` counted (`few`), if the round has ended (`ended`), if it asks for `each` and the round says no, for more numbers than are left of `numbers`, or for more than 4,096 at once (`budget`), or if a range is none or a sum could reach `2^64` (`bound`): the sum of weights, 1 for `each`, times the most that a range of one input can have, which is `most` for `choose` and `order`, `most·(hi − lo + 1)` for `numbers`, and `2^bits + 2^{2·bits}` for `spread`. Otherwise its numbers are taken off and it is taken.
6. **Shares.** For a taken opening alone, a seat posts for each of its subsets the same sums over the subset's output shares, in `Field128` (`HeSubsetMsg`, kind `share`).
7. **Result.** When they are settled, each seat adds them to those of aggregator 0 and posts the numbers (`HeResult`). **The result counts when `f + 1` seats posted the same,** and the program writes its rows (§12.3).

Later openings of the round begin with their `HeSeen` and go on with step 5: nothing is checked twice. An opening that is taken is finished, also when its round ends meanwhile. A refusal is settled as everything else, and is a row too: a program that waits learns that nothing will come.

**Why no seat gives a share before the program has taken the opening.** Seats that each reckoned by what they know could start on two openings of which only one fits `numbers`, and one honest seat's shares are enough to have opened it.

---

## 10. A person's own key (B12)

One person has the key, and a server computes on their query without learning it (§13.6). There is no committee, no proof and no round. This is the one place for homomorphic encryption.

### 10.1 Keys, encryption, operations

BGV with coefficient encoding over the primes of B12 (§4.5), `t ∈ {2^16, 2^24, 2^32}`. Everything follows from a 32-byte seed and `t`:

```text
σ    = PRF(seed, "own", u64le(t))
kid  = PRF(σ, "kid", ε),    s, e by §5.6 from σ
â_i  = UniformNTT_{q_i}( XOF("bgv-crs", kid ‖ u8(i)) )                     each prime i
pk   = PublicKey { kid, t, b: pack( −â ⊙ NTT(s) + t·NTT(e) ) }

encrypt(pk, m, seed[32]):                 m: N coefficients in [−t/2, t/2 − 1]
  u  = Ternary( PRFX(seed, "enc-u", ε) )
  e0 = Cbd21( PRFX(seed, "enc-e0", ε), N ),   e1 = Cbd21( PRFX(seed, "enc-e1", ε), N )
  ĉ0 = b̂ ⊙ NTT(u) + NTT(t·e0 + m)          per prime, m lifted to [0, q_i)
  ĉ1 = â ⊙ NTT(u) + NTT(t·e1)
  ν  = L_e + 21·L_s + 21 = 73,992

decrypt:   [[ CRT( INTT(ĉ0 + ĉ1 ⊙ NTT(s)) ) ]_Q ]_t
```

`t` is in `σ` because one seed may be used for two of them. With the same `a`, `s` and `e`, two public keys would differ by `(t − t')·e`, and that says `e`, and with it `s`, to anybody who has both.

There are two operations. Each ciphertext carries a worst-case bound `ν` of its noise, an integer of 128 bits, by these rules, and is refused where `2t·ν + t ≥ Q` or `ν` has saturated:

```text
add              ν1 + ν2 + 1
mul_plain(p)     ‖p‖_1·ν + ⌈(‖p‖_1 + 1)/2⌉                  p ∈ R_t, centered
```

### 10.2 Sizes

A public key has 53,248 bytes, a ciphertext 106,496.

### 10.3 What a made-up answer can do

The person decrypts and also computes the actual noise, which shows an answer whose noise has grown beyond what the stated computation allows: its numbers may be wrong, and it is refused.

**That is no defence against a server that makes answers up.** The pair `(0, 1)` decrypts to `s` itself, with noise 0, and any other function of `s` and the query can be had with as little. The answer alone harms nobody, since only the person sees it. What they *do* with it is what the server learns from. So:

1. **An answer that somebody else can work out again is checked before it is decrypted.** It is a function of the query's ciphertext, the items and the circuit. Where the items are content that the person knows by its hash, the answer is the output of a derivation over them (docs/DERIVATIONS.md) and is taken as any other is: on the word of enough who ran it. A made-up one is then never opened.
2. **Else the next step is the leak, and has to be the same whatever came.** If a server can tell `r` reactions apart, it learns up to `log2 r` bits for each answer, of any function of `s` and the query that it chose. So the device takes one answer for each query, never says whether one was good, sends nothing back that was computed from a decrypted one, and fetches what it shows in a way that the same server does not see, or fetches the same amount always.
3. **One key for one session.** What leaks is then about that session's queries alone, and does not add up. These queries are only as secret as rules 1 and 2 keep them.

### 10.4 Matching and scoring: one number for each answer

The person who asks is A, with a B12 key of their own. The one who answers is B, with items of its own. What B gives back is not the product `mul_plain(Enc(q), V)` of §13.6 but **one coefficient of it, extracted as an LWE sample, with noise flooded over just that coefficient**. Given the whole product, A would see `v·V` in every coefficient, with `v` the noise of a query that A made up, and so read `V` (docs/PRIVATE_COMPUTE.md §10.1). Everything here is a function of public whole numbers, a key, the stated coins and the items. Nothing branches on a secret.

**The shape** both agree on beforehand, `MatchShape {v, t, d, blocks, most, queryMost}`, all `uint`:

- `t ∈ {2^16, 2^24, 2^32}`; `d ≥ 1` (the length of the query); `blocks ≥ 1` (how many items of length `d`), `blocks·d ≤ N = 4096`;
- `most ≥ 1` bounds every entry of every item, `queryMost ≥ 1` every entry of the query, and `d·most·queryMost ≤ t/2 − 1`, so that a score decodes;
- with `L = blocks·d·most`, `ν = 73,992` (§10.1) and `Q` the product of B12's four primes:

```text
X     = L·ν + ⌈(L + 1)/2⌉ + ν + 1                the noise of the product and one fresh encryption of zero, by §10.1's rules
R     = ⌊(Q − t − 1) / (2t)⌋                      the largest noise that decrypts: 2t·R + t < Q
B     = R − X                                      the flood, uniform in [−B, B]
```

and it is refused unless `2^40·X ≤ 2B + 1`. `X`, `R` and `B` depend on the shape alone, never on what the items are, so the flood tells nothing of them.

**The query** `MatchQuery {v, pk: bstr, ct: bstr}` holds the canonical bytes of a `PublicKey` and of a `Ciphertext` of it. A encrypts `m_j = q_{d−1−j}` for `j < d` and 0 beyond, with `|q_i| ≤ queryMost`, under fresh coins. B takes a query only if: both records are canonical; the key is of B12, of one person (`s = 1`) and of the shape's `t`; the ciphertext is of that key (same `kid`, `t`, `s`), at level 4; and its `nu` is `ν` exactly. B never reads anything else of it. Whether the ciphertext is really an encryption, and of what, B cannot tell, and the bound below does not need it.

**The answer to item `i`** (`0 ≤ i < blocks`) is at `k = i·d + d − 1`. With `V_{i·d+j} = v_{i,j}` (zero beyond the items) and B's 32 bytes `coins`, which are never used for other items or another query (two floods of one answer with coins drawn twice give their difference away; §10.5 takes them from the ask):

```text
ĉ     = mul_plain(ct, V)  +  encrypt(pk, 0, PRF(coins, "match-zero", ε))          the operations of §10.1, ciphertext by ciphertext
c0, c1 = INTT(ĉ0), INTT(ĉ1), per prime
α_j   = c1_{k−j}  for j ≤ k,      −c1_{N+k−j}  for j > k                           mod each prime; N values
F     = Flood(B, PRFX(coins, "match-flood", u16le(k)))
β     = c0_k + t·F                                                                  mod each prime
Flood(B, stream):  w = bitlen(2B); read ⌈w/8⌉ bytes as a little-endian integer, keep its low w bits x;
                   if x ≤ 2B give x − B, else read again
```

So `β + Σ_j α_j·s_j = m_k + t·(v_k + F) (mod Q)`, where `m_k = Σ_j q_j·v_{i,j}` and `|v_k| ≤ X`. One product serves every item that is asked for at once. Each answer counts once against the cap below.

`MatchAnswer {v, kid: bstr32, t: uint, k: uint, a: bstr53248, b: bstr13}`: `a` is `pack_26` of the `α` for each prime, prime-major, not in the NTT domain; `b` is `pack_26` of the four residues of `β`, prime 0 first, one run of 104 bits. Every residue is below its prime. The answer stays at all four primes (53 KB): B12's primes are 1 modulo 2^16 but not modulo 2^24, so switching to two of them would also scale the message, and 26 KB saved is not worth a second rule.

**Opening.** A refuses an answer of another `kid` or `t`, or at a `k` that it did not ask for. Else `x = [β + Σ α_j·s_j]_Q` by CRT, the score is `[x]_t`, and the noise `|x − [x]_t| / t`. More noise than `R` is refused. That is no check of B (§10.3): `(0, e_j)` has noise 0 and decrypts to `s_j`, so the rules of §10.3 hold as they stand, and a key for each query if anything computed from the score goes back to B.

**What A can learn, whatever it sends.** The answer has two parts, and they are held for different reasons:

- **The numbers, `β`: a bound on information, with no assumption.** For everything else fixed, `β = c + t·F (mod Q)`, and since `t` is invertible modulo the odd `Q`, the `2B + 1` values of `F` give `2B + 1` different residues. So each value of `β` has probability `1/(2B + 1)` or 0, whatever `b`, the query or A's earlier answers were. Guessing anything about B's items after `r` answers succeeds at most `(Q/(2B + 1))^r` times as often as before: `log2(Q/(2B + 1))` bits an answer, which is `log2 t` to within `10^−4` of a bit (24 for `t = 2^24`). A malformed query gains nothing over an honest one with a freely chosen query.
- **The vector `α`: hidden only under RLWE.** `α` is extracted from `c1·V + â·u' + t·e1'`, with `â` from the hash of `kid` and `u'`, `e1'` fresh from B's coins. That is pseudorandom if RLWE with secret `u'` is hard. It holds whatever `pk.b` A chose, since `b` does not enter `c1`.
- **Bits add up over answers**, across A's keys and devices. So B answers at most `cap` items for each asker and period, and at most `all` for all askers together, counted **before** any answer goes out, in a log that neither A nor B can go round (§10.5). `take(tally, period, cap, count)` with `MatchTally {period, used}`: with no tally or one of an earlier period, `used` starts at 0 in `period`; a tally of a later period is refused (a clock that went back); `used + count > cap` is refused; else the tally becomes `{period, used + count}`. A vector of int8 with `d = 512` has 4,096 bits, which about 171 answers of 24 bits read.

**What an honest A's view says of B's noise.** `v_k` is a function of `b` and shifts a flood that is uniform on `2B + 1` points by at most `X`: the distance from a view without it is at most `X/(2B + 1)`.

| `t` | items | `L` | `X` | `B` | distance | bits an answer |
|---|---|---|---|---|---|---|
| 2^16 | int4 (±7), `d` = 512, one block | 3,584 | 2^27.98 | 2^86.88 | 2^−59.9 | 16.0 |
| 2^24 | int8 (±127), `d` = 512, one block | 65,024 | 2^32.16 | 2^78.88 | 2^−47.7 | 24.0 |
| 2^24 | int8, `d` = 512, eight blocks | 520,192 | 2^35.16 | 2^78.88 | 2^−44.7 | 24.0 |
| 2^32 | int8, `d` = 256, one block | 32,512 | 2^31.16 | 2^70.88 | 2^−40.7 | 32.0 |
| 2^32 | int8, `d` = 512, one block | | | | 2^−39.7 | **refused** |

### 10.5 Between two devices of a log: the topic `match`

What §10.4 leaves to the app is carried out by three pieces: the batch program `match` (`rust/he/match-program`, built into `packages/he/wasm/match.wasm` by `node tools/build-match-program.ts`), bound to a topic `match` with the config `[periodMs, lifeMs]` (`matchConfig`); the sessions `MatchAnswerer` and `MatchAsker` (`packages/he/src/match-log.ts`); and what a device does next with an ask (`match-step.ts`), which `match-step.tla.ts` runs with two devices of the answerer, restarts, a change of items and every order of the log. The program's entries, rows and rules are in its `lib.rs`. The two sides never talk directly: everything goes through entries of the log and their content, so either may be offline while the other acts. A session needs of the log only `MatchLog {me, post, final, content}`, which an app or a command line fills in with its `LogSession`.

**An ask, step by step.**

1. B's devices share 32 secret bytes. From them: the seed of an ML-KEM-768 key, `HKDF(secret, ε, "chronolog/match/v1/ek", 64)`, and the nonce of an offer of items, `HKDF(secret, SHA-256(CBOR [shape, items]), "chronolog/match/v1/offer", 32)`. One device posts `offer` with the nonce, the shape, `cap`, `all`, the key, and the other devices that answer for it (`by`).
2. A reads the offer at the final cut, draws a B12 key for this ask alone and 32 bytes `reply`, and seals `{query: MatchQuery, asked, reply}` to the offer's key: HPKE with ML-KEM-768 and AES-256-GCM, info `chronolog/match/v1/ask`, AAD `H("match-ask", A, B, nonce)`. The content is the encapsulation and the ciphertext; the ask's id is its file. A writes the key's seed, `reply`, `asked` and the shape into its `SecretStore` first, then posts `ask`.
3. A device of B opens the query and works out the answers at once, with `coins = HKDF(secret, id ‖ nonce, "chronolog/match/v1/coins", 32)`, and keeps them in memory. It refuses an ask whose query doesn't open (`unreadable`), doesn't fit the shape (`shape`), or names another offer than the one in the log (`offer`). Else it posts `count` with the number of items asked.
4. Only once that count is **final** does it post `answer`: the answers under AES-256-GCM with the key `HKDF(reply, id, "chronolog/match/v1/answer", 32)`, the nonce the first 12 bytes of the SHA-256 of what is sealed, AAD the id. The coins and the nonce follow from what is asked, so two devices, or one after a restart, send the same bytes, and the program takes the first.
5. A opens the answers, deletes the key from its store, and only then hands out the scores. A clears the ask once it is closed; anybody may once its life is over.

**Why the count comes first.** The content of an entry is with the log's service once the entry is sent, even if the program refuses the entry. So what B sends before the count is final is a count, which gives nothing away, and the program makes each period hold `used ≤ cap` for each asker and `used ≤ all` for all of them, whatever B's devices send at once. A count past either is written as `refused: budget`, and that ask is never answered. Coins drawn anew for a second try would give the difference of two floods, that is the exact answer; coins from the ask make a second try the same answer. Items are bound in through the nonce, so other items never meet the same coins.

**What each side learns.**

| Who | Learns | Doesn't learn |
|---|---|---|
| A, honest | one score for each item asked: the dot product of its query with that item | anything else of B's items, beyond what those scores imply |
| A, choosing its query freely, malformed or not | at most `log2 t` bits of B's items for each answer, with no assumption (the bound on `β` in §10.4), and nothing from `α` under RLWE: at most `cap·log2 t` bits a period for each asking device, `all·log2 t` for all of them | more, by any query |
| B, honest or not | which device of A asks, when, which items (the indices in `asked`), and how many | the query (encrypted under A's key, under RLWE) and the scores |
| The log's service, its operator and whoever reads the log | who asks whom, when, how many items (the count, and the size of the answer: 53 KB an item), the offer's shape, `cap`, `all` and key, refusals and their reasons | the query, the items, the indices asked and the scores: they are sealed with ML-KEM-768 and AES-256-GCM, and under the asker's B12 key |

**What a dishonest side can do, and what it can't.**

- **A asks as several devices.** The program sees the signing device, not the person: somebody with `k` devices in the log gets `k·cap` a period. `all` is the bound that holds for everybody together. Over many periods the bits still add up without a bound: B chooses `cap`, `all` and the period, and withdraws the offer when enough was given. Counting by person, as §10.4 once said with the person mark of Spec 13, needs a mark that a batch program can see; there is none yet.
- **A sends somebody else's envelope again, or its own after clearing it.** Someone else's doesn't open, since the AAD names the asker: `unreadable`, and nothing is counted. Its own is counted again and gives the same bytes, so nothing new.
- **B makes up answers.** The program checks no cryptography, only order and counts, and A can't check a score (§10.3). An answer `(0, e_j)` opens to a part of A's key for this ask. The key encrypted the query, so **whatever A does with a score that B can see tells B about that key, and through it about the query**: up to what that reaction shows. The key is gone before any score is handed out, so no later answer is opened with it; the reaction itself is the app's to keep rare. B can also answer with other items than it offered, and nobody can tell.
- **B refuses or stays silent.** A gets `refused` with the reason, or the ask lapses after `lifeMs`: a count that comes later is `refused: late`.
- **B changes its items.** The new offer has another nonce; asks of the old one are refused `offer`, and a count for them is too, so no answer is ever made from two sets of items with the same coins.
- **The operator** can delay or drop entries, as with any entry of the log, and sees what the table says. It reads nothing sealed.

**Refused, never shown.** Nothing falls back to showing data. An answer that doesn't open gives A `refused: broken`, never a score. While nothing is final, a session waits: there is no provisional answer. Without a final count no answer is sent. A pass over the open asks that finds the query not yet there waits too.

**Known limits.** A re-offer of the same items with the same secret has the same nonce, so readers see that the items are the same. Whoever gets B's secret can open the queries of open asks, which gives the indices and `reply`, not the query itself or the scores (those need A's B12 key). The query is about 160 KB of content, each answer 53 KB.

---

## 11. Formats and tags

### 11.1 Records

All records are Chronolog canonical CBOR maps with these text keys; `v` is 1. `bstrN` is a byte string of exactly `N` bytes. Polynomial fields are `pack_w` of their values, prime-major. Field elements of `Field128` are 16 bytes, as the draft encodes them. Every reader refuses a record that is not canonical, has an unknown key, or holds a value out of range.

**An entry's payload is the canonical CBOR of `[name, record]`:** the record's name as it stands in the tables below, such as `"HeDeal"`, and the record itself as a map. The name is part of the payload alone: a record's own bytes, and every digest and id over them, have none.

**Ranges that hold everywhere.** `seat`, `dealer`, `to` are below 13 and below the epoch's `n`. `rank` is below `S`. A list of `[rank, …]`, `[to, …]` or plain ranks is not empty and strictly ascending, and its ranks are subsets that the posting seat is in (for `HeDeal`, that it may deal now; for `HePass`, any of the epoch's). `window` is below `W`. `content` names content that the entry declares.

**Content is named as Chronolog's store names it,** everywhere here (`content`, `cas`, `keys`, `share`): the text `cas:sha256-` and the hex of the root that `computeBlobDagHash` of `packages/records` gives. That is no SHA-256 of the bytes alone. A node's hash is `SHA-256(u32be(16) ‖ "chronolog/cas/v1" ‖ 0x00 ‖ CBOR([bytes, links]))`, `links` being the 32-byte hashes of its children, ascending and each once. Up to 65,536 bytes are one node without links. More are cut into such pieces, and each 64 nodes get one above them, level by level until one is left; its bytes are the canonical CBOR of `{format: "chronolog-blob/v1", bytes: <all below it>, children: [[<hex>, <bytes>], …]}`. `declared(hash)` takes the 32 bytes of this root, as `BatchFact.content` has them. In a private domain the entry declares sealed copies, and the program is still told the content's own root, so the name is the same there. Whoever fetches content checks it against its name.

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
| `Round` | `v, eid: bstr32, scope: {domain: bstr32, topic: text, program: bstr32}, nonce: bstr32, kind: Kind, each: 0 \| 1, numbers: uint (1 to 2^24), life: u64 (ms, 1 to 30 days), minContributions: uint (≥ 1)` |
| `Kind` | `{kind: "choose", k, most}`, `{kind: "numbers", len, most}`, `{kind: "spread", bits}` or `{kind: "order", levels, first, step, scale, most}`, all `uint`, in the ranges of §8.2 |
| `LabelRequest` | `v, eid: bstr32, scope, label: bstr(1..64), cond: {kind: "row", topic: text, path: bstr, digest: bstr32} \| {kind: "final", domain: bstr32, at: u64}` |
| `Contribution` | `v, round: bstr32, nonce: bstr16, weight: uint (1 to 2^32 − 1), budget?: u64` (with `order` and no other kind)`, keys: text, share: text` |
| `Opening` | `v, round: bstr32, inputs: {prefix: bstr, begins?: bstr \| text} \| {list: [bstr]}` (paths as in `openRef`; `begins` is not empty), `each: 0 \| 1, ranges: [[lo: uint, hi: uint]]` (at least one; `lo ≤ hi`, below the length of the kind's output) |

What seats and members post in the `he` domain:

| Record | Fields |
|---|---|
| `HeSeen` | `v, seat, kind: "label" \| "round" \| "opening", domain: text, topic: text, path: bstr, row: bstr` (the row's bytes) |
| `HeSubsetMsg` | `v, kind: "lk-part" \| "reseal" \| "intake" \| "verify" \| "share", ref: bstr32, seat, items: [[rank: uint, content: text]]` |
| `HeConfirm` | `v, kind: "lk" \| "intake", ref: bstr32, seat, digest: bstr32, content: text` |
| `HeDayRoot` | `v, epoch: u64, seat, domain: bstr32, windowMs: uint, day: u64, root: bstr32` |
| `HeWant` | `v, domain: bstr32, windowMs: uint, day: u64, window: uint` |
| `HeReveal` | `v, seat, of: [[name: bstr32, [[rank: uint, secret: bstr32]]]]` (ascending `name`, at least one, all of one epoch): `seed_{A,lid}` for a label, `coin_{A,rid}` for a round |
| `HeUnseal` | `v, kems: [LkemCt]` (1 to 8) |
| `HeHeader` | `v, round: bstr32, seat, inputs: uint, included: uint, weight: uint, bits: bstr, digest: bstr32`: how many inputs, how many counted, the sum of their weights |
| `HeResult` | `v, opening: bstr32, seat, values: [u64]` (1 to 4,096, in the order of §9.3) |

Cryptographic objects:

| Record | Fields |
|---|---|
| `PublicKey` | `v, kid: bstr32, t: uint, b: bstr` (a person's own key, as all up to `Plaintext`) |
| `Ciphertext` | `v, kid: bstr32, t: uint, nu: bstr16` (big-endian), `c: bstr` (`ĉ0` then `ĉ1`, each prime-major) |
| `SecretKey` | `v, t: uint, seed: bstr32` |
| `Plaintext` | `v, t: uint, coeffs: bstr` (`N` values, `i32` little-endian, centered) |
| `MatchShape` | `v, t, d, blocks, most, queryMost`, all `uint`, in the ranges of §10.4 |
| `MatchQuery` | `v, pk: bstr, ct: bstr` (the canonical bytes of a `PublicKey` and a `Ciphertext`) |
| `MatchAnswer` | `v, kid: bstr32, t: uint, k: uint (below 4,096), a: bstr53248, b: bstr13` (§10.4) |
| `LkemCt` | `v, lid: bstr32, c1: bstr3328, c0: bstr832` |
| `SealedPayload` | `v, day: u64, window: uint, kem: LkemCt, body: bstr` |
| `SealedContent` | `v, kem: LkemCt, body: bstr` (§7.2) |
| `WindowOpen` | `v, day: u64, window: uint, seeds: [bstr32]` (`S` of them, by rank; §7.3) |

`bits` has `⌈inputs/8⌉` bytes; bit `i mod 8` of byte `⌊i/8⌋` says that input `i` counted, and the bits beyond the last input are 0. Where a round has no inputs or too many, `included` and `weight` are 0, `bits` is empty and `digest` is 32 zero bytes.

### 11.2 Digests and contents

```text
content of a subset message, for subset A_r:
      lk-part   pack_26(b̂_A)
      reseal    bytes(LkemCt) ‖ (seed_{A,lid} ⊕ first 32 bytes of XOF("reseal-stream", K))
      intake    ek_A
      verify    the verifier shares of aggregator r + 1 for every whole input, in input order, as the draft encodes them
      share     the numbers of §9.3 over the output shares of aggregator r + 1, in their order, as field elements
confirmation:
      lk        digest = pkid of §6.1             content = pack_26(b̂)
      intake    digest = H("intake-list", content)     content = ek_{A_0} ‖ … ‖ ek_{A_{S−1}}
digest of a header = H("inputs", h_0 ‖ h_1 ‖ …)   h_i = H("row", bytes of row i), 32 zero bytes where there is no row
post digest   = H("post", name ‖ 0x00 ‖ bytes(record with seat 0))    for what is settled as a whole
opened label  = H("seeds", seed_{A_0,lid} ‖ … ‖ seed_{A_{S−1},lid})
boxId         = H("lk-ct", bytes(LkemCt))
```

- `ref` is the `lid`, `rid` or `openRef` that the message belongs to; for `reseal` the old `lid`; for `intake` the `eid`.
- **The value of a subset is its content's name.** Each subset's value is a content of its own, so seats that agree name the same one and it is stored once. A seat may spread its subsets over several posts.

### 11.3 Tags

Every `T(tag)` of this document, all under `chronolog/he/v1/`:

`domain`, `roster`, `eid`, `rid`, `lid`, `lid-win`, `label`, `beacon`, `beacon-label`, `check`, `check-key`, `intake`, `intake-list`, `give`, `give-seed`, `opening`, `row`, `inputs`, `win-leaf`, `win-part`, `merkle`, `sk-s`, `sk-e`, `seed-commit`, `seen`, `seeds`, `box`, `box-stream`, `box-mac`, `lk-crs`, `lk-pk`, `lk-coins`, `lk-ct`, `lk-key`, `reseal`, `reseal-stream`, `post`, `own`, `kid`, `bgv-crs`, `enc-u`, `enc-e0`, `enc-e1`, `match-zero`, `match-flood`, and of [HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md) `logic-a`, `logic-switch`, `logic-ring`, `logic-small`, `logic-kid`, `logic-e`, `logic-switch-e`, `logic-in`, `logic-in-e`, `logic-nonce`, `logic-circuit`, `logic-inputs`, `logic-job`.

A tag has one meaning under `H` and `XOF`, and may have another under `PRF` with a secret key. A new use takes a new tag. A change of any rule after the first release takes `v2`.

---

## 12. The `he` domain

### 12.1 Where it lives, and who reads it

A batch program of Chronolog's, `rust/he/program`, bound to a topic `he` that **begins a domain of its own**, with its own lane, finality and readers. It cannot be in the authority domain: that one holds statements about rights and no topics at all. To bind it, nothing has to change in Chronolog.

**One for each circle of readers.** Results, tallies and opened fields stand there in clear. With one public `he` the tally of a private domain's ballot would be public. So what a log has for its public domains is `he`, and a private domain `team` gets `team/he`, whose readers are those of `team`. The domains that an `he` domain serves, by scopes, conditions and windows, have the same readers as it has. The program cannot see that, and the seats see to it: they post no `HeSeen` and no `HeDayRoot` for another one. All seats of its roster are among these readers.

Each such domain has its roster, its ceremony and its rounds; the same seats may serve several.

- **The config** (`HeConfig`, §11.1) names the epochs (§5.1) and the domains with windows (§6.3). Having windows is apart from being `sealable` (§7.1): a domain that seals only fields has the first alone. The program knows its log and its domain from its runner (`BatchPlace`).
- **Who may write:** every reader, for `HeWant` and `HeUnseal`. All else counts only from the seat that it names.

### 12.2 What goes in and what comes out

No fold of one domain reads the state of another (docs/CROSS_DOMAIN.md §2). Both ways across go by `f + 1` keyholders, so nobody is trusted beyond §2.1.

**In.** A program asks for a label, a round or an opening by writing a row of its own state, and sends nothing. Each keyholder folds that domain as any member does. Once the row is final there, it posts `HeSeen` with the row's place and bytes, if the program that stands at that topic is the one that the request's scope names. The program of `he` takes it in when `f + 1` seats of the epoch posted the same. Which epoch that is, the row says itself: `eid` of a request, and the round's epoch for an opening. If the round's row is not there, nothing names an epoch, and the seats of the epoch in force answer, so that the opening gets its refusal. Only a label that is handed over (§6.7) is seen by the seats of the epoch in force.

**Out.** The log has a list of signers `roots:<he domain>`: the seats of the epoch in force, a weight of 1 each, `quorum: f + 1`, `liars: f`. An honest seat signs a root only once it has folded the domain itself. So a root with `f + 1` votes is what the program gives, and whoever could forge one could have posted the false result as well. An entry elsewhere shows rows under that root (`of: ['self', <he domain>]`, docs/SHOWN.md), and a program reads them there. This is the only way out, for results, for opened fields and for `WindowOpen`.

- A program that goes by a result writes down the `eid` at its beginning and holds `rid` or `lid`, which have it, against the rows. So whoever is appointed later cannot pass for those to whom people gave something.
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
| `intake`, `u64be number` | `{eid, digest, cas}`: the list of §5.7 | confirmed; only with `n ≤ 10` |
| `round`, `rid` | `{eid, endsMs}`; then, once, `first`: the `openRef` of its first opening; then, once, `check`: the check key; then, once, `header: {inputs, included, weight, bits}` | the round is taken in; an opening of it is taken in; all coins are settled; `f + 1` equal `HeHeader` |
| `label`, `lid` | `{kind: "named", eid, pkid, cas}` or `{kind: "window", eid, domain, day, window, windowMs, endsMs}`; then, once, `open`: the digest of §11.2 | the key counts, or the window is wanted; open |
| `open`, `boxId` | `{lid, key: bstr32 \| null}`. Null: it opens to nothing, for everybody alike | `HeUnseal` |
| `result`, `openRef` | `{round, count}` | `f + 1` equal `HeResult` |
| `values`, `openRef ‖ u16be c` | `[u64]`, values `400·c …` of `count` | with it |
| `refused`, `lid`, `rid` or `openRef` | `{why}`: `scope`, `ended`, `bound`, `inputs`, `few` or `budget` | §8.1, §9.4 |
| `dissent`, `ref ‖ u8 seat` | 32 bytes: what the seat said first that differs from what settled. For what counts by subset, the root of that item's content or the secret; else the post digest (§11.2) | §5.5 |

An epoch's rows but for `convicted` and `dissent` go from a day after its tail on, when its seeds are erased (§5.8). Each later entry takes away some of them, since all would be too much for one; until its turn comes a row may still stand, and it is as true as before. At most 16 epochs are in the state at once, with those that are being taken away; another begins only when one is gone. A number never begins twice. What the program keeps besides (counts, commitments, boxes' hashes, seeds by rank) is its own matter.

**What a seat asks the program.** A batch program answers questions about its state by named interfaces (docs/BATCH_PROGRAMS.md). Question and answer are canonical CBOR:

| Interface | Asked | Answered |
|---|---|---|
| `he/read/1` | `[table: text, key: bstr]` of the table above | the row's bytes; empty if there is none |
| `he/ceremony/1` | the epoch's number | null if nobody posted anything of it; else `{phase: "dealing" \| "ready" \| "failed", convicted: [seat], checked: [seat], next: [uint], slots, complaints, lacks}` |
| `he/settled/1` | `[name: bstr32, kind: text]`: a `lid`, `rid`, `openRef` or `eid`, and `part`, `reseal`, `intake`, `verify`, `share`, `reveal`, `confirm`, `header` or `result` | null if it was not taken in; else a list with what settled, null where nothing did: by rank, for `confirm`, `header` and `result` one |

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
| `HeSeen` | the seat is of the epoch that the row names | at `f + 1`: a request's epoch has to be ready with enough time left (`ended`), and a round possible (`bound`); an opening has to stand in the domain and topic of its round's scope, and the round's row has to be there (else `scope`). The first that is taken in goes into the round's row as `first`. A round that has its header judges it at once, another keeps it (§9.4). **A request that stood elsewhere than its scope says is refused as an entry and leaves no row:** its `rid` or `lid` is that of the real one, so whoever copied it into a topic of their own could block that |
| `HeSubsetMsg` | its `ref` was taken in, or is a ready epoch for `intake`; for `verify`, the round has its check key; for `share`, the opening is taken; for `reseal`, the tail has begun and `lid'` has its key | counts for each `(kind, ref, rank)` |
| `HeConfirm` | every subset of that kind is settled | at `f + 1`: the label's row, or `intake` |
| `HeDayRoot` | the config has the domain with this `windowMs`, the epoch is ready, the day is one of its days, and it is the seat's first | the row |
| `HeWant` | the day is one of a ready epoch whose tail has not ended, and `f + 1` of its seats have a root for the domain, day and `windowMs` | the label's row, if there is none |
| `HeReveal` | each name has its row as a label or a round; for a round, it has its `first` | counts for each `(name, rank)`; when all are settled, `open` in the label's row or `check` in the round's |
| `HeUnseal` | the label of each `kem` is open | opens each by §6.5 and writes `open/<boxId>`. The one place where the program does ring arithmetic: one key from `S` seeds, and a few NTTs of size 1,024 for each box |
| `HeHeader` | every subset's `verify` is settled, and the round has no header | at `f + 1` the header; then the openings that were kept are judged |
| `HeResult` | every subset's `share` is settled, and `values` has as many numbers as the opening asks for | at `f + 1` the rows of the result |

Seats act only on what is closed: in the domain they serve, and in `he` itself. They show what they refuse to do by not doing it, and the program refuses whatever it can see by itself.

### 12.5 What time the program knows

It knows the `atMs` of the entry it is called with, and what that is depends on how the domain is ordered (docs/SOVEREIGN_DOMAINS.md §2):

- **ordered by batches:** the time of the batch, which only goes up. A batch can be dated ahead by `maxLeadMs` in a committee, by `maxFutureSkewMs` elsewhere, and back to just after the one before it. So while nobody orders, the time stands still;
- **authored order:** the date that the author wrote, as far back as the voters have not closed yet, and as far ahead as `maxFutureSkewMs`. While voters are away, back means far back.

So this design works in both, by two rules. **What costs a seat or a person something is never decided by `atMs`:** who was too late (§5.4) and whether a window or a condition is due (§6.2, §6.3) are said by `f + 1` seats, each from what it saw closed and by its own clock. **`atMs` decides only whether something can still begin:** a deal from `beginsMs` on, a request that fits in the tail, an opening before its round's `endsMs`, a re-sealing in the tail, and when an epoch's rows go. These are counted in days. A corrupt seat whose post is the one that settles can stretch such an end by no more than the bounds above, and `numbers` holds all the same.

A seat erases what has ended by its own clock, a day after the end (§5.8). An opening that is taken with an old date after that gets no shares and no result. That harms nobody but who asked, and whoever waits has a time of their own (§12.2).

---

## 13. Applications, ranked

| Rank | Application | Value | Feasible | Needs |
|---|---|---|---|---|
| 1 | Sealed offers and entries that open when their time is closed (one step, no front-running) | high | high | L10 windows |
| 2 | Secrets that open on a condition (sealed cells, time capsules, disclosure in escrow, inactivity release) | medium-high | high | L10 named labels |
| 3 | Secret ballots, only the tally revealed | high | high: milliseconds on any device | a round, `choose` |
| 4 | Uniform-price auction, only fills revealed | high | medium-high: several openings | a round, `order`: our own circuit |
| 5 | Private statistics and joint limits: aggregates only | medium | high | a round, `numbers`, `choose`, `spread` |
| 6 | Encrypted scoring for agents and search, under a person's own key | medium | medium: no committee, but a server that cannot be checked (§10.3) | B12 |
| 7 | Private matching: dot product of two vectors that neither side shows | low-medium | not here | a product of two hidden numbers (§13.7) |
| 8 | PIR for Chronolog OS | medium | do not build here | an audited library, natively |
| 9 | Guardian recovery | low | – | Shamir stays |

Sealed entries and condition release need no check of what is in them: what does not open is void. The other three that involve keyholders are rounds.

This section says what each asks of the scheme. The ledger's contracts, their records, turns and laws are its own (chronolog-ledger, `docs/specs/30-SEALED-COMPUTATION.md`).

### 13.1 Sealed entries and offers

Author: window of its author time, or the one in which the round ends → fetch the `S` subset parts → check each under the roots of `f + 1` members → sum → `Encaps` → seal the payload, or the field, with `K` → post. Keyholders: reveal when the window is closed and wanted. Then a sealable domain takes a `WindowOpen` and folds (§7.3), and a program with sealed fields is shown `open/<boxId>` (§7.5).

An offer in a ledger is the second kind: the entry pays its deposit in the open, and what is hidden is the price.

### 13.2 Condition release

Owner: a program of theirs writes a `LabelRequest` with the condition → wait for the label's row → `Encaps` to its key → store the sealed content anywhere. Keyholders reveal when the condition holds. Anybody opens. Inactivity release is a condition on a row that a small contract sets once the owner has been silent for its period.

### 13.3 Secret ballot

1. Open: the program writes a `Round` with `choose {k, most}`, `each = 0`, `numbers = k`, `minContributions` as it says, and fixes who may vote, with weights.
2. Vote: the device makes the contribution (§8.3) and sends it with both contents declared. The program writes the row with the voter's weight and keeps the latest of each voter.
3. Close: an `Opening` of the sum with the ranges `[0,0] … [k−1,k−1]`, over the rows of the votes.
4. The result has the tally, and the round's `bits` say to each voter whether their vote counted.

- **Weights may be as large as `2^32 − 1`,** and all together below `2^64`. So any electorate is one round, up to 16,384 voters. A larger one takes several, and then the partial tallies are public.
- What the program has to keep: each voter counted at most once, with their last vote; the tally is the only opening; nothing before the close.
- Weights that differ much say something by themselves: who alone has an odd weight shows in the tally how they voted. That holds for every tally that is opened in full.

### 13.4 Uniform-price auction with only fills revealed

1. Open: a `Round` with `order` over a grid of `levels` prices, `each = 1`, and `numbers` for the openings below; a lot `Q`.
2. Bid: one price and a quantity. `budget` is what the bidder paid in for it. **Who wants a demand curve sends one contribution for each step,** each in a row of its own. Their demand at price `p` is the sum of their orders at `p` or higher. What that costs: the deposits for the steps add up, where one for the dearest point would be enough.
3. Clearing price: openings of the sum with a few ranges `[p, levels − 1]`, that is the demand `D(p)` at a few prices. Each narrows the range; with one price at a time it takes `⌈log2(levels + 1)⌉` openings. `p* = max{p : D(p) ≥ Q}`. There may be none, and then the lot is not sold out even at the lowest price, and level 0 fills everybody.
4. Fills: one opening of `each` with the ranges `[p*, levels − 1]` and, where the grid has it, `[p* + 1, levels − 1]`.

- What comes out: some points of the aggregate curve, and for each order whether it stands at `p*` or above and how much. Nothing of the prices of those who got nothing, and of the others that they bid at least `p*`, and whether more.
- Example: 255 prices, 256 orders, 15 prices an opening. Two openings find the price, so `numbers = 30 + 512 = 542`. It is the same for `n = 4`, `7` and `10`.
- **`order` is the one circuit here that money rests on and that we wrote.** A mistake in it lets a bid exceed its deposit. It goes first in the review (R3).

### 13.5 Private statistics and joint limits

A sum is `numbers` with `len = 1`, a vector of them with more, a histogram is `choose` with `most = 1`, and mean and variance are `spread`. The program opens aggregates once at least `minContributions` are in. A joint limit is checked on the revealed aggregate: individual positions stay hidden, the total does not. A one-bit answer ("under the limit or not") needs a comparison of hidden numbers, which this design cannot do.

### 13.6 Encrypted scoring under one's own key

The person's device makes a key (§10). A query vector `q` of dimension `d` goes into the coefficients in reverse. The server lays item vectors in blocks: `V(X) = Σ_i v_i(X)·X^{i·d}`, and returns `mul_plain(Enc(q), V)`; coefficient `i·d + d − 1` holds `⟨q, v_i⟩` exactly, since neighbouring blocks stop short of it. One product scores `N/d` items. With `t = 2^16`, int4 entries fit for `d ≤ 511`; `t = 2^24` or `2^32` takes int8. An answer has 106 KB for each `N/d` items; no proof by the person, no committee.

The server can answer with what it likes, and the noise does not show it. §10.3 says what does: an index that is content is scored by a derivation, and its answer is checked before it is decrypted; otherwise a new key for each session, and a device whose next request does not depend on what it found.

### 13.7 Private matching

The dot product of two vectors that two people keep from each other and from the keyholders is a product of hidden numbers, and **this design has none.** What stands in its way: a product of two sums of subsets' shares has the terms `s_A·s_B`, which the members of `A ∩ B` can compute, and that are `f + 1` seats at least, of which only one is surely honest. So a term is settled neither for certain nor always. It takes more: seats with `n ≥ 4f + 1`, or a protocol that checks products and repeats them without the seats that lied. Both are known in the literature and neither is small.

Where one of the two may see the other's vector, or a server may, §13.6 does it. Nothing else here waits for this, so it is not built.

### 13.8 PIR

Members hold the state; PIR is for light clients asking one member. A PIR server is not replayed, so it needs no determinism, and the research shows home-made PIR failing in public (a missing error term). **Build none in `chronolog-he`.** An OS tool wraps an audited library (Valar's IPIR+SP or Poulpy's InsPIRe, both open) as a native service, and answers are checked by Merkle proofs against a signed state root.

### 13.9 Guardian recovery

Shamir over GF(256) with sealed shares (`packages/crypto/src/shamir.ts`) does the job. Homomorphic encryption adds nothing. What could be added, if wanted: a recovery that waits, as a named label whose condition is "a recovery request has been final for 72 hours without a cancel", with the guardians as keyholders and the owner as dealer of every subset.

---

## 14. Where each piece lives

### 14.1 Chronolog

| Path | What | Built as |
|---|---|---|
| `rust/he` (`chronolog-he`) | the crate: ceremony, labels, a person's own key, records; and, with the feature `rounds`, §8 and §9 | `no_std` + `alloc` without `rounds`; native, `wasm32-unknown-unknown`, `wasm32-wasip1` |
| `rust/he/program` | the program of the `he` domain (§12) | batch module |
| `rust/he/logic` | logic on encrypted bits under a person's own key ([HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md)) | native; `logic.wasm` in `packages/he` |
| `rust/he/ref` | the independent reference (§16.1), Python | never in a package |
| `packages/he` (`@chronolog/he`) | `he.wasm` with no imports, the TypeScript API (§15.3), the keyholder's duties | npm |
| `packages/materializer` | the word `declared(hash) → 0 \| 1`: whether this fact's entry declares that content (`BatchFact.content`), for `PRICE.word` and 32 bytes; in a judged step answered from the step's own list. `tx.declared(hash)` for reducers | existing package |
| `packages/peer-session` | sealed entries: envelope, `WindowOpen`, the two cuts, `factStatus: 'sealed'`, `queryFinal`; a preset that makes an `he` domain, its binding and its list `roots:<he domain>` | existing package |
| `packages/crypto` | nothing new: the envelope of §7.2 reuses `epoch.ts`; ML-KEM stays where it is | |
| Chronolog OS | `he` (a person's own keys, encrypt, decrypt, score, seal, open, contribute), `he-keyholder` (a service that folds the domains it serves and does a seat's duties) | WASI commands |

Dependencies of the crate, all pinned: `blake3`, `ml-kem` of RustCrypto (deterministic encapsulation and keys from their seed), `sha2` (for `SHA-256` of ML-KEM keys and ciphertexts, §5), and `chronolog-tree`, whose reader of CBOR heads it uses. With `rounds` also `prio` (§14.3), which needs `std`. The `he` program does without: it judges no share and only reads records. `chronolog-he` is what both Chronolog and anything else needs; it has one owner, Chronolog.

### 14.2 The ledger

- **No copy of the crate.** Contracts never hold or add shares: those are content, and contracts read results. To name a round or an opening and to open a sealed field a contract needs hashes alone.
- **Contracts, their laws and the kit** are the ledger's Spec 30. It was written against the earlier design and follows this one: `ballot`, `stats` and `curve_auction` ask for a `Round` instead of a key, write `Contribution` rows without a predicate or a `ctx`, and read `result` and the round's `header`. Limbs, `dmax` and the bound of 65,535 go, and a demand curve becomes several orders (§13.4). Its domain has windows and is not `sealable` (§7.1): all its entries are held to what follows from their bytes, and no payment should wait for keyholders.
- A checkable ledger, whose steps a watch elsewhere judges, can use none of this until that watch can look up rows of the `he` domain. That is the ledger's to solve.

Text to change elsewhere, by the owners of those files (not done here): ledger `AGENTS.md` principle 3 (the ledger uses `@chronolog/he` from the npm release, copies nothing new) and Spec 30 where it differs from this text; Chronolog `ENTRY_FORMAT.md` (sealed payload), `FINALITY.md` (the two cuts), `SOVEREIGN_DOMAINS.md` (`privacy.sealable`) and `BATCH_PROGRAMS.md` (the word `declared`).

### 14.3 What is ours and what is not

**`prio` 0.18.1** ([libprio-rs](https://github.com/divviup/libprio-rs), ISRG) does the field, the proof system, sharding, checking and adding. It is at version 18 of the draft, whose bytes for Prio3 are those of draft 22 by the draft's own list of changes. Its README speaks of no audit, and we found none.

- **One change:** `Prio3::shard_with_random` is private there, and §8.3 needs it, since the seeds come from the intake secrets. It is worth asking for upstream. Until then it is that release with the one word changed, pinned by hash. The rest of its interface is enough: our two circuits are values of its trait `Type`, and `Prio3::new` takes any of these.
- It is used with `default-features = false`. It builds for `wasm32-unknown-unknown` with the `custom` backend of `getrandom`, and the crate gives one that fails: no randomness is made inside (§15.2).
- Its licence is given as MPL-2.0, Apache-2.0 and MIT together. MPL asks that changed files stay open. **For the owner to look at** before it goes into a package.

**Ours, and in need of review (§18):** the two circuits of §8.2; that aggregators are subsets and one is public; the intake keys and seeds from them; the check key that opens after the inputs are fixed; the BGV of §10; the labelled keys of §6.

For ciphertexts neither Poulpy nor fhe.rs is used, because samplers, encodings and subset messages are protocol here, and neither promises to keep its bytes. Both, and node-seal's BGV, are oracles in the tests.

### 14.4 No host word

A word of the runner for the NTT (`ring`) or for `Field128` is not needed: no program does this arithmetic but `HeUnseal`, for at most 8 boxes at a time, and nothing of it is proved.

---

## 15. Interfaces

### 15.1 Rust

```rust
// params.rs
pub enum Set { L10, B12 }
pub struct Params { pub set: Set, pub n: usize, pub q: &'static [u32], pub psi: &'static [u32], pub l_s: u32, pub l_e: u32 }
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
pub struct Poly { pub set: Set, pub ntt: bool, pub r: Vec<u32> }             // prime-major residues
pub fn ntt(p: &mut Poly); pub fn intt(p: &mut Poly);
pub fn add(a: &Poly, b: &Poly) -> Poly; pub fn sub(a: &Poly, b: &Poly) -> Poly; pub fn pointwise(a: &Poly, b: &Poly) -> Poly;
pub fn pack(p: &Poly) -> Vec<u8>; pub fn unpack(set: Set, ntt: bool, b: &[u8]) -> Result<Poly, HeError>;

// sample.rs
pub fn uniform_ntt(set: Set, prime: usize, x: &mut Xof) -> Vec<u32>;
pub fn ternary(n: usize, x: &mut Xof) -> Vec<i8>;
pub fn cbd21(count: usize, x: &mut Xof) -> Vec<i8>;
pub fn subset_secret(set: Set, seed: &[u8; 32]) -> (Vec<i8>, Vec<i8>);       // s_A, e_A, capped

// ceremony.rs
pub fn domain_id(log: &[u8; 32], name: &str) -> [u8; 32];
pub fn eid(he_domain: &[u8; 32], epoch: u64, roster_digest: &[u8; 32]) -> [u8; 32];
pub fn seed_commit(eid: &[u8; 32], rank: u32, seed: &[u8; 32]) -> [u8; 32];
pub fn box_seal(eid: &[u8; 32], from: u8, to: u8, ek: &[u8; 1184], coins: &[u8; 32], seeds: &[[u8; 32]]) -> Result<Vec<u8>, HeError>;   // refuses an ek that is none
pub fn box_open(eid: &[u8; 32], from: u8, to: u8, dk_seed: &[u8; 64], bx: &[u8], count: usize) -> Result<Vec<[u8; 32]>, HeError>;
pub fn box_open_with_coins(eid: &[u8; 32], from: u8, to: u8, ek: &[u8; 1184], coins: &[u8; 32], bx: &[u8], count: usize) -> Result<Vec<[u8; 32]>, HeError>;
pub fn coin(seed_a: &[u8; 32], rid: &[u8; 32]) -> [u8; 32];
pub fn intake_key(seed_a: &[u8; 32]) -> [u8; 1184];                                          // ek_A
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

// bgv.rs: a person's own key
pub fn keygen(t: u64, seed: &[u8; 32]) -> Result<(SecretKey, PublicKey), HeError>;
pub fn encrypt(pk: &PublicKey, m: &Plaintext, seed: &[u8; 32]) -> Result<Ciphertext, HeError>;
pub fn add(a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext, HeError>;
pub fn mul_plain(a: &Ciphertext, p: &Plaintext) -> Result<Ciphertext, HeError>;
pub fn decrypt(sk: &SecretKey, ct: &Ciphertext) -> Result<(Vec<i64>, u128), HeError>;        // values, measured noise: no defence against made-up answers (§10.3)

// kind.rs, without `prio`: for the program of the he domain and for contracts
pub enum Kind { Choose { k: u32, most: u32 }, Numbers { len: u32, most: u64 }, Spread { bits: u8 },
                Order { levels: u32, first: u64, step: u64, scale: u64, most: u32 } }
impl Kind { pub fn outputs(&self) -> u32; pub fn most_in(&self, lo: u32, hi: u32) -> u128; pub fn share_len(&self, c: &Committee) -> usize; pub fn verifier_len(&self) -> usize; }
impl Opening { pub fn judge(&self, round: &Round, header: &Header, left: u32) -> Result<u32, Why>; }   // how many numbers it takes (§9.4)

// round.rs, feature `rounds`
pub fn give_keys(intake: &[[u8; 1184]], coins: &[[u8; 32]]) -> Result<(Vec<u8>, Vec<[u8; 32]>), HeError>;     // `keys` and the K_r
pub enum Value { Choose(Vec<u32>), Numbers(Vec<u64>), Spread(u32), Order { level: u32, amount: u32, budget: u64 } }
pub fn give(round: &Round, path: &[u8], value: &Value, secrets: &[[u8; 32]], nonce: &[u8; 16], fresh: &[u8; 64]) -> Result<Vec<u8>, HeError>;    // `share`
pub struct Input<'a> { pub path: &'a [u8], pub row: Option<&'a [u8]>, pub keys: &'a [u8], pub share: &'a [u8] }
/// What the subset `rank` says of these inputs. Inputs come in pieces: the payload is the pieces' answers one after the other.
pub fn verify(round: &Round, c: &Committee, rank: u32, seed_a: &[u8; 32], check: &[u8; 32], inputs: &[Input]) -> Result<Vec<u8>, HeError>;
/// One bool for each input. `verifiers`: the settled payloads for the same piece, by rank.
pub fn counted(round: &Round, c: &Committee, check: &[u8; 32], inputs: &[Input], verifiers: &[&[u8]]) -> Result<Vec<bool>, HeError>;
/// The numbers of an opening over the output shares of one subset, or with `None` of the public aggregator 0. For sums the pieces' answers are added (`add_shares`).
pub fn open_share(round: &Round, c: &Committee, of: Option<(u32, &[u8; 32])>, opening: &Opening, inputs: &[Input], counted: &[bool]) -> Result<Vec<u8>, HeError>;
pub fn add_shares(a: &[u8], b: &[u8]) -> Result<Vec<u8>, HeError>;
pub fn numbers(shares: &[&[u8]]) -> Result<Vec<u64>, HeError>;                                // all S + 1 added up; refuses a number of 2^64 or more

// codec.rs: encode/decode of every record in §11.1, strict
```

`HeError` is one enum with a reason for each refusal (`NotCanonical`, `Bound`, `Kind`, `Box`, `Committee`, `Value`).

**Nothing holds a whole round in memory.** With `n = 7` the keys of 16,384 contributors are 374 MB. So `verify`, `counted` and `open_share` take inputs in pieces of any size, a few hundred at a time. `he-eval`, which this replaces, read all its ciphertexts at once.

### 15.2 The module `he.wasm`

No imports; exports its memory and:

```text
he_alloc(len: u32) -> u32
he_free(ptr: u32, len: u32)
he_call(op: u32, in_ptr: u32, in_len: u32) -> i32          0 ok, < 0 an HeError code
he_out_ptr() -> u32
he_out_len() -> u32
```

Input and output of each op are canonical CBOR. **Inputs are maps** with no `v`, and an unknown field is refused. **A record inside an input or an answer is a byte string that holds its canonical bytes**, so its hash is over the very bytes that were given; a record that is the whole answer is those bytes. A `Poly` is the byte string of its `pack`, in the NTT domain. `committee` is `{n, f}`, and an input of a round `{path, row: bstr or null, keys, share}`, the last two empty where there is no row. No randomness inside: callers pass seeds and coins. What the crate's functions would stop on is refused before.

| op | name | in | out |
|---|---|---|---|
| 1 | `keygen` | `{t, seed}` | `{sk, pk}` |
| 2 | `encrypt` | `{pk, m, seed}` | `Ciphertext` |
| 3 | `add` | `{a, b}` | `Ciphertext` |
| 4 | `mul_plain` | `{a, p}` | `Ciphertext` |
| 5 | `decrypt` | `{sk, ct, allowed?: bstr16}`: with `allowed`, more noise is refused | `{values: [int], noise: bstr16}` |
| 6 | `hash` | `{tag, x}` | `bstr32`, `H(tag, x)`: every name, commitment and digest that no other op gives |
| 7 | `derive` | `{kind: "label" or "check", seed, name}`, `name` the `lid` or `rid` | `bstr32` |
| 8 | `box_seal` | `{eid, from, to, ek, coins, seeds}` | `bstr`; refused for an `ek` that is none |
| 9 | `box_open` | `{eid, from, to, dk: bstr64, box, count}` | `[bstr32]` |
| 10 | `box_open_with_coins` | `{eid, from, to, ek, coins, box, count}` | `[bstr32]` |
| 11 | `lk_part` | `{lid, seed}` | `Poly` |
| 12 | `lk_public` | `{lid, parts}` | `{b: Poly, pkid}` |
| 13 | `lk_encaps` | `{lid, b: Poly, m}` | `{ct, K}` |
| 14 | `lk_decaps` | `{lid, seeds, cts}`: the seeds of all subsets, and everything that was sealed to the label | `[K or null]` |
| 15 | `day_leaves` | `{eid, domain, windowMs, day, seeds: [[rank, bstr32]]}`: the seat's ranks, ascending, with `seed_A` of each | `bstr`, 32 bytes for each leaf |
| 16 | `day_path` | `{leaves: bstr, at}` | `{root, path: [bstr32]}` |
| 17 | `window_public` | `{n, f, eid, domain, windowMs, day, window, parts: [[Poly, [[seat, root, path]]]]}`: for every rank in order its part and the proofs of `f + 1` members | `{b: Poly, pkid}` |
| 18 | `reseal` | `{seed, lid, next, b: Poly}`: `seed_A`, the old label, the next one and its key | `bstr` |
| 19 | `reseal_open` | `{lid, seeds, sealed}`: the next label, the seeds of all its subsets, what was sealed to it | `[bstr32 or null]` |
| 20 | `intake_key` | `{seed}` | `bstr1184` |
| 21 | `give_keys` | `{intake: bstr, coins: [bstr32]}`, one for each subset | `{keys: bstr, secrets: [bstr32]}` |
| 22 | `give` | `{round, path, value, secrets, nonce, fresh: bstr64}`; `value` is `{picks: [uint]}`, `{numbers: [uint]}`, `{number: uint}` or `{level, amount, budget}` | `bstr`, the `share` |
| 23 | `verify` | `{round, committee, rank, seed, check, inputs}` | `bstr` |
| 24 | `counted` | `{round, committee, check, inputs, verifiers: [bstr]}` | `[0 or 1]` |
| 25 | `open_share` | `{round, committee, rank?, seed?, opening, inputs, counted}`; without `rank` and `seed` aggregator 0 | `bstr` |
| 26 | `add_shares` | `{a, b}` | `bstr` |
| 27 | `numbers` | `{shares: [bstr]}` | `[uint]` |

Matching (§10.4) has the same numbers in the module that is built now, after its 36 ops of the earlier design (`rust/he/src/wasm.rs`):

| op | name | in | out |
|---|---|---|---|
| 37 | `match_bounds` | `{shape}`, a `MatchShape` | `{x, room, flood}`, each `bstr16` |
| 38 | `match_query` | `{shape, pk, q: [int], seed}` | `MatchQuery` |
| 39 | `match_answer` | `{shape, query, items: [int], asked: [uint], coins}` | `[bstr]`, a `MatchAnswer` for each item asked |
| 40 | `match_open` | `{shape, sk, answers: [bstr], asked: [uint]}` | `[{score: int, noise: bstr16}]` |

### 15.3 TypeScript (`@chronolog/he`)

```ts
export function loadHe(module?: WebAssembly.Module): Promise<He>
export interface He {
  // a person's own key
  keygen(opts: { t?: 65536 | 16777216 | 4294967296; seed?: Uint8Array }): { secretKey: Uint8Array; publicKey: Uint8Array }
  encrypt(publicKey: Uint8Array, coefficients: Int32Array, seed?: Uint8Array): Uint8Array
  /** `allowed`: refuses an answer whose noise has grown beyond it. That says nothing of a server that makes answers up (§10.3). */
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
  // rounds
  giveKeys(epoch: HeEpoch, intake: Uint8Array): GiveKeys                                                 // { keys, secrets }: once in an epoch, or for each contribution that none is to be linked with
  contribute(opts: { round: Round; path: Uint8Array; value: Value; with: GiveKeys }): { nonce: Uint8Array; share: Uint8Array }     // draws its own randomness, each time anew
  /** What anybody can check of a round: who counted, and that the posted shares give the numbers (§9.2). */
  recount(round: Round, epoch: HeEpoch, check: Uint8Array, inputs: AsyncIterable<RoundInput>, verifiers: Uint8Array[]): Promise<HeaderOf>
  // a keyholder's duties
  keyholder(epoch: HeEpoch, seat: KeyholderSeat): Keyholder
}
type Commits = (Uint8Array | null)[]                                                                     // by rank, what stands now
interface Post<T> { message: T; content: Uint8Array[] }                                                  // the entry declares them, one for each subset
/** One seat in one epoch. Where `ranks` may be given, those that are settled already are left out. */
export interface Keyholder {
  deal(ranks: number[], deal: number): HeDeal                                                            // asked again, the same
  check(commits: Commits, deals: HeDeal[]): { check: HeCheck | null; complaints: HeComplain[] }
  open(complaint: HeComplain): HeOpen
  lack(commits: Commits): HeLack | null
  hand(lack: HeLack, commits: Commits): HeHand | null
  handed(hand: HeHand, commits: Commits): void
  labelParts(request: LabelRequest, ranks?: number[]): Post<HeSubsetMsg>
  intakeKeys(ranks?: number[]): Post<HeSubsetMsg>
  confirm(kind: 'lk' | 'intake', of: LabelRequest | null, settled: Uint8Array[]): Post<HeConfirm>
  dayRoot(domain: Uint8Array, windowMs: number, day: bigint): { root: HeDayRoot; part: (rank: number, w: number) => Uint8Array; proof: (rank: number, w: number) => Uint8Array[] }
  reveal(of: { kind: 'label' | 'round'; name: Uint8Array; ranks?: number[] }[]): HeReveal
  reseal(lid: Uint8Array, next: { lid: Uint8Array; b: Uint8Array }, ranks?: number[]): Post<HeSubsetMsg>
  verify(round: Round, check: Uint8Array, inputs: AsyncIterable<RoundInput>, ranks?: number[]): Promise<Post<HeSubsetMsg>>
  header(round: Round, recounted: HeaderOf): HeHeader
  shares(round: Round, opening: Opening, ref: Uint8Array, header: HeaderOf, inputs: AsyncIterable<RoundInput>, ranks?: number[]): Promise<Post<HeSubsetMsg>>   // for an opening that is taken
  result(round: Round, opening: Opening, ref: Uint8Array, header: HeaderOf, inputs: AsyncIterable<RoundInput>, settled: Uint8Array[]): Promise<HeResult>
  erase(): void                                                                                          // the whole epoch (§5.8)
}
```

`HePass` and `HeSeen` need no secret. `Duties` makes them, and says from the program's state and the device's clock what a seat posts when.

Seeds live in the device's key store, never in page storage, and are erased by §5.8.

---

## 16. Tests

### 16.1 An independent reference

`rust/he/ref`: Python, integers only, written **by somebody who has not read the Rust**, from this document alone. It implements the samplers, the NTT both by definition (the sum in §4.4) and by a fast transform, schoolbook negacyclic products, BGV, LKEM, the box (with an ML-KEM written apart and held against fixed answers of a separate library), the rules for noise, CRT, subsets and dealers, the labels of windows and the Merkle roots. For rounds it has §8 and §9 on top of the draft's own Python (§16.3), with our two circuits written again as the draft writes its own. It writes vectors: for fixed seeds, the bytes of every record and every intermediate value. The crate must match them byte for byte on x86-64, aarch64, `wasm32-unknown-unknown` with and without `simd128`, and `wasm32-wasip1`, in Node, Chromium and workerd. Any mismatch is a bug in the crate or in this text, and the text is fixed first.

### 16.2 Circuits and noise

- **The two circuits, over small cases in full:** for `order` with few levels and small numbers every input over a small field is tried, and exactly those pass that are an order within the budget. The same for `spread`. In `Field128`: honest inputs at every edge pass; each of these fails: two places filled, one order split over two places, `+x` and `−x` at two places, `q = most + 1`, one unit over the budget, a square off by one.
- That what passes is an order is a statement about a few equations over a prime field: **a proof in Lean is wanted before value**, as the ledger's contracts have theirs.
- For B12: measured `‖v‖∞ ≤ ν` after every step, a million steps, also with plaintexts all at the edge and signs aligned with the secret. Decryption is correct wherever the rule allows it.

### 16.3 Oracles

- **The draft's test vectors** for `Prio3MultihotCountVec` and `Prio3SumVec`, negative ones included, and its Python ([cfrg/draft-irtf-cfrg-vdaf](https://github.com/cfrg/draft-irtf-cfrg-vdaf)): for given `rand`, nonce, context and check key, every byte of the public share, each input share, verifier share, message and output share is the same there, in `prio` and in our crate, for 5, 22 and 121 shares. Our circuits are run through the same Python.
- Decrypted results of B12 equal those of fhe.rs (BFV, at the level of values) and node-seal's BGV.

### 16.4 Attacks (each must fail, and the test says how)

- A contribution changed in any byte of `keys` or `share`, one made for another round, path, budget or epoch, and one that is copied into another's row with `keys` and all: does not count, and the rest of the round is as without it.
- A contribution whose content was not declared (the program refuses it); content that is not what its name says; rows that are no canonical `Contribution`, and `share` of a wrong length or with an element not below the modulus: not whole.
- **A contributor who knows the check key:** the test makes an invalid contribution that passes with it, and shows that it fails with any other. So it documents why no coin is posted before the inputs are fixed. Two openings seen in different orders by different seats, with a contribution written between them: no coin before the program has `first`, and all seats read the same inputs.
- `f` corrupt seats with everything that they have and all public content: what they see is the same function of what comes out for two different sets of contributions.
- One contribution checked under two keys: refused by every function that a seat runs. Two contributions with one nonce: the test shows what it gives away.
- A dealer that gives two members different seeds; a false complaint; a complaint of a box that there never was, and one after ready (neither is taken); a box whose `kemct` is not from the coins; an opening with the box of another deal. An honest dealer that is away when it should open: passed over, not convicted. A complaint dated back by more than `turnMs`, and `f` passes: the dealer still opens. A box with a wrong seed for one subset and a right one for another, where another complaint voids the first one before: the dealer is convicted, and not who complained.
- A seat with a wrong box after ready: gets the seed from another member, also where one of them answers with a wrong box. A seat that lacks a subset it is not in: refused.
- A corrupt seat posting a wrong part, list, coin, verifier share, header, share, result, reveal or re-seal; `f` corrupt seats posting the same wrong value (never settles); `f + 1` (settles: the test documents the limit).
- Two openings at once of which one fits `numbers`: one is taken, and no share is given for the other. A second opening with other inputs; `each` where the round has none; an opening after the round's end, outside the scope, with fewer than `minContributions`, or whose sum could reach `2^64`: refused.
- Two requests that differ in one field alone: two ids, and a contribution to one is noise in the other. Two `windowMs`, and two `he` domains with one roster: no label in common.
- A sealed entry in the wrong window; crafted LKEM ciphertexts (void for every replica); a part with fewer than `f + 1` roots behind it (refused by the author); a part chosen after seeing the others (never gets `f + 1`); an early reveal by `f` seats (window stays shut); a `WindowOpen` with a seed that is not the settled one.
- One seed for two `t`: different `s`, `e` and `kid`. The test shows with the old rule how the difference of two keys gives `e`.
- A server answering a person's scoring query with `(0, 1)`: **the noise check passes it, with noise 0, and it decrypts to `s`**. What refuses it is the check of the answer against the derivation. Without that, the device's next request is the same as for a good answer.

### 16.5 Protocol

- **TLA+** (`specs/tla`, TLC and TLA-ts, as Chronolog's other models), each rule with a mutant that leaves it out and breaks an invariant. *Ceremony:* whoever is convicted is corrupt, also where a box is judged after some of its subsets were voided; no honest dealer that is there is passed over; honest holders agree; from ready on no seed is public or replaced and each subset has an honest holder; with `2f + 1` honest seats there it gets ready, and every honest seat that is back holds all its seeds. *Labels:* at most one value settles for a subset, the honest one; nobody encrypts to a key with a chosen part; no window opens before an honest seat saw it closed; everything that is wanted opens. *Rounds:* no coin of an honest seat before the program has the round's first opening, also where seats see two openings in another order; no contribution is checked under two sets of inputs; what counts and what comes out is the sum over valid contributions, whatever `f` seats post; no more numbers come out than the round says; every opening that is taken comes to its result.
- End to end on two real logs: a sealed auction round, a ballot of 1,000 votes with `n = 7`, a private domain whose tally no outsider can read, a window with `f` seats absent and one whose seat posts a wrong root.

### 16.6 Measurements to record here

On a phone and in a browser: making keys and a contribution of each kind of §8.6. A seat's work, memory and traffic for rounds of 1,000 and 16,384 contributions, for each `n`; keyholder work per day for `windowMs = 10,000` and `60,000`; the fuel of `HeUnseal`, of a `HeReveal` and of a header with 16,384 bits, for each `n`; opening a window on a phone.

---

## 17. Build order

**What goes of the code that is built, and where its abilities went:**

| Goes | Because | Its ability |
|---|---|---|
| `rust/he/seal`, its manifest and module, the contributor's half of `packages/he` | the gate failed (§2.3) | a contribution and its check: §8, §9 |
| `rust/he/eval`, with the formats `SealProof` and `EvalRequest` that it made up because this text had none | no ciphertexts to evaluate. It had three faults besides: it read all ciphertexts at once; it gave no room for the 64 KB of public randomness that the circuit needs; and **it could not be proved for outsiders, as this text claimed, since a run that checks proofs cannot itself be proved** | `recount` (§15.3): anybody with the content can work it out again. No proof of it is offered |
| B13, `rkg`, `share`, `combine`, `smudge`, `nu_max`, circuits, predicates, `KeyShape`, rules for messages | served threshold decryption alone | sums: §9.3. Products: none (§13.7) |
| in the program: key requests, `jobs`, `dmax`, `HeShare`, `HeRefuse` | follow from the above | rounds and openings; shares are subset messages; a refusal follows from rows and the header |
| `tools/measure-he-seal.ts` | measured what goes | its numbers are in §2.3 |

Ceremony, boxes, settlement by `f + 1`, labels, windows, handover, the roots of the `he` domain and the keyholder's duties for them stay as they are, but for two changes: each item of a subset message names a content of its own, and `HeReveal` takes coins as well.

| Phase | What | Waits for | Parallel with | Done when |
|---|---|---|---|---|
| **0** | Review of this text (R2 to R4), `order` first; lattice estimator on L10 and B12 | – | all | written answers, numbers in §4.5 |
| **1** | Take out what goes. `kind.rs`, `round.rs`, `prio` with its one change, the ops of §15.2 | this text | 1b, 1c | vectors of the draft and of 1b match |
| **1b** | Python: rounds and our circuits on the draft's Python | this text | 1 | vectors written |
| **1c** | The `he` program: rounds, openings, intake; the TLA+ model of rounds | this text | 1 | the model passes, and fails where a rule is left out |
| **2** | `he-keyholder`, named labels, windows, `HeUnseal`; the preset with `roots:<he domain>`; the ledger's offers in one step | 1c | 3 | a sealed auction round on two logs |
| **2b** | Sealable domains in `peer-session`: envelope, two cuts, `WindowOpen` | 2 | 3 | a sealed entry opens and folds on two logs |
| **3** | Rounds in `packages/he`; the ledger's `ballot` and `stats` with their laws | 1, 1c | 2 | a ballot of 1,000 end to end, one of its voters on a phone |
| **4** | The ledger's auction with only fills out; scoring in the OS and the kit | 3, the review of `order` | – | an auction with only fills out |
| **5** | PIR tool around an audited library. Waiting recovery, if wanted | – | – | as decided |

Nothing here is offered for real value before phase 0's review is answered, §16.4 passes and R1 is decided.

---

## 18. Open risks and decisions

| | Risk | What would settle it |
|---|---|---|
| **R1** | **Who is a keyholder. Not decided; the owner decides.** (a) Governance names the seats, and can exchange them at each epoch. Everything here can be built so. (b) No fixed list of operators: then a roster is drawn or open to all, and at 4 to 13 seats a draw is not safe (§4.5). That needs schemes for large committees: robust sums with Shamir shares for rounds, threshold decryption with Shamir shares for labels, built later in Chronolog when reviewed code exists | the owner's word. The scheme takes any roster of which at most `f` are corrupt. What programs and contracts see (§11.1 requests, §12.2, §12.3) names no seat and would stay under (b) |
| R2 | **Prio3 whose aggregators are subsets of seats, with one aggregator public, seeds from ML-KEM and a check key that opens afterwards** (§8.3, §8.5, §9.1). Each step is known, the composition is ours. So are openings more than one over the same checked shares | review against the definitions of DPRS23; the TLA+ model covers the order of events, not the cryptography |
| R3 | Our circuits `order` and `spread`. A mistake in `order` costs money, and no test of ours shows that there is none | review, and a proof in Lean of what §8.2 claims. Until then the auction can do with `numbers` and a deposit for the highest price |
| R4 | The rest of the composition: RSS with `f + 1` settlement, labelled keys revealed by seed, window parts attested by Merkle roots | review |
| R5 | VDAF is a draft of a research group and not yet an RFC. `prio` has no audit that we know of. **The gate of the earlier design failed** (§2.3), and nothing here waits for `wasm-native` any more | pin the draft by its vectors; take a new version only with a new tag; an audit of `prio` in the parts used |
| R6 | Keyholders' work for short windows (129,600 leaves a day each for 10 s windows with `n = 7`, and parts served when asked) | measure; only for domains that have windows, and nothing is posted for a window that nobody wants |
| R7 | Side channels on devices that hold seeds | the constant-time rule of §4.3, and a review of the crate's secret paths |
| R8 | Liveness when more than `f` keyholders are away: rounds and windows wait. Each of the six posts of §9 needs `f + 1` seats of every subset | programs have a time after which everybody is where they were; governance can void a window of a sealable domain |
| R9 | Encrypted scoring by a server that nobody can check | rule 2 of §10.3 bounds the leak and does not end it; a proof of the answer would |
| R10 | **If finality of the domain that is served fails, a contributor can learn the check key and then change what they gave.** So a round is as sound as that finality | it is the assumption of everything else here too; programs with money wait for their domain's final cut |
| R11 | No phone was measured, nor a seat with thousands of contributions | §16.6, in phase 3 |
