# Logic on encrypted data, under one's own key

Status: 2 January 2027. Built; its tests pass, and one comparison was timed. No cryptographer has read it. Phase 7 of [PRIVATE_COMPUTE.md](PRIVATE_COMPUTE.md). Numbers are marked **[meas.]** (measured here), **[calc]** (calculated here), **[est.]** (estimated) or **[lit.]** (from elsewhere).

Somebody seals numbers under a key that they alone have. An executor runs a whole program on them, with comparisons and choices, and sees neither inputs, nor what happens between, nor the output. The program is an ordinary one in Rust ([SECRET_PROGRAMS.md](SECRET_PROGRAMS.md)), and its circuit is known to everybody.

```sh
secret-compiler compile prog.wasm second_price auction.words --secret u64*2 --output u32,u64
secret-compiler keyed   auction.words auction.keyed
secret-compiler cost    auction.words          # how many bootstrappings it takes
```

`Logic` in `@chronolog/he` does the rest: `key`, `seal`, `evaluate`, `open`.

## 1. What it costs

**It is slow: some 0.13 s for each bootstrapping on one laptop core [meas.], and a gate on a bit is one or two of them.** On 2 January 2027 a run of 64 gates took 8.6 s, 129 ms each, on one core of an i7-1360P in Node 24 with the machine busy (load about 15). Making the key took 0.7 s, and the key is 32.4 MB; sealing two 64-bit inputs took 7 ms, 3.4 KB [all meas.]. `tools/measure-he-logic.ts` measures it. For comparison, OpenFHE needs about 23 ms and TFHE-rs about 14 ms natively, with vector instructions, and TFHE-rs with floats [lit.].

| On 64-bit numbers | Bootstrappings | One core [est.] |
|---|---|---|
| less, or not | 64 | 3 to 10 s |
| equal | 127 | 6 to 19 s |
| choose one of two | 128 | 6 to 19 s |
| add, subtract | 127 | 6 to 19 s |
| multiply | about 6,000 | 5 to 15 min |
| AND, XOR of two words | 64 | 3 to 10 s |
| turn bits around, shift by a known amount, cut, join | 0 | nothing |

Narrower numbers cost less in proportion, and products by the square. **So it suits a few decisions on a few numbers** where no group may hold shares of them. A program with many products, a model or a sort of thousands belongs to `split`, or its linear part to BGV.

| Size | Bytes |
|---|---|
| Evaluation key, once for each key | 32,444,456. In memory about 90 MB |
| Sealed inputs | 72, and 3,328 for every 1,024 bits |
| Output | 40, and 1,220 for each **bit**: a 64-bit number is 78 KB |

## 2. The scheme, and why this code

**Gate bootstrapping after FHEW and TFHE** (Ducas–Micciancio, eprint 2014/816; Chillotti and others, 2018/421), for gates of three inputs (Micciancio–Polyakov, 2020/086). Everything is on whole numbers, with an NTT over a prime. So each machine gives the same bytes, and whoever doubts an output evaluates again.

**No library fits as it is released** (read on 2 January 2027; none was built or run):

| | Why not |
|---|---|
| **TFHE-rs** 1.x (Zama) | any commercial use needs Zama's patent licence, and its transforms are floats |
| **Poulpy** 0.11.0, Apache-2.0, maintained. The closest | needs a nightly compiler, and we build everything with one pinned stable release; building for WebAssembly is announced and not released; **it gives no parameters for gates that are meant to be secure.** Its example has a key switch at dimension 567 with 68 bits and a ring of degree 1,024 with 68, where 27 is the bound |
| **OpenFHE**, BSD-2-Clause | has published parameters, and is C++. Its port to WebAssembly isn't finished, and its form of the key has some 450 MB [calc] |

With Poulpy the parameters, their noise and the order of steps would have been ours too. So a small evaluator was written on what `rust/he` has already: its ring, NTT, samplers and hashes. **Worth another look** once Poulpy has a release for WebAssembly and vetted parameters for gates. Nothing outside `rust/he/logic` would change but the formats of §3.

### Parameters

They are OpenFHE's set `STD128_3`, for gates of three inputs, with the differences named:

| | Here | `STD128_3` |
|---|---|---|
| Ring | degree 1,024, `q = 67,104,769` (26 bits): the ring `L10` of HOMOMORPHIC.md §4.1 | 1,024, 26 bits |
| Between gates | 609 coefficients modulo 2^16 | 609, 2^16 |
| Secrets | each coefficient −1, 0 or 1, equally likely | the same |
| Errors | `Cbd21`, σ = 3.24 | Gaussian, σ = 3.19 |
| Digits of a ring element | 4 of 6 bits, the lowest 2 bits rounded away | 6 bits, all |
| Digits of the key switch | 8 of 2 bits, multiplied out | a table of multiples |

**What it rests on:** LWE and RLWE at these sizes, at about 128 bits by OpenFHE's own estimate **against classical attacks**. Against the best known quantum attacks it is a little less; their set for 128 bits there has dimension 639 and a prime of 25 bits. And **circular security**: each of the two secrets is encrypted under the other. All schemes that bootstrap assume that, and nobody can prove it. *To do:* run the lattice estimator on both rows, with `Cbd21`.

## 3. Keys and files

A person's `seed` has 32 bytes, and all follows from it: two secrets, `small` (609 coefficients) and `ring` (1,024), and the name `kid`. Integers have their lowest byte first. Packed numbers have 26 bits. Tags are in HOMOMORPHIC.md §11.3.

| File | Bytes |
|---|---|
| **Evaluation key** | `"clglkey1"`, `kid`; for each coefficient of `small`, for "is it 1" and "is it −1", eight rows `b = a·z + e + m·g` in the NTT domain; then for each coefficient of `ring` and each of 8 digits a number `b` modulo 2^16 |
| **Sealed inputs** | `"clglinp1"`, `kid`, `nonce`, and for each 1,024 bits `b = a·z + e + bits·2⌊q/8⌋` as coefficients |
| **Output** | `"clglout1"`, the job, and for each bit 609 numbers `a` and one `b` modulo 2^16 |

- **Every `a` in a key or an input follows from a hash** of `kid`, and for inputs of the nonce. So nobody sends them, and nobody chooses them.
- **The nonce** is a PRF under the seed of 32 coins and all the bits. A device that draws the same coins twice still has another mask for other bits.
- **The job** is `H("logic-job", id of the circuit ‖ H("logic-inputs", sealed inputs))`. `open` takes an output only for the circuit and the inputs that it is asked about.

## 4. A gate

A bit `m` between gates is `(a, b)` with `b − ⟨a, small⟩ = m·2^14 + noise`, modulo 2^16: a quarter of a turn for 1.

| Gate | How |
|---|---|
| `Most(x, y, z)` | add the three and an eighth of a turn. Two or three ones lie in the upper half of the turn |
| `Odd(x, y, z)` | the same, doubled |
| `Pick(c, x, y)` | `Most(0, c, x)` and `Most(0, not c, y)`, added before the way back. At most one is 1 |
| `not x` | `2^14 − x`: free, without noise |

AND is `Most(0, x, y)`, OR is `Most(1, x, y)`. An adder takes one `Odd` and one `Most` a bit, and a comparison one `Most`.

**Then the bootstrapping,** which gives a fresh bit: round to a turn of 2,048; turn a polynomial by the encrypted phase, in 609 steps of 10 NTTs; take its constant coefficient; switch back to `small`.

**Noise [calc],** as variances in units of a turn of 2^16:

| From | Variance |
|---|---|
| the 609 steps | 68,217 |
| the key switch | 129,024 |
| rounding | 57 |
| **an output of `Most`, `Odd`** | **197,298** |
| **an output of `Pick`** (the steps twice) | **265,515** |
| rounding the sum to 2,048, in the next gate | 34,731 |

A bit goes wrong when the noise passes an eighth of a turn, which is 8,192:

| Gate | Chance of a wrong bit |
|---|---|
| `Most` of three gates' outputs | 2^-81 |
| `Odd` of them | 2^-84 |
| `Odd` of three `Pick`s | 2^-64 |
| **`Most` of three `Pick`s, the worst with three different bits** | **2^-62** |

So a circuit of a million gates goes wrong with a chance below 2^-41. This treats errors as independent and normal, as all analyses of these schemes do. A test holds the variance of 150 gates of each kind against the table. A circuit whose gate takes one and the same wire twice has more noise; the compiler makes none.

## 5. Evaluating

Gate after gate, in the order of the file (SECRET_PROGRAMS.md §4.5). A wire is dropped after its last use. Between two gates a run can be stopped, and other work of the thread has its turn. All that the executor handles is public, so its branches and indices may depend on it.

**Nothing is drawn.** The same key, circuit and inputs give the same output, byte for byte.

## 6. What it gives, and what it does not

| | |
|---|---|
| **The executor sees** | the circuit, how many numbers there are and how wide, when they came, and ciphertexts |
| **The executor can** | give a made-up output, or none. `open` **does not notice the first**: whoever has the evaluation key can make valid ciphertexts from sealed ones |
| **Against that** | evaluate again, or have another do so, and compare bytes. It gives nothing away. It costs the whole run again; there is no proof |

- **Check before you react.** An executor who sends made-up outputs and sees what you do with them learns something of your inputs, and with enough tries of the key. So compare first, or let nobody see what an output was, and **take a new key for each session** (HOMOMORPHIC.md §10.3). That is 31 MB to send each time.
- **The program isn't hidden** from the executor. **An output says more to you** than its bits if the executor put numbers of its own in: its noise depends on them. So this is for computing on **one person's** data. For two people's there is matching (HOMOMORPHIC.md §10.4) and `split`.
- **A program's time says nothing,** since a circuit has no branches.
- **The person's part** (key, seal, open) has no branch or index that depends on a secret. WebAssembly engines promise nothing about time.

## 7. Where it lives

| Path | What |
|---|---|
| `rust/secret/compiler/src/keyed.rs` | the circuit for it, `circuit-keyed-v1` |
| `rust/he/logic` | keys, sealing, gates, runs |
| `packages/he/wasm/logic.wasm` | the same as a module without imports; its calls stand at the head of `rust/he/logic/src/wasm.rs` |
| `packages/he/src/logic.ts` | `Logic` |

Not built:

- **A run request.** `runs` knows `bgv-b12` alone as a scheme for `keyed`. So two people agree by themselves who evaluates and how files travel. Contents end at 16 MiB, so a carrier has to cut the key in two or more.
- **A metered run.** It is no WASI derivation: a gate takes some 10^9 instructions [calc], far past the limits of one.
- **More cores.** The gates of one layer don't need each other. Equality has 7 layers and a choice one; an adder or comparison has as many as bits.
- **Going on with a stopped run** in another process.
- **BGV first, then this** (PRIVATE_COMPUTE.md §7.3), **keys held by several**, and **GPUs**.

## 8. Checks

```sh
node tools/protocol-cargo.ts test --locked --release --manifest-path rust/he/logic/Cargo.toml
node tools/build-he-logic.ts          # writes packages/he/wasm/logic.wasm; --check compares
npx vitest run packages/he/src/logic.test.ts
node --import tsx tools/measure-he-logic.ts
```

| Statement | By |
|---|---|
| The circuit gives what the program gives | tests, in plain bits: every gate up to 5 bits on all inputs, 3,000 random graphs, 400 random programs against wasmi |
| Encrypted gates give what plain ones give | tests: each kind on all inputs, 450 gates on one another, arithmetic of 8 bits, an auction of 64 bits |
| Noise is as calculated | a test, for the variance. The chances above follow from it and are not measured |
| Native code and the module give the same bytes | `rust/he/logic/tests/same-bytes.txt`, which both tests read |
| The security of §2 | OpenFHE's estimate for nearly these parameters. Not ours, **not reviewed** |

**For a reviewer:** the order of steps and the noise are our work, some 500 lines in `key.rs`, `gate.rs` and `seal.rs`. To look at first: the differences of §2, circular security with two secrets, the nonce, and whether `a` from a hash of `kid` is right for both secrets. And for a lawyer: the patents on FHEW, TFHE and what came after. We looked at none.

## Sources

- Parameters: [OpenFHE, `binfhecontext.cpp`](https://github.com/openfheorg/openfhe-development/blob/main/src/binfhe/lib/binfhecontext.cpp).
- [FHEW](https://eprint.iacr.org/2014/816), [TFHE](https://eprint.iacr.org/2018/421), [Micciancio and Polyakov](https://eprint.iacr.org/2020/086).
- Libraries: [Poulpy](https://github.com/poulpy-fhe/poulpy), [OpenFHE](https://github.com/openfheorg/openfhe-development), [TFHE-rs](https://github.com/zama-ai/tfhe-rs).
