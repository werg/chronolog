# What proofs cost, and how to make them cheaper

Paths under `rust/he` and other removed folders are on the branch `private-compute`.

Status: study, 1 January 2027. Nothing here is built. It is about the prover of [WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md), for private computing ([PRIVATE_COMPUTE.md](PRIVATE_COMPUTE.md)) and for ordinary jobs. The case that started it is `he-seal`, whose proof failed its gate (HOMOMORPHIC.md (on the branch `private-compute`) §2.3).

**How numbers are marked:** **(m)** counted or timed for this page, **(r)** read in our documents or code, **(c)** computed from those, **(e)** estimated, **(lit)** from the literature, with the source in §9. No proof was made for this page.

Two things are fixed: the proofs stay hash-based, and there is no trusted setup.

## 1. In short

1. **Most of what we prove is empty.** A B12 run of `he-seal` has 411 million words in its rows, and its tables have 5,369 million unfolded (8 % full) or 8,590 million folded (5 %) (m, c). One table, the one for multiplications, decides the number of shards. Ordinary runs are 11 to 24 % full (m).
2. **Filling the tables** makes `he-seal` 8 to 16 times cheaper, and ordinary jobs 2 to 5 times (c, e). A first step is one line in `sizes.rs`, and gives a factor of 4 for `he-seal` (c).
3. **Proving only what is disputed, one step of a job,** saves the whole proof of an honest run, and about 90 times for a disputed run of a billion fuel (c). Unlike a check by others, it shows nobody the input.
4. **Rows of our own for BLAKE3 and for a step of an NTT** halve `he-seal`. With the rest of the program written for the prover it is about 5 times (e). BLAKE3 helps every program that hashes with it.
5. **If encryptions have to be proved after all, they need a circuit of their own and not a program.** That is about 1,000 times less to commit to (e).
6. **Cheaper reductions don't help.** Neither do a random linear check inside the program or moduli that fit the proof's field (§6).

"No device can make that proof" in HOMOMORPHIC.md §2.3 says more than was measured. A *page* can't. The machine's own prover accepts the three B12 cases, in 256 shards, and nobody has run it. We expect 20 to 45 minutes (c, §2.3).

## 2. Where the cost goes

### 2.1 How the prover charges

All of this is read in `proofs/wasm-native/src`:

- The proof's field has characteristic 2 (Binius64). Exclusive or and shifts by constants are free, `&` and carries are cheap, a 64-bit product is a constraint of its own.
- Each line of the program is a row in the table of its kind. A row has 12 to 41 words, a step 23 on average (m). Most of a row is the machine and not the arithmetic: where the line is, the time, and for each slot or cell its value and when it was last touched. An `alu` row has 22 words, and a `mul` row 21.
- BLAKE3 has a row of 370 words for 64 bytes, and SHA-256 one of 988. **Only our closing modules can use them.** A program hashes in software.
- A proof with a secret has tables of fixed proportions (`ROWS`), so that nobody sees what the program did. The kind that overflows first decides the number of shards. **All shards have the same shape.**
- A folded run beside the system has 2, 1, 2, 4 … 256 shards, in powers of two.
- **Time follows what is committed to, not what is used.** `private-notes` took about 1.9 times as long when hidden sizes put it into the next class, which is twice as large (r).

### 2.2 `he-seal`, counted

The row counter (`examples/count`) on commit `af4b6ae2d`'s module, without the system (m):

| | B12, a vote | B13, a range |
|---|---|---|
| Steps | 17,886,943 | 46,304,676 |
| Words in rows | 411 million | 1,065 million |
| Shards of 2^25 words, unfolded | 160 | 384 |
| Of the committed words, used | 7.7 % | 8.3 % |
| If every word were used | 12.3 shards | 31.7 shards |

With the system it is 18.1 million steps and 256 shards (r), since the sizes go in powers of two: 4.8 % used (c). B13 would need 380 shards for its products alone, and the list ends at 256. **That is why it has no proof.** By its words it would fit into 64.

Shards that each kind of row asks for, in the tables beside the system (c from m):

| Kind | B12 | B13 |
|---|---|---|
| `mul` | **144** | **379** |
| `look` | 49 | 126 |
| `alu` | 44 | 116 |
| `compare` | 40 | 102 |
| `select` | 38 | |
| `shift` | 33 | |
| `shift imm` | 27 | |

The page fails for two reasons. Its prover stops at 2^24 = 16.8 million steps, which B12 misses by 7 %. And it makes one shard only, where this would be 160.

**What the steps are for.** The module with a counter in each basic block, run in Node: 42.7 million WebAssembly instructions (m). Functions were recognised by their exact counts.

| Part | Of the instructions | What shows it |
|---|---|---|
| 12 NTTs of size 4,096 | 42.0 % | 294,912 butterflies, 3 products in each: 75 % of all `mul` rows |
| BLAKE3 in software | 22.6 % | 4,539 compressions: the public randomness, the samples, the ids of key and ciphertext |
| Reading and packing residues, sampling, lifting, products by place, the codec | 35 % | five loops of 2 to 7.5 % each. One reads 53,248 bytes singly |

By words, the NTTs are 110 to 150 million (e) and BLAKE3 about 88 million (e), or 19,000 words for a compression that has a row of 370.

### 2.3 Time

| Run | Machine | Time | For a shard |
|---|---|---|---|
| A translation, 12.7 million steps, 16 shards of 2^25, folded | laptop, 6 cores | 74 s (r) | 4.6 s (c) |
| `python3 -c 'print(1+1)'`, 89.1 million steps | 10 ARM cores | 1,255 s (r) | 9.8 s, if it took 128 shards (e) |
| `node src/a.js`, 12.4 million steps | 10 ARM cores | 332 s (r) | |

So B12 in 256 shards would take **20 minutes on the laptop and 42 on the ARM machine (c)**.

The translation is the best comparison. It has almost as many steps as `he-seal` and a list of sizes made for it, and takes 16 shards instead of 256. **The same work costs 16 times less where the tables fit.**

### 2.4 Ordinary runs

| Run | Steps | Words a step | Committed a step | Used |
|---|---|---|---|---|
| `private-balance` | 33,100 | 25.8 | 127 | 20 % (m) |
| `private-notes` | 335,305 | 23.6 | 100 | 24 % (m) |
| `filter --upper`, a long input | 6,785,505 | 22.6 | 198 | 11 % (m) |
| Python, as above | 89.1 million | 23 (e) | 48 | 48 % (e) |

Against running it, a proof is some 1,000 to 4,000 times slower: a billion fuel is 1.5 hours on a laptop (r) and a few seconds in the runtime (r).

## 3. The ways, ranked

By what they bring for all runs, then by effort. Factors of different rows multiply only where §5 says so.

| | Way | `he-seal` | Ordinary jobs | Effort | Soundness | Zero knowledge |
|---|---|---|---|---|---|---|
| **1** | **Fill the tables** (§4.1) | 8 to 16 (c) | 2 to 5 (e) | a day for the first factor of 4; weeks for shapes; 1 to 2 months for commitments without padding | low for sizes, medium for the commitment: a new sumcheck to review | shapes may show what kind of work was done, if chosen by the run |
| **2** | **Prove on dispute, one step** (§4.2) | – | honest: nothing to prove; disputed: about 90 for 10^9 fuel (c) | weeks. The parts are built | none for the proof. An unchecked lie stands | better than a check by others |
| **3** | **Rows for BLAKE3 and NTT steps, and programs written for the prover** (§4.3) | 2 by the rows, about 5 with the program (e) | 1 to 50, by how much of it is hashing (e) | BLAKE3 1 to 2 weeks; NTT 3 to 4; the program 1 to 2 | medium: each row is new ground for a forger | none |
| 4 | A circuit for the encryption alone (§4.4) | about 1,000 (e) | – | 1 to 2 months and a review | medium to high | needs the same care as our other circuits |
| 5 | Rows for whole blocks of a program (§4.5) | 2 to 4 (e) | 1.5 to 3 (e) | months | high: generated constraints | a shape for each program |
| 6 | Cheaper memory (§4.5) | 1.3 to 2 (e) | 1.3 to 2 (e) | months, new argument | high: the core of the machine | none |
| 7 | GPU (§4.6) | 5 to 20 (e) | 5 to 20 (e) | months | none: a wrong proof fails | **whoever has the GPU sees everything** |
| 8 | More machines at once (§4.6) | by their number | by their number | weeks | none | the same |
| 9 | Fewer queries (§4.7) | 1.1 (e) | 1.1 (e) | days | lowers the margin | none |

## 4. Each of them

### 4.1 Fill the tables

Three steps, each of use alone.

**a. Change the list.** In a shard of 2^25 words beside the system 2.6 million are spare (c). Four times as many products take 0.5 million of them. So with `("mul", 12, 12, …)` raised to 14 for known programs, `look` binds next at 49, and B12 goes **from 256 shards to 64** (c). B13 would need 126 by `look` and fits into 128. It costs other programs nothing but that room. The circuits have to be pinned again.

**b. Several shapes.** All shards share one bus, and any row may lie in any shard (r). So a run can have shards of different shapes: general ones, and some for arithmetic, hashing or memory. With tables that fit, B12 takes 24 shards with one table for each kind, or 16 with a second, smaller one for some (c): 32 or 16 as the sizes go now. The code for a second table exists, for public runs that aren't folded (`Sizes::Each`). Each shape is a circuit more in `folded.pins`.

**c. Commit to rows and not to tables.** Succinct's *jagged* commitment does this (lit): all columns lie one after the other, and a small sumcheck ties each to its place. Their verifier, as a circuit, depends on the total area alone and not on the height of each table. So **one circuit takes every mix**, which fits our pinned list better than many shapes do. For us it has to be written for columns of 64-bit words over GF(2^128). Near 13 shards for B12 (c).

*Hiding.* A list of shapes chosen **by the program** shows nothing new of a known program. Chosen by the run, it shows something of what the run did. With c the heights are seen by the fold alone, which never leaves the prover, and a proof shows its total size only. That is less than today's class and shape.

*Soundness.* Nothing changes for a and b but the counts that `Soundness` works out. For c the heights must be in the transcript before anything is drawn, every height must be at most what the time has room for, and the new sumcheck's error is some 2^-115 or less (e). It needs a review.

*What could spoil it.* We take time to follow the committed words. If empty rows are already much cheaper than full ones in some phase, the gain is smaller. M2 in §7 measures that first.

### 4.2 Prove only what is disputed

PRIVATE_COMPUTE.md §8 accepts a run unless somebody challenges it. Today a challenge means that checkers run it again, and **for a sealed run they have to be shown the input**. A proof can take their place, and its prover is the executor, who knows the input already. So nothing leaks by proving.

A job is a chain of steps with a hash of the state between them, and each step has a proof of its own ([WASM_NATIVE_JOBS.md](WASM_NATIVE_JOBS.md), built). So:

1. With the claim the executor commits to the list of states: 32 bytes for a step, 3 KB for a billion fuel in steps of 10 million.
2. Whoever challenges has run it again, as the asker can, and **names the first state that differs**. That takes one message, not a search over many rounds.
3. The executor proves that step, from the state both agree on. The proof hides the input. No proof by the deadline is a fault.

| A run of 10^9 fuel | Today |
|---|---|
| All of it proved | 1.5 hours (r) |
| One step of 10 million | 1 minute (r) |
| Nobody challenges | no proof |

- **What it costs an honest run:** saved states. For 1.9 billion fuel in steps of 10 million it was 7.7 s instead of 1.3 to 2.7 (r). With steps of 100 million 6.0 s, and 10 minutes for a proof.
- **Smaller steps don't pay.** Each step has some 0.33 million lines for state and names (r). Going down to a single instruction would save nothing.
- **Someone has to be able to run it again.** The states have a salt, so the challenger needs the key as well. That is the asker. Where nobody else can, the executor may be asked for a step drawn by chance. This finds a false step among `n` with chance `1/n` only, so it is a deterrent and no check.
- **Limits:** jobs of one process only (r). Jobs with child processes or threads can't be cut into proved steps yet. This is part 3 of [WASM_NATIVE_NEXT.md](WASM_NATIVE_NEXT.md).
- **`keyed` runs need none of it.** Their inputs are ciphertexts, which everybody has, so anybody runs them again for a thousandth of a proof's cost.

In rollups the same mixture of bonds and a proof on dispute is in use (lit: Kailua, X Layer).

### 4.3 Rows of our own, and programs written for them

**BLAKE3 for programs.** The row exists. What is missing is a way to call it: a call like `chronolog_proc.sha256`, with a fuel price and the same bytes in runtime, reference and proof. A compression goes from about 19,000 words to 370 (e), 50 times. Content names, the state tree and entries are BLAKE3, so jobs that handle content gain most. SHA-256 and ML-KEM's Keccak come after it. Upstream has circuits for both (r).

**A step of an NTT.** One row reads two residues and a factor and writes two residues, with two products inside. We expect about 60 words (e) where a butterfly has 370 to 500 today. It should be general: the modulus in a slot, any modulus below 2^32, loops and order left to the program. A plain `a·b mod q` of about 30 words (e) is smaller and serves `Field128`, ML-KEM and ML-DSA too, and gives perhaps half of the gain.

*Together* they take B12 from 411 to 195 to 225 million words: **1.8 to 2.1 times and no more (e)**, because 35 % of the program is neither.

**The program itself.** (e), and none of it touches soundness:

| Change | Saves, of all words |
|---|---|
| Read and pack residues by words and not by bytes | 8 to 10 % |
| NTT with four points at a time: half the loads and stores | 7 to 9 % |
| Build without `overflow-checks`, and with loops unrolled. 1.0 million `br_if` are in it | 3 to 6 % |
| BLAKE3 on vectors (feature `simd`, there for trials): two lanes in one row | 8 to 10 %, and nothing once the row can be called |
| Two primes of 52 bits for four of 26. Needs the upper half of a product, which the `mul` row computes and drops | up to half of what is left of NTT |

With the rows and this, about 80 million words: **5 times (e)**.

*Risk.* A row that allows one thing too many lets anybody prove something false. Seven such holes were found in the machine as it is (r). Each row needs what `float.rs` has: every operand at its edges against the reference, a search for other solutions, and a negative test. Where the lowering puts one row for several instructions, a proof that they are equal is better still, and no runtime changes.

### 4.4 A circuit for the encryption alone

Only if ciphertexts come back. HOMOMORPHIC.md now has shares that the keyholders check, which cost some hundred bytes, and **that stays the better answer to its question**.

What the program does and a proof need not:

- **Derive the samples from a seed.** It is enough that `u`, `e0` and `e1` are short. That takes the samplers and their BLAKE3 away.
- **Hash key and ciphertext.** Whoever checks has both. They go in as public values, whose sum with random weights the checker computes.
- **Be a machine.** No lines, times, slots.

What is left are about 295,000 butterflies of some 10 words, products by place and range checks: 4 to 8 million words (e), against 8,590 committed today. That is the size of `private-balance` or a little more, whose hiding proof takes about 0.9 s on the laptop (c, 0.66 s before its size was hidden) and 7 to 8 s on one thread in a page, with 0.5 GB (r). **The only way here that reaches a phone.**

*Another field?* Over a prime field the NTT needs no butterflies at all. A random point shows that two lists, coefficients and values, are of one polynomial. *Northstar* (November 2026, lit) does this within Plonky3 and proves a whole TFHE bootstrapping in 7.3 s, with 0.84 MB, where an older proof with butterflies took 25 minutes. Plonky3 is in this repository already (`rust/zk-seat`, r), so it wouldn't be a new system. But each prime of `Q` other than the proof's own has to be imitated in limbs, or `Q` chosen anew for it. We would take the binary circuit first and compare.

*A lattice proof* is smaller (LaZer and its kin, around 100 KB or less, lit), and a third system. It is no hash-based proof, so it is outside of what was asked.

*Risk.* The statement changes from "this program ran" to equations that we wrote. What it must say: the noise bound that decryption relies on, the predicate on the plaintext, and who made it. Worth a proof in Lean.

### 4.5 The machine

**Rows for whole blocks.** A hot loop's body becomes one row: one line, one time, and no slots between its instructions. 22 steps of 23 words become perhaps 100 to 200 (e). powdr builds such circuits by program and doesn't ask the author (lit). We found no numbers of theirs that we could check. It conflicts with pinned circuits: each program would bring one. A middle way is pairs and triples that all programs have, such as load and add, or multiply and shift, as new lines of the machine: 1.2 to 1.5 (e), and the circuit stays one.

**Cheaper memory.** A step sends 9.2 messages over the bus (m), nearly all for slots and cells. *Twist and Shout* (lit) checks memory without committing to times and old values. Its authors say 2 to 4 times and more for that part, and Jolt's move to it gave about 3 times overall. Jolt's field is a prime one, and its memory is not ours. It would replace the argument on which everything rests, and `WasmNativeMemory.lean` with it. Not before 1 and 3.

### 4.6 Where to prove

**More machines.** All shards are committed to, then numbers are drawn once, then each is proved alone (r). So `n` machines take a little more than an `n`-th of the time, with one meeting in between. Not built.

**GPU.** We found no GPU prover for Binius64, neither upstream nor published. Others report 30 times (SP1, RTX 4090) and 75 times (RISC Zero) over processors (lit), with prime fields, for which a GPU has the better instructions. Products in GF(2^128) have none there. So 5 to 20 (e), and to be written by us.

**A processor with AVX-512.** Binius64 uses the widest carryless products that there are. Up to 1.5 to 2 over the laptop (e), for no work.

**What handing out a proof shows:**

| Given to | They see |
|---|---|
| a server that proves it all | everything: input, memory, coins. For an encryption that is the plaintext |
| several servers, a part of the shards each | the cells in their rows. Each row is a piece of the plain run, so this hides little |
| servers with shares of it | nothing, if too few work together. Published for other proof systems (zkSaaS, DFS, Siniel, lit). With ours, the hash tree over shared data would be computed by several parties, which is slow |
| whoever folds finished **hiding** proofs | nothing (r, `batch.rs`) |

So the rule is: **whoever knows the input already proves.** In `trusted` mode that is the executor, on any hardware. A phone that proves for itself can hand out only the joining of hiding shards, which are larger and slower to make than those inside of today's folds.

### 4.7 Parameters

Security is 100 bits a step by proved bounds, in the unique-decoding regime, without conjecture (r). By the Johnson bound we would need about 200 queries instead of 241 at rate 1/2, and 67 instead of 121 at 1/8 (c). This makes proofs smaller and folds cheaper, and the proving of the shards not at all: 10 % or so (e).

**We advise against it now.** In late 2025 and 2026 the conjectures up to capacity were refuted, and bounds beyond Johnson fail for binary fields just at our sizes (lit). That our parameters use none of it is worth more than 10 %.

## 5. Together

`he-seal` for B12, folded, each row on top of the one before. Everything here is (c) or (e):

| | Million words in rows | Shards of 2^25 | Laptop, 6 cores |
|---|---|---|---|
| Today | 411 | 256 | 20 minutes |
| `mul` in the list raised (4.1a) | 411 | 64 | 5 minutes |
| Tables that fit (4.1b) | 411 | 16 to 32 | 75 to 150 s |
| Rows for BLAKE3 and NTT (4.3) | 195 to 225 | 8 to 16 | 37 to 75 s |
| The program written for it (4.3) | 80 | 4 | about 20 s |
| *Instead of all that:* its own circuit (4.4) | 4 to 8 | less than one | about 1 to 2 s |

The gate of 30 s on a laptop can be met. A phone needs the last row.

For ordinary jobs, 4.1 and the small fused lines of 4.5 together could give 3 to 6 times (e). A billion fuel would then take 15 to 30 minutes instead of 1.5 hours. That is still far too much for every run, which is why 4.2 matters more there than any factor.

## 6. What looks good and isn't

- **Reductions by shifts.** The primes invite it: 67,043,329 = 2^26 − 2^16 + 1, and the others are 2^26 − c·2^16 + 1 with c = 18, 31 and 33 (c). But here a product is *not* dear. A `mul` row has 21 words, and a shift by a constant 26. Measured times for a million: 17 core seconds for an addition, 37 for a product (r). Shoup's way spends two products on a reduction. Folding by shifts takes at least five rows for c = 1, and more for the others (e). That is **more** work. It would lower the count of products, and so the shards, but only because of the table that 4.1 corrects.
- **Checking the NTT at a random point, inside the program.** A prime of 26 bits gives an error of about 2^-13 a point, and 100 bits need 8 points or a large extension. That is about 96·N products for each prime against 20·N for just computing it (c): 5 times worse. It is good only inside the proof system (4.4).
- **Moduli that match the proof's field.** Ours has characteristic 2, and no BGV modulus can. For a prime-field system one prime of `Q` could match, and not all four.
- **Making steps cheaper before the tables fit.** The shards are decided by one kind of row, so a saving anywhere else changes nothing (c).
- **A lower rate of the code.** Smaller proofs for more memory and time (r).

## 7. To measure

For the main session. M1 takes seconds and was run for this page. M2 is small. M3 to M7 are for a large machine, those on dgx through its memory ledger at low priority. All from the repository's root.

```sh
# M1. Rows of he-seal, with nothing built or proved: 2 s and 130 MB for B12, 5 s for B13
rust/he/seal/target/release/examples/inputs /tmp/he-inputs
proofs/wasm-native/target/release/examples/count rust/he/seal/he-seal.wasm /tmp/he-inputs/b12-vote.in he-seal

# M2. Do empty rows cost as much as full ones? Time of each phase, for one run in shards of three sizes, so with different padding. Up to 3 GB, under a minute
for m in 23 24 25; do MOST=$m PROVE=1 WASM_NATIVE_TIMES=1 proofs/wasm-native/target/release/examples/count private-notes; done

# M3. What he-seal takes today on a machine: the number that is missing in HOMOMORPHIC.md. 20 to 45 minutes expected, 8 GB or more
RAYON_NUM_THREADS=8 node --import tsx tools/measure-he-seal.ts --cases=b12-vote --prove --json=/tmp/he-seal-today.json

# M4. The program built in other ways: compare steps, words and the row "mul". Builds he-seal only
RUSTFLAGS='-C target-feature=+simd128' node tools/build-he-wasi.ts --try /tmp/seal-simd.wasm --features simd
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false node tools/build-he-wasi.ts --try /tmp/seal-unchecked.wasm
for w in simd unchecked; do proofs/wasm-native/target/release/examples/count /tmp/seal-$w.wasm /tmp/he-inputs/b12-vote.in he-seal; done

# M5. How full the tables are for ordinary commands: rows of each kind for the shared cases
(cd proofs/wasm-native && ROWS=1 cargo run --locked --release --example cases) > /tmp/case-rows.txt

# M6. Both lists of circuits and fixtures are stale after the change, so nothing is checked by a device until `node tools/build-wasm-native.ts` has run.
#     After raising "mul" to 14 for `known` and `beside` in src/sizes.rs: the sizes still add up, new pins (3 minutes, 6 GB), then M3 again. 64 shards expected
(cd proofs/wasm-native && cargo test --locked --release --lib sizes && cargo run --locked --release --example folded)
node --import tsx tools/measure-he-seal.ts

# M7. Steps of a job, for 4.2: proves and checks some, and says whether the chain holds. Some minutes and GB
node --import tsx tools/test-wasm-native-native-prover.ts
```

**Decide by M2.** If the time for `private-notes` follows the class, 4.1 is the first thing to build. If it follows the rows, 4.3 is.

**M2, run 2027-01-01** (i7-1360P, load about 11, one run each). `private-notes`, 335,305 steps:

| class | shards | committed words | proved in | proof | memory at most |
|---|---|---|---|---|---|
| 23 | 4 | 33,554,432 | 5.6 s | 6.1 MB | 763 MB |
| 24 | 2 | 33,554,432 | 4.5 s | 3.1 MB | 1,051 MB |
| 25 | 1 | 33,554,432 | 3.1 s | 1.6 MB | 1,477 MB |

The committed words are the same in all three, so this does **not** show what an empty row costs. It shows that each shard has a cost of its own: one shard is 1.8 times as fast as four, its proof a quarter as large, for twice the memory.

## 8. Order

1. M2 and M3. Then 4.1a, with M6.
2. BLAKE3 as a call for programs (4.3).
3. Disputes by one proved step (4.2), as the way to check sealed runs in PRIVATE_COMPUTE.md §8.2. It needs nothing of the others.
4. 4.1c, or 4.1b if the review of c is too much.
5. `a·b mod q` as a line, when a program that matters is full of it. Not for `he-seal`, which is no longer used.
6. 4.4 only if a design with proved ciphertexts comes back.

## 9. Sources

**Ours:** `proofs/wasm-native/src/{sizes,machine,folded,stated}.rs`, `proofs/wasm-native/prover/src/lib.rs`, `examples/count.rs`, `rust/he/src/{ring,bgv,seal,sample}.rs`, and the documents linked above. The commit with the failed gate is `af4b6ae2d`.

**Literature.** Of those marked * we saw only abstracts or search results, since the pages were closed to us. Their figures have to be looked up before anything rests on them.

- Jagged commitments: Hemo, Jue, Rabinovich, Roh, Rothblum, [ePrint 2025/917](https://eprint.iacr.org/2025/917)*, and [SP1's documentation](https://docs.succinct.xyz/docs/sp1/hypercube/jagged)*
- Northstar: Zhu, Eloul, Satsangi, Otter, [arXiv 2611.34417](https://arxiv.org/pdf/2611.34417). Read, table 1. Its authors' own numbers
- Other proofs for homomorphic encryption: [PRISM, ePrint 2026/1956](https://eprint.iacr.org/2026/1956.pdf)*; [Greco, ePrint 2024/594](https://eprint.iacr.org/2024/594)*, built with Halo2; [LaZer, ePrint 2024/1846](https://eprint.iacr.org/2024/1846)* and its [slides of 2026](https://csrc.nist.gov/csrc/media/presentations/2026/tcpt2-2b1/images-media/tcpt2-2b1-slides-lazer-steuer.pdf)*
- Memory: Setty, Thaler, [Twist and Shout, ePrint 2025/105](https://eprint.iacr.org/2025/105.pdf)*; [Jolt's move to it](https://www.a16zcrypto.com/posts/article/jolt-6x-speedup)*
- Circuits made from a program's blocks: [powdr](https://github.com/powdr-labs/powdr)*
- GPU: [vApps, arXiv 2504.14809](https://arxiv.org/pdf/2504.14809)* (2,638 s on a processor, 88.7 s on an RTX 4090); [RISC Zero with CUDA](https://ceur-ws.org/Vol-4353/paper12.pdf)* (75 times)
- Proving for others: [zkSaaS, ePrint 2023/905](https://eprint.iacr.org/2023/905)*; [DFS](https://www.usenix.org/node/308027)*; [Siniel](https://ndss-symposium.org/wp-content/uploads/2025-152-paper.pdf)*; [one server, ePrint 2025/2113](https://eprint.iacr.org/2025/2113)*
- Proof on dispute: [Kailua](https://risczero.com/blog/kailua-how-it-works)*; [X Layer with OP Succinct](https://www.okx.com/en-us/learn/x-layer-hybrid-proof)*
- Proximity gaps: [beyond Johnson over binary fields, ePrint 2026/2424](https://eprint.iacr.org/2026/2424)*; [up to Johnson, ePrint 2026/3053](https://eprint.iacr.org/2026/3053)*; the capacity conjecture, Crites and Stewart, [ePrint 2025/2046](https://eprint.iacr.org/2025/2046)*
