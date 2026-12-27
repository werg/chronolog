# Folding Wasm-native proofs

A Wasm-native proof ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)) has about 1 MB, and a long run has one such part for each shard: a translation of a module has 14 to 20 shards and 18 to 26 MB. Folding
makes one proof of several: a proof that somebody has proofs which our own verifier accepts. This page has what we measured, what we chose, and what an outer proof has to say. **Status:** the check over
channels, the recorder, the rows of a check, proofs of proofs, folds in parts and families of folds are on main (`src/record.rs`, `src/fold.rs`, `src/family.rs`), with tests. Runs of hidden programs have
been folded with them (*Measured*). Nothing that a log takes uses folds yet.

## What we measured

`private-balance` has 32,283 steps (class 22, 2^22 committed words), `private-notes` has class 25. The laptop had 6 threads and other work beside it, so its times are rough.

| Rate of the code | `private-balance`, as it is (hides) | without hiding | `private-notes`, as it is (hides) | without hiding |
| --- | --- | --- | --- | --- |
| 1/2 | 1,171 KB, 533 MB | 890 KB, 399 MB | 1,307 KB, 3.0 GB | 1,026 KB, 2.9 GB |
| 1/4 | 905 KB, 708 MB | 718 KB, 491 MB | 1,001 KB, 3.8 GB | 814 KB, 3.6 GB |
| 1/8 | 850 KB, 1,123 MB | 687 KB, 683 MB | 931 KB, 5.3 GB | 768 KB, 5.1 GB |

The check of the hiding `private-balance` at 1/8 took about 105 ms here (6 threads), and 297 ms and 72 MB as wasm32 with SIMD in Node 24, on one thread. Node 22.22 crashes on it, in the garbage
collector of V8; Node 24 does not.

What a check consists of (`private-balance`, not hiding, rate 1/8): 134,000 products in GF(2^128), 13,400 compressions of SHA-256 for the openings, and more for the transcript of 11,700 numbers received
and 4,300 drawn.

## Upstream's circuit

Binius64 has a crate for this (`crates/recursion`, commit bd4114b). It drives one verifier, that of a plain proof which doesn't hide, with SHA-256. But the channels under it take any verifier that is written
over their traits, and ours nearly was. So we recorded our real verifier with them:

- The circuit accepts a real proof, and refuses the same proof with one bit changed.
- It has 8.3 to 10.1 million AND and 1.0 to 4.0 million BMUL constraints, in 2^24 to 2^25 committed words. Recording takes 66 to 109 seconds and 12 to 16 GB (dgx).
- Upstream's prover refuses a circuit of this size: the index of its wiring needs 70 bits, and 63 fit. That is the width of an integer and no fault in the argument. We widened it in a private copy, but
  never ran the outer proof with it, so **its size, time and memory are not known**.

What decides against it doesn't depend on those: whoever checks such a proof needs all of the circuit, about 10 million constraints, and walks through it at every check. A browser can't.

## The choice

The verifier is written down as rows of a few chips, and our own system proves them. A row is a compression of the hash, or `d = (a + e) * b + c` in GF(2^128), or a look into a table. The verifier of
that proof is the one that we have, with other chips. So hiding comes from what the system has already, and a fold can be folded again.

- **One code.** The check is written over the channel traits. Over a proof's bytes it is the native check, over a recorder it writes the rows.
- **A pinned circuit.** Which row takes its numbers from which is in columns that don't depend on the proof. They are committed to by themselves, once, and the root of that commitment is what a checker
  pins. The checker's work then doesn't grow with the number of inner proofs. Anyone can make the root again from the source.
- **BLAKE3** in place of SHA-256, for the trees and the transcript of these proofs. A row of our BLAKE3 has 370 words, one of our SHA-256 988, and as Wasm it is faster too. The
  transcript is our own (`src/drawn.rs`): a chain of single compressions, 64 bytes said to a row and 32 drawn, with a flag for blocks said, for the last block before a draw (with its length), and for more of
  the same draw.
- **What doesn't leave the prover doesn't hide.** Inner proofs are made without hiding, and only the last one hides. It is of a fixed class, so its size says how much was folded only by class.

A lower rate alone makes today's proofs a quarter smaller for twice the memory, so the last proof has a lower rate than the ones inside.

### Measured

On dgx with 3 cores, one run of each, beside other work, 2026-12-27. The programs are hidden. "Hides" means the last proof, and the inner ones never leave the prover.

| Run | Inner proofs | Last proof | Proving the folds | Its check, native |
| --- | --- | --- | --- | --- |
| `private-balance`, 71,464 steps | 737 KB | 497 KB, rate 1/4, doesn't hide | 4.4 s, 2.5 GB | 4 ms |
| the same | the same | **726 KB, rate 1/8, hides** | 7.5 s, 3.6 GB | 66 ms |
| `private-notes`, 379,307 steps, 4 shards | 4 of 777 KB | 565 KB, rate 1/4, doesn't hide | 13.5 s, 9.7 GB | 4 ms |
| the same, by two folds of 2 shards and one of these | the same | **747 KB, rate 1/8, hides** | 5 s, 5 s and 8 s, 6.3 GB | 39 ms |

A shard of 2^23 words takes about 2^24 words in a fold (650,000 rows, more than half of them products). So folding makes a single proof somewhat smaller, and pays most for many shards. The times of checks as
wasm32 are still to be measured.

### Other ways, briefly

- **Our verifier as a Wasm program in our own machine.** It works, and needs nothing new. But a check is about 150,000 products in GF(2^128) and 20,000 compressions. As instructions of the machine that is
  millions of steps (a product of 128 bits takes hundreds of instructions of 64 bits), over 2^26 words. Rows of our own chips take one row a product and one a compression.
- **Wrapping in RISC Zero or SP1.** Their recursion is mature, and a Groth16 end makes a proof of 200 bytes. But the verifier would run as RISC-V, with the same cost of products of 128 bits, and their proofs of
  a big guest take minutes on a GPU. A checker would then pin a second system with its own trusted setup (Groth16) or a STARK of 200 KB or more. And the hash inside would be theirs, not BLAKE3.
- **Upstream's flat circuit** (above): a checker would walk through 10 million constraints at every check.

### What upstream has that we could take

- Hash circuits that work on two lanes at once (`circuits/src/{sha256,blake3}/compress.rs`). Our SHA-256 row does 64 rounds on one lane at 988 words; splitting the rounds over both halves of a word as
  upstream does could about halve it. Our BLAKE3 row already does both halves.
- `sha512`, `keccak`/`sha3`, `ripemd`, `skein512`, `blake2b`/`blake2s`, `hmac`: for programs that hash with these, as instructions of the machine.
- `bignum`, `secp256k1`, `ecdsa`/`ecrecover`, `rs256`, `jwt_claims`, `base64`: signatures and tokens as single instructions, where programs check them today in software.
- `hash_based_sig` (WOTS, XMSS): post-quantum signatures checked inside a proof.
- `multiplexer.rs`, `popcount.rs`, and `iop/src/logup_star.rs`, which looks up an indexed table more cheaply than our counted pushes and pulls.
- `float64/{add,mul}.rs`: not without testing each against native code; others found four faults in them.

## What an outer proof says

Only the names of the runs, and what their hidden programs are known by. Everything else that a check depends on is checked inside, or is part of the pinned circuit.

- Only proofs about hidden programs are folded. A public program is one whose commitment everybody can compute, with a salt that is in the open. Otherwise the statement would need the lines of a program.
- The circuit fixes which verifier the inner proofs are checked by: chips, sizes, number of shards, rate and queries. An inner proof of any other kind can't be counted, because there is no circuit for it.
  A checker has a list of roots, each with what it stands for, and refuses every other root.
- The statement is a list of fixed shape: the kind, the number of entries, then 32 bytes for each name and 32 for each commitment. It is hashed into the transcript with its length, and can be read in one
  way only.
- The shards of a run share random numbers drawn from the roots of all of them. The circuit derives them itself, and checks that the products of all shards and of the boundary come out even.

## Soundness

All of it is for unique decoding, for which there are proofs, and for the best attack known on the hash (2^128). The numbers are upper bounds of the error, as powers of two.

| Part | Error |
| --- | --- |
| Queries, `((1 + rate) / 2)^q`, for each of two openings | 2^-100: 241, 148 or 121 queries at 1/2, 1/4, 1/8 (`drawn::SECURITY_BITS`; upstream has 96) |
| Bringing lanes together and folding the code: `8 n / |F|` for a code of length `n` | 2^-109 for class 20, 2^-100 for class 29 at rate 1/2 |
| The bus: `2 N / |F|` for `N` tuples on the longer side of all shards. Half of it is a fingerprint that comes to zero, which makes a shard's ratio free; the other half the products | 2^-109.7 for one shard of class 20, 2^-100.4 for 20 shards of class 25 |
| Sumchecks, products, switching, claims brought together | below 2^-115 |

- **The target is the step:** who forges a proof without interaction tries hashes, and each try has the chance of one step, not of the sum. No step is above 2^-100. `system::Soundness` works out the terms
  of every system, a system above the target can't be made, and `stated` refuses such sizes before it makes anything (`tests/limits.rs`).
- That takes something: the classes end at 29, and a class can have only as many shards as its bus allows: 64 up to class 23, 20 for classes 24 and 25, 4 for 26 and 27, 2 for 28, 1 for 29. A run longer than
  that is cut into parts (the long-jobs design), or its bus gets two independent sets of random numbers, which squares the bus term for about twice the bus's work.
- **One proof**, all terms added up: 2^-99 for small classes, 2^-98.2 for class 29.
- **A fold of folds** (20 shards in 5 proofs in one): about 2^-94 when the errors of all 26 proofs are added up. The worst step stays 2^-100, so folding doesn't make a forger's tries better.
- More queries don't help beyond that: with 104 bits the fold of folds has 2^-95. The field is the limit.
- What is not proved: that the argument stays sound when the hash inside of a circuit is a real one and not a random oracle. All recursion of this kind assumes it.
- For **chains** (families, below) there is no bound for the sum: each proof in a chain adds its own error. The known proofs that a prover *has* all the proofs below work for a fixed depth only. No attack is
  known that gets easier with the depth, and all systems with chains of any length assume this too.

## Many shards

One fold of all shards grows with their number, and the bus ends it at some point. So a fold can check a **part** of the shards (`fold::part`), and another fold puts the parts together (`fold::whole`).

- A part says: what the proof is about, the digest of the roots of all shards, the random numbers that all shards share, the place of its first shard, the roots of its shards, and the product of their
  ratios. It takes the first four for granted.
- The whole makes these itself, from the statement and from all roots, gives each part its place, and checks that the product over all parts and the boundary comes out even. So no part can be of another
  proof, stand in another's place, or count twice.
- Where a part begins is a number that it says, not a part of its circuit. So all parts of the same number of shards have one root.

## Proofs that take proofs of their own kind

A run that has another run's proof in it, which has a third one's in it, can go on forever, and no circuit can have its own root in it. So circuits come in **families** (`src/family.rs`): all members have
tables of the same sizes, and all say first which family they are of, as the root of a tree over the members' roots. A member that takes a proof checks that the proof's circuit is in this tree, and that
the proof says the same family. Which member it was, only the prover knows.

A last fold, which hides, checks one proof of the family, with the family as a constant. So a checker pins the root of that last fold alone, and what it sees doesn't depend on which member made the proof or
on how many are below it.

## A proof inside of a run

`given` (`chronolog_proc.zk_verify`) lets a run use what another proof says. **The fold's half** is the family above: a member for a run that took no proof, one for a run that took one, and so on up to a
few. **The run's half isn't built:** for each call that is answered with 0, the machine pushes one tuple to the bus that nothing in it pulls: a tag, the four words of `image`, and the eight words of
the journal (the other run's name, then its program's commitment). The rest is as in the statement of today: `given` names the image and the SHA-256 of the journal.

- The run's boundary then has these tuples on the other side. The fold has their words as numbers that the prover says, takes a proof of the family that says the journal, and holds the image against the family.
  So `image` is the family's name, which a checker of the last fold knows through its root.
- A proof with a tuple left over isn't a proof for `stated::verify`, whose boundary has none. It only counts in a fold.
- How many proofs a run took shows in the member, so not in the last fold.

## Order

1. The check written once over the channels.
2. The chips, the recorder, and one proof in another.
3. The shards of a run or of a translation in one proof, hiding, of a fixed class. A fold of folds. (A translation waits for the program's lines in pinned columns: they are constants of the boundary today, and each
   of them would be rows of the fold.)
4. `given`.
5. Several runs in one proof.
