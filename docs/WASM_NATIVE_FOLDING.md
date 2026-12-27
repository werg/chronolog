# Folding Wasm-native proofs

A Wasm-native proof ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)) has about 1 MB, and a long run has one such part for each shard: a translation of a module has 14 to 20 shards and 18 to 26 MB. Folding
makes one proof of several: a proof that somebody has proofs which our own verifier accepts. This page has what we measured, what we chose, and what an outer proof has to say. **Status:** every device takes folded proofs of runs
(`src/folded.rs`, `checker/`), beside those of one proof for each shard. The same checker takes folded translations, and one proof for a list of folded ones (`src/batch.rs`). Proofs inside of runs
(`given`) are still to come.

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

One run of each with 6 cores, beside other work, 2026-12-27, before the prover got its later improvements. The last proof hides; the inner ones never leave the prover. The time has everything from the run's rows to the last proof in it, but not the
setting up of the circuits, which is done once.

| What | Folded proof | Proving | Its check, native |
| --- | --- | --- | --- |
| a run of `private-balance`, 72,316 steps, 2 shards | 748 KB | 5.1 s | 0.17 s |
| a run of `private-notes`, 385,845 steps, 4 shards | 747 KB | 9.6 s | 0.15 s |
| the translation of `private-balance`, 12,721,121 steps, 16 shards | 750 KB | 74 s | 0.15 s |
| one proof for a list of several of these | 718 KB | 18 s more | 0.25 s |

Both runs together took 6.9 GB at most, and the translation, in a process of its own, 7.9 GB. To make the list of all circuits takes about 3 minutes and 6 GB. It comes out the same on every machine that made it so far.

A shard of 2^23 words takes about 2^24 words in a fold (650,000 rows, more than half of them products). So folding makes a single proof somewhat smaller, and pays most for many shards.

The checks as wasm32 with SIMD, in Node 24 on one thread. The checker has 2,476,391 bytes. One run each, so read the times as equal but for the batch.

| What | Proof | Its check | Memory |
| --- | --- | --- | --- |
| a folded run of `private-balance` | 748,129 bytes | 364 ms | 74.4 MiB |
| the same as a hidden program | 748,129 bytes | 301 ms | 73.9 MiB |
| its folded translation | 750,561 bytes | 340 ms | 74.2 MiB |
| one proof for these three | 718,080 bytes | 377 ms | 73.9 MiB |
| four runs that aren't folded | 1.04 to 1.35 MB | 346 to 360 ms | 65.9 to 76.4 MiB |

So a folded proof takes a device no longer than one of a single shard, whatever number of shards it has.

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

- Only proofs about hidden programs are folded. A program that all may know is one whose commitment everybody can make, with a salt that is in the open (`stated::in_the_open`). Otherwise the statement would
  need the lines of a program. The checker makes that commitment from the module itself, so such a proof needs no translation beside it.
  The closing module refuses a hidden program's run without a salt, but for this one salt: a public run of a program that all may know has nothing to hide.
- The circuit fixes which verifier the inner proofs are checked by: chips, sizes, number of shards, rate and queries. An inner proof of any other kind can't be counted, because there is no circuit for it.
  A checker has a list of roots, each with what it stands for, and refuses every other root.
- A folded run says 64 bytes, the run's name and then the commitment. A folded translation says 32, the commitment. Each circuit has one shape of statement, whose length goes into the transcript, so it can be
  read in one way only.
- What shows beside that is the size, one of a short list (`What::sizes`): the class and the number of shards, in steps of two. An unfolded proof with a secret shows as much, and its number of shards more
  exactly.
- The shards of a run share random numbers drawn from the roots of all of them. The circuit derives them itself, and checks that the products of all shards and of the boundary come out even.

## Soundness

All of it is for unique decoding, for which there are proofs, and for the best attack known on the hash (2^128). The numbers are upper bounds of the error, as powers of two.

| Part | Error |
| --- | --- |
| Queries, `((1 + rate) / 2)^q`, for each of two openings | 2^-100: 241, 148 or 121 queries at 1/2, 1/4, 1/8 (`drawn::SECURITY_BITS`; upstream has 96) |
| Bringing lanes together and folding the code: `8 n / |F|` for a code of length `n` | 2^-109 for class 20, 2^-100 for class 29 at rate 1/2 |
| The bus: `2 N / |F|` for `N` tuples on the longer side of all shards, and work where that isn't enough. Half of it is a fingerprint that comes to zero, which makes a shard's ratio free; the other half the products | 2^-109.7 for one shard of class 20, 2^-100.4 for 20 shards of class 25 |
| Sumchecks, products, switching, claims brought together | below 2^-115 |

- **The target is the step:** who forges a proof without interaction tries hashes, and each try has the chance of one step, not of the sum. No step is above 2^-100. `system::Soundness` works out the terms
  of every system, a system above the target can't be made, and `stated` refuses such sizes before it makes anything (`tests/limits.rs`).
- That takes something: the classes end at 29, and without work a class can have only as many shards as its bus allows: 64 up to class 23, 20 for classes 24 and 25, 4 for 26 and 27, 2 for 28, 1 for 29. More of them
  need [work](#work-before-the-common-numbers). Two independent sets of random numbers for the bus would do as well, and make the error itself smaller, for about twice the bus's work.
- **One proof**, all terms added up: 2^-99 for small classes, 2^-98.2 for class 29.
- **A run of 16 shards** takes 31 proofs: 16 of shards, 14 folds in layers of two, and the last one. The errors of all of them together are about 2^-93.5. The worst step stays 2^-100, so folding doesn't
  make a forger's tries better.
- **A run of 512 shards** takes 1,023 proofs. All their errors together are about 2^-88.4. This sum is written down here and isn't held to a target: for 2^-100 every term would need about 12 bits more, which
  a field of 128 bits doesn't have.
- **A batch** adds the errors of all proofs that it takes, and of two folds or fewer for each entry of the list.
- More queries hardly help beyond that. The field is the limit.
- What is not proved: that the argument stays sound when the hash inside of a circuit is a real one and not a random oracle. All recursion of this kind assumes it.
- For **chains** (families, below) there is no bound for the sum: each proof in a chain adds its own error. The known proofs that a prover *has* all the proofs below work for a fixed depth only. No attack is
  known that gets easier with the depth, and all systems with chains of any length assume this too.

## Whose circuit it is

A proof only says something by the circuit that it is of. Anybody can make a circuit that accepts everything, with a root and proofs of its own. **So whoever checks a fold has the root, or the family's name,
from a list that they made or that comes with their program, and never from the proof or from whoever sent it.** The code holds to that: `folded::verify` takes what is said and the proof, and no root. A proof
has the number of its size, and the checker finds the circuit of that size in `folded.pins`, which is part of its program. A proof by another circuit is refused, also one with tables of the same sizes
(`tests/folded.rs`). The list is made from the source by `cargo run --release --example folded`, and a test compares it with the source.

## Many shards

One fold of all shards grows with their number, and so does the memory for it. So a fold can check a **part** of the shards (`fold::part`), another can join parts to a larger one (`fold::join`), and a
last one puts everything together (`fold::whole`). No fold takes more than two proofs, so each has about as many words as two shards of 2^23, however long the run is.

- A part says: what the proof is about, the digest of the roots of all shards, the random numbers that all shards share, the place of its first shard, the roots of its shards, and the product of their
  ratios. It takes the first four for granted.
- The whole makes these itself, from the statement, all roots and the work, gives each part its place, and checks that the product over all parts and the boundary comes out even. So no part can be of another
  proof, stand in another's place, or count twice.
- Where a part begins is a number that it says, not a part of its circuit. So all parts of the same number of shards have one root, whatever number the run has in all.
- A join says what one part with all of its shards would say. It gives each of its parts the same common numbers, and a place next to the one before.

## Proofs that take proofs of their own kind

A run that has another run's proof in it, which has a third one's in it, can go on forever, and no circuit can have its own root in it. So circuits come in **families** (`src/family.rs`): all members have
tables of the same sizes, and all say first which family they are of, as the root of a tree over the members' roots. A member that takes a proof checks that the proof's circuit is in this tree, and that
the proof says the same family. Which member it was, only the prover knows.

A last fold, which hides, checks one proof of the family, with the family as a constant. So a checker pins the root of that last fold alone, and what it sees doesn't depend on which member made the proof or
on how many are below it.

## Many proofs in one

Whoever takes in many runs at once, of other people, too, can hold all of them by one proof (`src/batch.rs`). It takes folded proofs as they are sent. These hide, so whoever makes a batch learns nothing from
them and needs no secret.

- The members of a family each take one folded proof, of one kind and one form, by one of the circuits in the list. Another member takes two proofs of the family.
- **What it says is one digest of the list**: 32 bytes, however long the list is. An entry's digest is BLAKE3 over 16 bytes that say which kind it is and then what it says; two digests are joined by
  BLAKE3 over 16 other bytes and both. Every digest begins with its kind, so none can be read as another. The checker makes the digest from the list itself.
- So there is one circuit, one size and one time of a check for lists of any length. Only the hashing of the list grows.
- The check of a proof that hides is written once, for its bytes and for the rows of a fold (`src/around.rs`).

## Long runs

**A run has one bus, however long it is.** Its shards are all committed to, then the numbers that they have in common are drawn, then each is proved. The prover needs memory for one shard at a time, since it
makes the rows of each one again. So a run with many shards has no states in between, no borders at which somebody could cheat, and the same statement as a short one.

- **How long.** The time has room for 2^29 steps, counted by the rows that the tables have room for. The list of sizes ends at 512 shards of 2^23 words.
- **The bus is the only step that gets worse with the number of shards.** From somewhat more than 64 shards of class 23 on, it needs work.

### Work before the common numbers

- The prover looks for a nonce of 8 bytes after which the next draw begins with so many zero bits (upstream's `grind`). The checker, or the fold, reads it and looks at the bits.
- **It comes after everything that these numbers depend on:** what the proof is about and the commitments of all shards. The numbers are drawn after it. So each try at other numbers takes the work again.
- **How much** follows from the size alone (`Soundness::with_work`): as many bits as the bus has less than 100, and one or two more, at most 8. It is part of what the proof is of. A size for which 8 aren't enough is
  refused, and so is any other step below 100.
- **What it is worth.** The step's error stays what it is, for example 2^-98.4 for 88 million steps. A forger's try wins with that chance and takes 2^N hashes instead of one. We write this as "2^-100 a try,
  of it N bits by work".
- An unfolded proof of so many shards has its work after the proofs of the shards. It is 8 bytes and so shorter than any of them, and not counted as one (`Shards::count`).

Tests (`tests/fold.rs`), over a proof's bytes and over the rows of a fold: too little work, that of another proof, that of the same commitments under another statement, none, and work that was done before the last shard was committed to. In each the rest of the proof
fits to that work, so that nothing but the look at it refuses them.

### Pieces, if one bus isn't enough

Not built, and nothing needs them today. A run beyond 2^29 steps would come in parts between states of the machine: each part says the state before and after it, a join takes two where these are equal, and the last fold
wants the beginning and the end and says the run's name alone. The states would be hashed with BLAKE3 and have a salt for each border.

**Slices of a job** ([WASM_NATIVE_JOBS.md](WASM_NATIVE_JOBS.md)) are something else: a job really stops there, and others go on from its states, by their names. They could be joined by the same rule. What differs is what
is said:

- the state before the first slice and after the last one, or how the job ended
- a digest of what all slices have in common: program, rules, arguments, environment, grants, limits and place
- a digest of the list of what each was given and gave: `quantumFuel` with the input that arrived, both outputs, and fuel

Whoever checks a whole job wants no state before it and an end after it. Otherwise it is a stretch from a state that anybody can have invented. For a public job a batch does nearly the same today: the checker makes the
names of all slices (`slices::follow`), and one proof holds for the list. It only lacks slices as a kind of entry.

## Modules that all know, by their roots

A run with the system has several modules: the system, the program that it begins with, and those that this one starts or loads. Their lines and first cells are far too many for a statement, and to commit to them
takes a checker longer than its whole check. So each module has a **root** (`src/known.rs`): the commitment to two tables that are pinned, one with its lines, one with what its cells have at first and how far its
memory and its tables go.

- **A root is of the module alone.** Where a run has the module, as its first or its fifth, is a constant of the two chips there. They add the number of the place to lines, cells and entries of tables. So whoever
  has a module's root once has it for every run.
- **A run takes the lines that it reads, and all cells.** A line that isn't read costs a row's bit. The rows with cells form a chain whose ends the verifier has, so nobody can keep a cell back, which would be zero then,
  or let a memory end somewhere else.
- What a module leaves empty says nothing: a line there is one that no row can read, and a row of cells leads from 0 to 0, which is no part of the chain. A place that is left empty has nothing else.
- Tables of modules come in few sizes, since the size is a part of what a proof is of. The commitments of several modules lie beside each other in one opening.
- **A root takes as long as its module is large, not as its tables.** Where a module leaves much of them empty, its rows stand in groups with the same gap before each (`Module::row`). The codeword then has each row of a
  shorter one 2^gap times, one after the other, so a device encodes and hashes the shorter one, and joins each hash with itself for the rest of the tree. The gap follows from the sizes alone, so a module has one root.

**A run's modules have one proof of their own.** With their tables in every shard, a run of a hundred shards with CPython would pay for its three million lines a hundred times. So the shards have none
(`system::Pair`): they read lines from the bus, and one more proof of the run, after all of theirs, has the tables of all modules on that bus. The first cells are there as well.

- **It says how often each line was read**, and it is committed to before the bus has its random numbers, like every shard. These are drawn from the commitments of all proofs, and after the work. So nobody can choose a
  count, or what a shard did, once they are known. The products of all shards, of the modules' proof and of the boundary have to come out even.
- **There is exactly one, and the circuit says which.** The shards' chips have no place to give a line or a cell, and `Pair::new` refuses pinned tables among them. The modules' proof is of another system and has a circuit of
  its own in the fold. What all proofs are about has the forms of both, the number of shards, the boundary and the roots of the modules.
- **The bus counts the tuples of both** (`Soundness::by`), with room for every line of every module, and the work is done once for the run.

**A fold has the roots as numbers that the modules' part says.** So one circuit serves for all modules of a size, and the last fold shows which ones they are, by a list (`src/listed.rs`):

- An entry is 16 bytes with its kind, the size of its tables and the rate, then the root, which binds the whole module, its hash included. **The digest of the list is BLAKE3 over the entries of all places in their order.**
  The size and rate are constants of the circuit, so no root of another form is taken.
- The same roots go into what the shards are about, and to the check of the modules' proof.
- **Whoever checks makes the list himself, and never has it from the proof.** With a wrong one anything can be proved, since anybody can commit to lines that no module has. It has just the modules that the run is said to
  have, each in its place, and says of every other place that nothing is in it.

**What the prover chooses, the system has to stand.** A proof can be made of a run with any modules in any places, and whoever checks sees which. None of these gives a run that the reference doesn't have:

- A module that a run needs is left out: the system refuses the run. The program gets no error for it, since the reference would have gone on.
- A module is there twice: the system refuses the run that looks it up. A library may be there in both of its forms, once each, and the system takes the one for the program that loads it.
- The modules stand in another order: a program can't read the number of a module, so nothing that shows depends on it. `a_run_is_the_same_wherever_its_modules_are` (`tests/folded.rs`) turns the places around, leaves some
  empty between them, and leaves out each module in turn.

A size shows how many places it has, and those that there are have one. That doesn't matter for an open run. One that hides its modules may only be told by a way that shows no number of them (below).

Tests (`tests/known.rs`), over the proofs and over the rows of a fold: modules in each other's places or another one; counts that don't fit to what was read; a commitment, or everything after it, that is another
run's; no modules' proof, a second one in a shard's place, a shard in its place; a shard with a table that gives lines, whose proofs hold by their own system; and a part of another run of the same modules. Rows
that a module leaves empty give nothing, switched on or off, and a line of them can't be read.

With the real machine and the smallest size (`a_run_is_folded_with_its_own_modules_alone` in `src/folded.rs`), two runs of the same two modules: each proof, each commitment and all but each commitment of the other run; the
modules' proof in a shard's place; the roots of another run, of two places turned around, and of nothing for a module that was started; and proofs that hold by themselves, whose modules say a line less or a line more.

Proofs that aren't folded go by the same roots, which are open there: `src/modules.rs` has what a check knows besides, the *outline*. That is how the run begins, how many modules there are, and the size of each one's tables. The spaces that go by a module's place alone are the same for all programs, and those whose ends only a module knows are under its root.

**Runs with the system** are a third kind of folded proof (`What::Process` in `src/folded.rs`). One says the run's name and the digest of the list of its modules. The system's root is a constant of the circuit.

- **The device makes the list**, and nobody hands it a digest. The certificate names the modules. The device has the root of each from the module itself (`chronolog_zk_root` with 4, for the rate and the tables of
  folded proofs) or from the list that it trusts for large ones (`moduleRoots`), and the checker hashes the list from just these roots (`folded::list`). So a proof that relied on any other module has another digest. A root for
  a proof that isn't folded has another first byte and is refused.
- **Tables of a module come in three sizes**, and a module takes the smallest that it fits, so it has one root:

  | | Lines | Cells that aren't zero | For |
  | --- | --- | --- | --- |
  | small | 344,000 | 118,000 | programs of up to 1 MB; Node.js has just room |
  | large | 1,376,000 | 237,000 | the shell with all of its commands (986,000 and 53,000) |
  | huge | 5,505,000 | 475,000 | CPython (3,070,000 and 468,000) |

- **What a device makes itself**: roots of modules up to 1,000,000 bytes (`WASM_NATIVE_MAX_MODULE_BYTES`) that fit a small place. The metered checker takes 0.1 million units of fuel and 0.1 s for 2 to 18 KB, 1.1 million and 0.6 s
  for 114 KB, and 9.6 million and 5.3 s for 837 KB, which fill the tables (Node 24, one run each, 96 MiB at most). The roots of Node.js, the shell and CPython have to come from the list with the image.
- **There are three sets of places** (`SETS`): four small ones; two large and six small ones; and one huge, two large and 13 small ones. A run has the first set with room for its modules. Each module goes to the first place of
  its own size that is free, in the order of the certificate: the program, then libraries, then other programs. So whoever checks finds the same places. A place that is left has the root of an empty module, which is a constant
  (`own.roots`). A run with more modules is refused, and the message says which places there are.
- **More places are one more set**, that is one more circuit for the modules' proof and nine for the last fold. A library has to be in one of the first 31 places, and the order takes care of that.
- **Sizes:** two shards of 2^23 words, or 1 to 256 shards of 2^25, for each set (some 200 million steps of a program such as Python; `print(1+1)` has 88 million and takes 128). In the first fold a shard's check costs as much as a shard of 2^24 words, whatever its class, so a few large shards cost less than many small
  ones. Each table lies at a place of its own size, so tables that fit by the sum of their words can still take twice the room: a test asks the layout itself.
- **What shows** is the size, and with it which set a run has: that it has CPython in it, for one. An open run names its modules anyway. A run that hides them has to be told by a way that always takes the same set.

## A proof inside of a run

`given` (`chronolog_proc.zk_verify`) lets a run use what another proof says. **The fold's half** is the family above: a member for a run that took no proof, one for a run that took one, and so on up to a
few. **The run's half isn't built:** for each call that is answered with 0, the machine pushes one tuple to the bus that nothing in it pulls: a tag, the four words of `image`, and the eight words of
the journal (the other run's name, then its program's commitment). The rest is as in the statement of today: `given` names the image and the SHA-256 of the journal.

- The run's boundary then has these tuples on the other side. The fold has their words as numbers that the prover says, takes a proof of the family that says the journal, and holds the image against the family.
  So `image` is the family's name, which a checker of the last fold knows through its root.
- A proof with a tuple left over isn't a proof for `stated::verify`, whose boundary has none. It only counts in a fold.
- How many proofs a run took shows in the member, so not in the last fold.

## What comes next

1. `given`, once the machine has the tuple.
2. Places for runs of more than 16 modules: numpy alone has about 20 libraries.
