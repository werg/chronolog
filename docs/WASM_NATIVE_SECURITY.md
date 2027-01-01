# Wasm-native proofs: the argument, its error, what is open

A review of `proofs/wasm-native` as of main `ab86c0fb2` (format 2), its floats as of `b0af4dbfa`, and runs with the system (`system.wasm`) as of `405361bc6`. How it works is in [WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md).

**Claim.** If `stated::verify` (or `verify_hidden` with `verify_translation`) accepts, then the program has a run, by the reference's rules, whose name is the one shown, and such a run can be
extracted from the prover. A proof with a secret shows only the statement, its size class and its number of shards. With the system, it also shows that the system ran and which modules the run may start (see Open).

**Assumptions.**
1. BLAKE3's compression is a random function. The hash trees are upstream's BLAKE3. The transcript (`drawn.rs`) chains single compressions, with flag bits 16 to 18, which BLAKE3 never
   sets, for what is said, what is drawn and further draws. The length of the last block is in the compression, so no two transcripts give the same chain.
2. Proximity gaps hold in the unique-decoding regime. These are proved: BCIKS20 for lines, Diamond–Gruen 2025 (eprint 2024/1351) for interleaved and tensor combinations, and DP24 (eprint 2024/504)
   for FRI-Binius. No list-decoding conjecture is used.
3. Upstream Binius64 `bd4114b` is sound, and its hiding parts hide: the m4 reduction, ring switching, `prodcheck`, BaseFold with its pad, and Iron Spartan's wrapper.
4. `lower/`, `seal.wasm` and `translate.wasm` match the reference. This is tested, not proved.

## Soundness

| Step | Code | Why it holds |
| --- | --- | --- |
| The statement is bound before any challenge: shown words, boundary, hiding flag, chips and sizes, the pinned root of each module, number of shards. Several shards draw from all roots. | `system.rs` `about`, `shared`; `observe_words` first | Every item is hashed with a length. Rate and queries are fixed by the verifier. |
| The proof bytes are canonical. | `finalize`; the root is the first 32 bytes | `tests/attacks.rs` `every_byte_of_a_proof_counts`; `cheats.rs` `shards_belong_together` |
| The commitment opens to tables. | `wide.rs` `verify` | Merkle binding and proximity. The lane weights are drawn after the lane values. |
| Claims on bits become one point. | `opening.rs` | Sumchecks and ring switching. A table's weight is cut at its true length. |
| Every row satisfies its chip. | `arith.rs` | m4 (A3) |
| Tagged tuples balance, as multisets, over all shards and the boundary. | `bus.rs` `verify`, `balanced` | The product of `β + on·tag·γ0 + Σγj·wj` over GF(2^128): products, because sums would count mod 2. This needs selectors that are bits (`every_selector_is_a_bit`, and `the_check_of_selectors_sees_one_that_is_free` shows the check isn't empty) and one length per tag (`every_tag_has_one_length`). |
| A float row says the reference's bits. | `float.rs` `sum`, `product` | Each word that the prover finds is fixed by a constraint: the shifts by "nothing lost" and "first bit at 62, or the exponent is 0"; a quotient by `q·y = x·2^64 + r` with `r < y`; a root by `q² = x·2^64 + r` with `r < 2q`; the exponent, rounding, specials and sign by single bits. A NaN is always the canonical one, and the width comes from the line's constant. "The exponent is not below 0" is needed: without it, the sum of the two least subnormals can say infinity (`tests/float_attacks.rs`). A root's bound lets an exact root also be given as one more with a rest; that rounds the same, because an exact root has at most 27 significant bits. |
| The tuples are one run. | `machine.rs` | **Control:** one path from the start to the one `END`. A cycle would need the time to wrap, which takes 2^60 rows, and at most 2^52 are possible. **Memory:** `specs/lean/WasmNativeMemory.lean` (Lean 4, no `sorry`) proves that a balanced bus where each access reads an earlier time is a consistent history, and each cell is opened once by the rising chain. **Program and fuel:** the read counts and the fuel chain can't wrap (high word 0, no carry). |
| A program can't act as the system. | `machine.rs`, `lower/` `Role::Run` | A frame's word changes only by a line's constant (call, return), by a table entry's step (from the verifier's image), and by the system's own lines (`Go`, the landing). A step is below 2^24, and a frame that reaches bit 29 has no slot cells, so the place never carries into whose slots and memory. A program's addresses lie above 2^31 by its bound. The landing takes line, frame and time from what the machine's row wrote. Only a program's frame can be stopped. |
| The system takes nothing from the prover unchecked. | `seal/system`, `proofs/system/core` | The prover brings cells only in stdin, args and request, and an unlisted fact opens as zero. What the request holds goes into the question (`grants` has packages, modules by hash, limits, writes) or into `reads`, and file nodes are checked against their hashes. Fuel comes from the time word, which can't carry: less than 2^31. The verifier counts every chip that moves the state: fewer than 2^29 steps. All 16 fields are the reference's `state()`. |
| The name is computed from the run. | `seal/seal/src/lib.rs` | A4 |

**Hiding.** The simulator has the statement, the class and the shards. It replaces:
- each inner message: a ciphertext under a one-time key from the precommit oracle;
- each public claim: we checked every one, and each follows from the challenges and the sizes. With several shards, each ratio is blinded by 256 random bits (`blind`);
- the opened lane symbols: these are uniform by the pad of `q` rows, and the combined codeword `C = M + Σ w·L` is uniform by the full mask `M`.

**The step that needed a salt.** A Merkle opening carries the sibling leaf's hash. FRI opens `C` on that sibling's coset, so whoever can predict all rows can solve the pad, recompute
the sibling leaf, and confirm the guess. Name proofs were safe even before, because their rows always hold a 256-bit secret (the run's salt, or a hidden program's). `System` with `hiding` alone was not.
**Fixed in `ab86c0fb2`:** a random salt of 128 bits in each leaf, hashed and never combined (`wide.rs` `a_leaf_beside_an_opened_one_tells_nothing`), for about 4 KB per proof.

## Cells that nobody opened

A line `Rest` (`machine.rs`, chip "rest") says of cells A to L that no row of the whole run opened any of them. The system uses it for pages of a job's saved memory that a slice never touched: they keep their hash, and are neither
brought nor looked at.

1. **What opens a cell.** Every access takes a tuple `MEM(cell, value, time)` away and puts one back, so each cell that is used has a first tuple. Three chips push one: `cells`, with a link of the first `CHAIN`; `grown cells`, with a link
   of the second one, for a page that a `Grow` line added; and `inherited`, for a region that a `Bear` line began. No others do.
2. **Links only rise.** A row of the first two chips pulls the number `before`, pushes `cell`, and holds `before < cell` over 64 bits. A `Rest` row pulls `before`, pushes L, and holds `before < A` and `A <= L`. So it is a rising link too.
3. **How many cross a place.** The bus is balanced, so for each number c the links from below c to c or above are as many as the verifier's beginnings below c less its ends below c. A space from s to e, exclusive, begins at `s - 1` and
   ends at `e`. The second word of a link says whether its number is a cell that is used, or only an end. The first chain ends with a 0 there and a `Rest` on it has a 1, so its last link is never a `Rest`. So for c in one space it is one link, and between two spaces none, if at least one number lies between the end of one space and the first cell of the next. `spaces()` has to hold that, and a test checks it.
4. **So there is no room.** A link that opens c crosses c. So does a `Rest` with A <= c <= L, since `before < A <= c`. Both can't be.
5. **Over a border.** A `Rest` that begins before its memory or ends after it would cross a place where no link does. An empty or reversed range would be a link that doesn't rise, and could make up for a second one: 2. forbids it. That
   a place has one memory and several users (threads, or a copy that was mapped as shared) changes nothing: the cell is the same, and is opened once.
6. **What the line doesn't say.** It speaks of one chain. The third word of a link says which, and every link keeps it. The pages that a module begins with are opened on the first chain only, since `memory.grow` adds only pages above them, and all
   others on the second one only. A `Rest` on the second chain over a module's first pages holds and says nothing about them. So whoever uses it splits the range there, by the module that it compiled itself. And it says nothing about a region that was born, whose cells `inherited` opens: slices have one
   process and none is born in them, and stages with more of them need another rule first.
7. **Cells of the image.** The verifier gives the first value of each cell of a module's data. Its tuple has to be taken, so each is opened, and no `Rest` can cover one. So a page with data can't be called untouched in the first slice of a job, where that would say that it's empty. The system doesn't rely on
   this: in a first slice it asks for every page from the first to the last one with data (`sites::DATA`).

## Error in bits

These are upper bounds as powers of two, from the code's own sizes:
- queries: `((1+ρ)/2)^q`, per opening, and there are two;
- code: `8n/|F|`, lanes and folds, for code length `n`;
- bus: `2N/|F|`, for `N` tuples over all shards. One half is the identity test. The other half is a fingerprint of 0, which would leave `ratio` free.

Everything else is below 2^-115. A forger gets the worst step per hash tried. The rate is 1/2. Before `ab86c0fb2`, `q` was 232 and every size below was accepted:

| Size | queries | code | bus | worst step | one proof |
| --- | --- | --- | --- | --- | --- |
| class 22, 1 shard (`private-balance`) | −96.3 | −107.0 | −107.7 | −96.3 | −95.3 |
| class 25, 1 shard | −96.3 | −104.0 | −104.7 | −96.3 | −95.3 |
| class 26, 20 shards (a translation) | −96.3 | −103.0 | −99.4 | −96.3 | −95.2 |
| class 30, 1 shard | −96.3 | −99.0 | −99.7 | −96.3 | −95.1 |
| class 30, 20 shards | −96.3 | −99.0 | −95.4 | −95.4 | −94.3 |
| class 30, 65,536 shards (accepted) | −96.3 | −99.0 | −83.7 | −83.7 | −83.7 |
| `Sizes::Each`, 2^30 rows per chip, 65,536 shards (accepted) | −96.3 | −87.0 | −73.5 | −73.5 | −73.5 |

**From 96 to 100 bits.** The target is 2^-100 for the worst step, which is what a forger's hash tries win. The sum over one proof is reported and not held: holding it would take about 103-bit queries.
1. **241 queries** in place of 232, from our own `SECURITY_BITS = 100`. This adds 9 queries per opening, about 2% to the proof.
2. **Cap the sizes.** Classes stop at 29: class 30's code term is 2^-99. Every `System` computes its terms and refuses to exist above 2^-100 a step, and `stated` refuses such sizes before
   building anything. This allows 64 shards up to class 23, 20 for classes 24 and 25, 4 for 26 and 27, 2 for 28 and 1 for 29. Before this, a forger could pay once for huge tables (accepted
   down to 2^-73.5) and then try cheap hashes.
3. **For more shards in a fold:** work before β, γ are drawn, at most 8 bits, after the commitments of all shards ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md#work-before-the-common-numbers)). The bus's error stays above 2^-100 there, and a
   try costs more hashes for it. `Soundness` keeps both numbers, and no other step has work. Two independent sets of β, γ would square the term instead, for about twice the bus's share of proving.

Items 1 and 2 are in `ab86c0fb2`: every step is now at 2^-100 or less (queries 2^-100.03), and one proof sums to 2^-99 to 2^-98.2. `tests/limits.rs` checks every class with up to 65,536 shards, and the refusals. A fold of folds adds no worse step. WASM_NATIVE_FOLDING.md agrees, now with the zero-fingerprint half of the bus term.

## Open

- With the system, a proof with a secret shows the set of modules that the run may start, because the verifier builds its facts from them, and that the system ran at all. Hidden sets of programs (stage 6 of WASM_NATIVE_PROCESSES.md) would close this.
- Hidden sets of programs (stage 6) must keep two things that hold today only because processes are known programs. A space whose cells come by file (a hidden program's lines and image) has no
  end on its chain, so that chain could run on into a region born later and open its cells as zero: such spaces need an end, or must lie above every region that can be born. And hidden lines must
  not hold the system's own classes (`Bear`, `Go`, `Settle`): with a system, a hidden `Bear` could begin a region as any other one was.
- `seal/build.sh --check`, which says that `system.wasm`, `slices.wasm`, `seal.wasm` and `translate.wasm` are what their sources give, runs on pushes to main (`wasm-native-proofs.yml`), and the checker is built again and compared there too (`process-proof.yml`). What tries to cheat the prover's own circuits (`proofs/wasm-native/tests`) runs once a week and by hand, not on every push (`adversarial-proofs.yml`).
- The lowering, `seal.wasm` and `translate.wasm` are tested, not proved. So are the chips against their instructions: the next machine check is an exporter of constraint systems and a bit-vector
  proof per chip.
- Upstream's wrapper and m4 have no published proof that we know of.
- The `8n/|F|` constant is our reading of the papers. It needs checking against their exact statements.
- `grown cells` ends its chain on the end cell with nothing in the "used" word. It is safe only because a grown cell needs a `grow` of its page, which the lowering never does beyond the maximum.
- Pinned columns aren't used by name proofs, only by folds, whose check is fixed by the verifier. Their root is bound in `about`.
- BLAKE3 has 7 rounds, against SHA-256's 64. Using its compression with our own flags is beyond what BLAKE3's designers claim.
- **32 bits.** The checker, `system.wasm` and `translate.wasm` run as wasm32, and the tests run on 64 bits. What guards against numbers that are cut off or wrap is below, under Closed. What `<<` loses in the high bits is seen by none of it. No test runs the checker's own arithmetic at its limits as wasm32.

## Closed

These were in 0.9.0 and earlier, as far as those had the code, and in anything built from main before `da8c483a1`. Proofs from there are not to be trusted.

- **The lowering lost a value** that a program puts in two places (`trim`). The checker makes its lines by the same lowering, so it took proofs of what the program doesn't compute. This could concern any program. Fixed in `da8c483a1`, with tests of the passes (`lower/src/passes.rs`).
- **`wasi_ext.map_shared` from 4 GiB on** showed the start of the file, where the reference has zeros. Every number of 64 bits that becomes a size goes through `fit` now, which ends a run without a proof. `tools/check-proof-casts.ts` finds a cast that doesn't, and the workflow runs it. The checker
  and the trusted modules are built with checks for overflow, so a sum that wraps ends them.
- **The guards on sizes** passed what 64 bits refuse, with a bus term of 2^-95 or worse where we claim 2^-100. Tuples over all shards are counted in 64 bits, and `has_places` refuses a shard whose places don't fit into 32. We found no false proof from it.
- **`size * n` in `live`** is a checked product. We found no program for which it would have wrapped.
- **The environment:** a variable given twice counted once for the statement and once for the program. No list of a request may name anything twice. And `PWD` given or left out had one name for two runs; now nothing makes a `PWD` that wasn't given, and `proc_getcwd` says where a process is.

Found by the same review in the next build, where runs read the log, and closed there (`e55de6de7`) before any of it came to main: the prover could give the fields of an answer in an order that the runtime doesn't show, and could give sealed content as it is stored, which the runtime opens or refuses; and the
checker didn't look at whether a run was asked for with the log as files.

- **Slices: the prover chose what `/tmp`'s root doesn't say.** To go on from a state the prover brings `/tmp`, which is held against its root. But what it brought had more fields than the root: the mode of a file that nobody gave one, and which inode comes next where `/tmp` is empty. A program can see both by `stat`, so a slice had a
  proof with values that no run has. What is brought has only the fields of the root now (`TmpNodeKind`), and an empty `/tmp` begins at its first inode, as in the runtime (`nothing_of_tmp_is_the_provers_to_choose`). Proofs of slices from a checker before this are not to be trusted. Proofs of whole runs begin from no state.
- **Slices: a job's first slice could tell of its own input.** A job's digest didn't have its input, and `followJobSlices` and `followJobSliceChain` took what was told of the first slice for it. So a proof of the job with other input passed for this one. The digest has the input's hash now (`chronolog-wasm-job/v2`), which the first slice makes from the input that it sees, so no proof of another job shows it. Input that arrives later is refused unless the follower knows of it (`SliceInput`).

## What has been read

For false proofs, line by line, with two questions: does the run depend on something that the statement doesn't say, and does the statement say something that nobody checked? Read as of `8a9671df4` to `da8c483a1`, each part once: what changed in a part after it was read hasn't been.
Since then, at the end of December 2026, only this was read, for what a prover brings and nobody checks: how a state is saved and restored (`host.rs`, `state_format.rs`, `slices.rs` of the core, `seal/system/src/slices.rs`), `slice_chain.rs`, and what a device makes of slices (`job-slices.ts`). It found the two about slices under Closed.

- **Read whole:** in `proofs/system/core/src` all but the files below; `seal/seal`, `seal/system`, `seal/runtime`, `seal/translate`, `seal/sha2`; `system/compiler/src/exec.rs` but for some conversions of floats; `frontend.rs` but for its table of SIMD opcodes; `run-statement`;
  the checker's `lib.rs` and `wire.rs`; `sizes.rs`, `drawn.rs`; `lower/`'s passes (`follow`, `live`, `trim`), `slots.rs`, `vector.rs` and `float.rs`; the folded form of proofs, as of `40d5e421e` of the next build.
- **Read in part:** `lower/src/lib.rs` (imports, roles, bounds of memory, how a module's tables and data are laid out). For 32 bits: the arithmetic on sizes in `lower/`; `system.rs`, `bus.rs`, `opening.rs`, `stated.rs` and `wide.rs` where they compute sizes and places, and upstream's `layout_round`, FRI verifier and Merkle
  trees.
- **Nobody has read:** `reference.rs`, `dylink.rs` and `request.rs` of the core (the reference and the native side only: a mistake there makes a test blind, not a proof false); `simd.rs`, `softfloat.rs`,
  `ir.rs` and `abi.rs` of the compiler; upstream's ring switching and m4 for 32 bits.

`private-balance` and `private-notes` import only `args_get`, `args_sizes_get`, `fd_read`, `fd_write` and `proc_exit`, and are proved without the system. The environment, time, answers and maps of files can't reach
them. The lost value and the guards on sizes could.
