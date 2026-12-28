# Proofs of WebAssembly as WebAssembly

Status: this is Chronolog's proof system for processes, and every device takes its proofs ([WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md)): form `wasm-native/v1`. The prover (`proofs/wasm-native`) is a program for the command line, and a session has it for its private steps. **The construction is ours, and
nobody outside has reviewed it yet.** It is published and in use so that it can be reviewed: [For reviewers](#for-reviewers) says what we claim, on what it rests, and where to look. How several proofs become one: [WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md).

The usual way to prove such a run is an interpreter, or a translated program, on a proved RISC-V machine. Every WebAssembly instruction then costs many instructions of that machine. Here the instructions of WebAssembly are what is proved. The proof uses hashes and binary fields only, so a quantum computer doesn't break it.

## What a proof says

For a program and a name ([RUN_STATEMENT.md](RUN_STATEMENT.md)): the program has a run with this name. Arguments, input, both outputs, exit code, fuel and limits are bound to the name and stay hidden, until somebody has single fields opened to them. The rules are those of the reference (`proofs/system/core`, `proofs/system/compiler`), fuel and depth of calls included. `stated.rs` proves and verifies.

The program is either given in the open, or it is hidden as well. A hidden program is known by a **commitment**: the SHA-256 of a salt, its module's hash, and the BLAKE3 of its *file*, which is what the module is lowered to. There are two proofs then:

- **The run.** Some program with this commitment has a run with this name. Its verifier has nothing of the program and does less work than for one that it knows.
- **The translation**, once for each program. Whoever made the commitment had a module that the rules take in, and lowered it with our code. This is a run of the compiler and of the lowering themselves, as WebAssembly in the same machine (`seal/translate`).

With both, a name is about a real module, though nobody but the prover knows which. Whoever sees two runs with one commitment knows that they are of the same program; another salt needs another translation.

`lower::lower` alone gives a proof of less, for tests and measurements: there are arguments and an input with which the program shows this output, exit code and fuel. Nothing ties them down, and the list of arguments may be one that no caller can give.

A run may also trap, run out of fuel, or have too many calls in each other. Its name then says which of these it was and all that it had cost (its limit, if the fuel ran out in an instruction or a call), and has no output, as by the reference. How much of the fuel was for instructions only an exit says.

**Runs with files** have proofs ([WASM_NATIVE_PROCESSES.md](WASM_NATIVE_PROCESSES.md)), which a device checks by the roots of the modules that the run knew. The certificate names these modules (`modules`). A proof that isn't folded has at most 2 MiB, which is one shard. Longer runs go into one folded proof ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md)), with up to 16 modules: programs that start others, and libraries.

What has no proof yet is refused, and never proved differently: `table.set` in a program that runs beside the system, programs of more than 16.7 million lines (of ours only clang and llvm, with 22.6 and 19.4 million), and, without the system, every call but `args_sizes_get`, `args_get`, `fd_read` from standard input, `fd_write` to the two outputs, `proc_exit`, `fd_fdstat_get`, `fd_close` of the standard files, and those with which a C program begins: `environ_sizes_get` and `environ_get`
(unless a variable's name has a character from U+E000 on, which the runtime may sort otherwise than the statement), `fd_prestat_get`, `fd_prestat_dir_name`, `path_filestat_get` of the root, and `wasi_ext.proc_ids`, `proc_getcwd` and `proc_chdir` to the root. Some rare uses of those calls are refused too: more than 16 buffers, buffers that lie over the list that names them or outside of the memory, more output than is kept, a call of the system from the deepest frame that the rules allow, and calls that get too deep through a table which also has calls of the system.

## Checking one

`packages/materializer/assets/wasm-native-checker.wasm` is the checker: WebAssembly without imports, metered, pinned by its hash and by that of its sources. `node tools/build-wasm-native.ts` is the one command after a change: it builds the modules inside of proofs, the checker, its pins and the example proofs, and runs their tests. `verifyWasiProcessProof`, `adoptWasiProcessProof` and a derivation table use it
it. A Worker gives it to `installProcessProofVerifier(module)`, from `@chronolog/peer-session/wasm-native-checker-metered.wasm`.

- **A known program** (`engine: 'program'`). The run has to open `program`. The device reads the module by that hash, and the checker makes the module's root itself (see below). So a proof answers a derivation for a device that was told nothing, as long as the module that was proved is there: for a program that
  the runtime lowers first (threads, exceptions), it is not in the program's package, and whoever proved it has to publish it.
- **A hidden program** (`engine: 'hidden-program'`). `image` is its commitment. The proof of the run doesn't show that the commitment is of a real module, nor that this is the module that the run names: a prover could commit to other code beside the name of a known program. The translation shows that. No
  certificate carries one yet, because it has 18 to 26 MB. So such a proof is refused (`WASI_PROCESS_PROGRAM_UNTRUSTED`) unless the device names the commitment in `hiddenPrograms`, having checked its translation (`stated::verify_translation`).
- **Folded, both of these have one proof whatever number of shards they take** ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md)), and it is smaller than one that isn't folded. A certificate looks the same. Inside, a known program is a hidden one with a salt that everybody has, and the checker
  makes its commitment from the module. That is no way around `hiddenPrograms`: as a hidden program's image, this commitment is as unknown to a device as any other. A folded translation has one proof, too, and `chronolog_zk_verify_translation` checks it; certificates don't have it yet.
- **Nothing in a proof or its certificate chooses what is trusted.** The closing module, the chips, the classes of sizes, the rate and the number of queries are in the checker, and so are the circuits of folded proofs (`folded.pins`). A proof says only how large its tables are.
- **What it hides**: we say why, and nobody else has checked that. Of a run with secrets a proof shows its class and its number of shards. A folded one shows one of a few sizes, which are such pairs in steps of two, so never more. The proofs inside of it don't hide, and never leave the prover.

The bytes of a proof are written and read in one place, `checker/src/wire.rs`. They begin with the profile's name, whose number goes up with whatever changes a proof, and with whether the system is a part of it. A proof of another version is refused.

**What a check takes.** The module has 2.3 MB, or 3.2 MB metered; a page loads it with the first such proof. The four fixtures, on one thread of a busy laptop: 1 to 1.5 s, about 440,000 of the 4,000,000 units of fuel that one check may use (`ZK_VERIFY_BUDGET`), and 80 MB of memory, at most 96. A Worker has
128 MB for everything: one check at a time fits, two don't.

Most of that memory is the circuit around a hiding proof, whose products are filled up to a power of two. A run with the system and one other module has 93,000 and each further module adds 660, so with 30 it is 113,000. The limit is 2^17 = 131,072 (`MOST_PRODUCTS`): the prover hands out no proof that needs more, and no device takes one. What binds first is the 2 MiB that a proof may have (`wire::hand_out`): each module's tables are opened by themselves, which takes 50 KB for a tiny module and about 130 KB for a large one. A run of `private-balance` that knows 10 tiny modules has 1.95 MB, and one with 30 would have 2.9. Both limits refuse with a reason that begins with "too large", and only a folded proof can say such a run. `tools/test-wasm-native-checker-memory.ts` checks every example proof within 96 MiB, and the build runs it.

**By what a check knows a module.** A module's lines and first cells are in two pinned tables, and a check has their **root** ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md), "Modules that all know"). The roots of our own modules (`seal.wasm`, `translate.wasm`, `system.wasm`, `slices.wasm`) are constants of the checker (`proofs/wasm-native/own.roots`, which `cargo run --example own_roots` writes and a test compares). That of any other module comes from one of two places:

- **The checker makes it** (`chronolog_zk_root`), from nothing but the module and what it runs beside. It takes lanes four at a time, so the commitment adds little to what the lowering takes. As WebAssembly: 12 MiB for a module of 121 KB, 44 to 68 for 380 KB, 71 for 641 KB, 130 for 1.02 MB. All devices give a checker 96 MiB, so ordinary programs fit up to about 640 KB. How much one takes hangs on its code. Modules of more than 1,000,000 bytes are refused before that (`MAX_MODULE_BYTES`), since none of them fits: a device that has no list with such a module's root refuses the proof as `WASI_PROCESS_MODULE_NOT_LISTED`. A device keeps the roots that it made (`moduleRoots`), and a check costs the same fuel whether it had one or not.
- **A list has it** (`parseModuleRoots`, the option `moduleRoots`), written by the checker's example `roots`, which is given each program's own file and lists it by the module that a proof names, its lowered one. This is for larger modules. Whoever writes the list is trusted like the checker: with a wrong root, any run could be said to be a module's.

What one device takes, every device takes: they all run the same checker with the same memory.

## In a session and in the OS

- **`app.privateStep` makes the proof of its own run** ([PRIVATE_STATE.md](PRIVATE_STATE.md#the-owners-side)). The prover is WebAssembly without imports too (`proofs/wasm-native/prover`, `node tools/build-wasm-native-prover.ts`), and is loaded with the first proof. Nobody has to trust it.
  Each proof has a worker of its own (`WasiRunLane.prove`), one after another, whose memory goes with it. On one thread, in Node and in Chromium: 7 to 8 s and 0.5 GB for a step of `private-balance`, 47 to 61 s and 2.9 GB for one of
  `private-notes` (`node tools/test-wasm-native-prover.ts`, on a busy ARM server). A phone has no 2.9 GB for a page. A longer run doesn't fit into the 4 GB of a WebAssembly module: `proven` is refused as `PRIVATE_STEP_TOO_LARGE` once the run was made, before anything is proved, and the log keeps the step without a proof.
- **`zk verify`** (`proofs/system/zk`) checks such a proof for a program in the OS, and no other kind. It asks with `chronolog_proc.zk_verify_module(proof, run, module)`, or with `zk_verify` and the commitment for a hidden program (`--trust`). Where the certificate names other `modules` or a `batchRef`, they go along ([Inside of a process](WASI_PROCESS_PROOFS.md#the-verifier)). A run that makes such a call has no proof itself yet.

- **Whether there will be a proof** is asked without making one: `checkWasmNative(asked)` runs what is asked and answers with the run's name, or throws what `proveWasmNative` would.

## Of any run, on a machine

`proofs/wasm-native/native` is the prover as a program of the machine, `chronolog-wasm-native-prover`. It takes what the session's prover doesn't: runs with files of the drive, libraries and started programs, and long ones. Its proofs are folded, so there is one of at most 2 MiB however long the run.

```sh
cd proofs/wasm-native/native && cargo build --release      # target/release/chronolog-wasm-native-prover
chronolog-wasm-native-prover check request.json            # one line of JSON, or why there is no proof
chronolog-wasm-native-prover prove request.json out        # the same line, out/proof.bin and out/modules/
```

`request.json` is the `input` of `runWasiProcessForProof`. From Node, `@chronolog/materializer/native-prover` does the rest:

```ts
const recorded = await runWasiProcessForProof({ cas, descriptor, inputs, context, partition })
const { proof, modules } = await proveWasmNativeWith(prover, recorded, cas, { workDir })   // or checkWasmNativeWith(prover, recorded, { workDir })
const certificate = await putWasiProcessProof(cas, { proof, modules, run: recorded })
```

A refusal is `WASM_NATIVE_NO_PROOF: <why>` or `WASM_NATIVE_TOO_LARGE: <why>`, anything else `WASM_NATIVE_PROVER_FAILED`. A folded proof has places for 16 modules at most. A device that checks one makes the roots of modules up to 1,000,000 bytes itself and needs a list (`moduleRoots`) for larger ones. `node --import tsx tools/test-wasm-native-native-prover.ts` builds it, proves two runs and checks them as a device does.

## Left before it is the default for private state

What programs with private state need and don't have yet:

1. **Translations of hidden programs in a certificate**, folded to the size of one proof. Until then a hidden program is taken only by who checked its translation elsewhere. Programs that all may know, with hidden runs, don't need it.
2. **Proofs inside of runs** (`given`). `private-history` checks another proof, and has no proof here. It needs folding, and a proof of a run that asks `zk_verify_module`.
3. **Runs with more than 16 modules** in a folded proof: one more set of places.
4. **A stable form.** Folding and started programs change the proof. Each change is a new version, and old proofs aren't taken after it. The list of circuits, too, is of one source, and changes with the chips, the classes and the modules inside.

## How it works

`lower/` turns the register code of `chronolog-wasm-compiler` into lines for a machine: copies and constants go away, a comparison becomes a part of its branch. A line names its three slots, its constants and the line that comes next, so jumps cost nothing.

`machine.rs` has a chip for each kind of line, beside the executor that fills its rows. A chip is a table of 64-bit words with constraints (`&`, addition by its carries, multiplication; shifts and exclusive or are free), proved with [Binius64](https://github.com/binius-zk/binius64). Upstream doesn't constrain what goes between chips, so `bus.rs` does:

- All tables are committed first. Then random numbers are drawn, every message becomes one number, and two products (of all that is sent, and of all that is taken) must be equal.
- **Memory.** Slots, globals, linear memory, input and output are cells of one memory. An access takes the cell's last value and time and puts new ones; a time must be earlier than the access. Each cell is opened and closed once: the cells of a space form a chain in rising order between ends that the verifier gives. This is also the check of bounds. Memory that was added knows since when it is there.
- **The name.** Where the program ends, a second module begins (`seal/`, built into `seal.wasm`), which makes the run's name, as WebAssembly in the same machine. It has a memory, a table and frames of its own, costs no fuel, and reads what the machine kept of the run. It checks that the arguments are a list as a caller gives it, and that the run stayed within its limits. Only the name is shown. The machine has one instruction more for it: a block of SHA-256.
- **A hidden program.** What the verifier would put on the bus for a program that it knows (lines, first values, where memory and tables end) three more chips put there, row by row, each together with the words of the file that it is. Those words are cells of the memory too, and the closing module reads and hashes all of them. Each cell has one first value, so the lines that ran are those that were hashed. Lines of the closing module come first and never depend on the program.
- **Hashes.** One step of SHA-256 is one instruction of the machine, and one step of BLAKE3 is another. Only the closing modules have them. For 64 bytes, a row of BLAKE3 has 370 words and one of SHA-256 has 988. A program's file is hashed with BLAKE3; names, leaves and commitments with SHA-256. The state tree and the log's entries are BLAKE3 too, so a proof can read them without another format.
- **Large programs in the open** (`lower/src/open.rs`, `src/used.rs`, `src/opened.rs`). A checker doesn't need all lines of a program, only those that the run read. A module is lowered to a file of whole chunks of 1,024 bytes: a head, lines, and cells of globals, memory and tables. Nothing in it says where the module stands in a run. A proof without a salt lists the chunks that it used, and for each chunk of lines which of them were read. Whoever has the file gives these chunks and the hashes beside them in BLAKE3's own tree, so the file's plain hash is enough to check them.
  - The list decides what is on the boundary, so it is bound before the first random number. It has one written form, and any other is refused.
  - A line that isn't listed isn't there. The cells of a chunk that isn't listed are cut out of the chain of cells, so a run that touches one has no proof, and nobody can call it zero.
  - Chunks that aren't what the hash names are missing. That is no verdict: with the content the answer may be another.
  - The checker has the hash of the system's file built in (`system.open`), and the caller gives those of the programs. A proof never brings the hash of its own program.
  - A device lowers a module of up to 1,000,000 bytes itself for its hash (`chronolog_zk_file_hash`; a library has two, for programs with exceptions and without). Pairs for larger ones come from a list that anybody can make again: `cargo run --release --example file_hash <module.wasm>..`.
  - No module has tables in such a proof: the lines and cells are on the boundary. The other way to check a run without lowering its modules is by their roots (above), which show neither.
  - This is for one proof of a small public command that isn't folded. Measured before modules had their own tables: `cp` has 1.3 MB of proof and 1.8 MB of chunks. A run of Python (88 million steps) uses 12.4 MB of chunks and doesn't fit one proof. Long runs, slices of jobs and hidden arguments go through a fold, which opens one root per module inside, so a device gets no chunks. Slices (`slices.rs`) take no listed programs.
- **The commitment** (`wide.rs`). All tables lie in one array with 16 numbers in each row. Each of these 16 lanes is encoded by itself, and a leaf of the hash tree holds one position of all lanes and of a mask, which is one more lane of random numbers. Upstream hides an array under a mask as long as the array, with two numbers to a leaf. That took 28 times the memory of the tables; this takes about 7 times, with a fifth of the hashing.
- **Opening** (`opening.rs`). Every chip ends in claims on its table. A sumcheck over the seven coordinates within a field element brings all of them together, and one over the whole array leaves a single point. Pinned columns lie in arrays of their own, one for each module that a run knows: what each has at that point is added up with random factors, so claims are switched from bits to field elements once, however many modules there are. There the prover says, hidden, what each lane has. Random weights then bring lanes and mask together into one polynomial that is as random as the mask, and upstream's BaseFold opens that in the open. Where it reads the codeword, the leaf of the tables is opened and brought together by the same weights.
- **Sizes** (`sizes.rs`). Tables just large enough would tell roughly how often each kind of instruction ran. So all tables of a proof with a secret grow together, by one list for known programs, one for hidden ones and one for translations, each fitted to measured runs. Only the class shows, which is how much is committed to for each shard as a power of two, and the number of shards. A program that does much more of one thing than the measured ones pays with a larger class or more shards. A public run of a known program has tables that just fit, because anybody can run it again and count. Tables and the array have a power of two of rows; where some tables are just too large for half the array, their chips get a second, smaller table instead of one twice as large.
- **Shards.** The array of a shard, with the random rows that hide what queries see, fills a power of two. A run too large for the prover's memory is spread over several proofs of the same kind. The bus connects them all, so any row can be in any shard. First all shards are committed to, then the numbers for the products are drawn from all of these commitments, and then each is proved by itself. A shard shows only how its own two products differ, and all of these together must come out even. Random numbers that each shard sends to the next hide that. In 7 shards `private-notes` takes 0.5 GB of memory instead of 1.4, but twice as long, and 1.1 MB for each shard.
- **What a prover holds.** Memory depends on the size of a shard and hardly on how many there are: 356 MB for one shard of 2^22 words and 391 MB for nine (`tests/memory.rs`). As WebAssembly on one thread, `private-notes` in one shard of at most 2^25 words takes 1.9 GiB, and `private-balance` 0.4 GiB. Three things keep it there.
  - A shard is committed to and dropped, and only its root and the seed of its random numbers stay. Its rows are made a second time when it is proved.
  - A run with more than about 4 million numbers of rows doesn't keep them (`Long` in `machine.rs`). It keeps how many rows each piece of 65,536 steps has, how the run ended, and up to 512 snapshots, each with only those blocks of cells that changed after it. The rows of a shard come from the pieces that have some for it, each from the nearest snapshot.
  - Within a shard each phase holds what it needs. The codewords go when their hash tree is made, and are encoded again for the opening. The tables' array is only there while it is encoded and opened, the columns only before the opening, and each phase has buffers of its own.
- **Hiding.** The prover hides each number that it says under a random one, the tables are masked, and a small proof (Iron Spartan, of Binius64) shows that the check would accept what is hidden. What
  follows from the program and from what is shown is computed outside of that proof, so it doesn't grow with the program.
- **Floating point** (`float.rs`, and `lower/src/float.rs`). Two chips: one for sums, which also compares, picks the lesser or the greater of two, and changes between `f32` and `f64`, and one for products, quotients and roots. A row takes any two numbers and gives the reference's bits: rounded to the nearest and to even, subnormal numbers, infinities and the canonical NaN included. The prover brings along how far a fraction is moved, a quotient, a root and the like, and constraints leave one choice for each. A comparison is a difference before it is rounded: whether there is none, and its sign. A branch that goes by it is the same row, which has the other place to go in its constant. Roundings and conversions are lines around these two: next to 2^52 a sum has no place for a fraction, and a sum can also cut it off instead of rounding it. Both tables are in every hiding proof, in room that its class has anyway. Upstream's circuits for `f64.add` and `f64.mul` (Binius64 at `bd4114b`) aren't used: they give wrong bits for some subnormal numbers and for some sums whose rounding hangs on the bits in the middle of what is cut off.
- **Lines of a known program** are a table that the verifier has the hash of, 42 in each row. It's committed to once for a program and a size of the tables, and a run has rows only for the lines that it reads.
- **Fuel** goes into the upper bits of the time that each line passes on to the next one, so it takes no table of its own.
- **Depth** is where a frame lies: one that is too deep lies outside of the space of slots.
- **Ends without an exit.** Most traps are branches like any other: the program compares what the trap depends on, and goes to a line that writes down how it ended. Two kinds have rows of their own, so that they cost nothing where they don't happen. An access beyond the memory has no cells and so no row of the usual kind; its own row shows that the last byte lies beyond the pages that there are. A call that is too deep has no frame; its row shows that. Both are only for lines that the lowering has marked, so that nobody can use them for our own copying loops or for calls of the system.
- **No fuel left.** A run can be stopped anywhere, and the closing module then takes it only if it had cost more than its limit by that point. Fuel only grows, so the rules had ended it there or before, and where exactly shows in nothing that the name says. As by the reference, a trap with no fuel left is an end of the fuel.
- **`table.set`.** An entry of a table says where a function begins and how far its frame is, which differs from table to table. So in a module that writes to tables a reference is the function's number plus one. Each table then has a second list with these, for `table.get`, and each one that is written to has a read-only list of what its entry for every function would be, from which `table.set` copies. Other modules keep the lines that they had. Beside the system such a module is refused, as its instances would have one table between them.
- **`memory.init`.** The bytes of such a segment lie behind the program's tables, and a global says how many it still has: none after `data.drop`.

- **Vectors** (`lower/src/vector.rs`) are two halves of 64 bits, each a value like any other, and there is no chip for them. Lanes are computed within a half, all at once for sums, comparisons, shifts and masks, and one by one for products, `swizzle` and floating point, which takes the same rows as single numbers. A store of 16 bytes does the upper half first, so that one beyond the memory writes nothing.
- **Large functions** (`lower/src/slots.rs`). A line names a slot with 12 bits. In a function with more values than that, values that live within one block share slots; all others keep one for themselves. A function that fits is lowered as if this weren't there.

## Checks

`cargo test --release` in `proofs/wasm-native`. Format with `cargo fmt -p chronolog-wasm-native -p chronolog-wasm-lower`: `--all` rewrites `rust/core` and `proofs/system` too. A proof takes 1 to 3 GB of memory, so the tests run one after the other. To make proofs, build with `--profile prover`: it links with optimisation across crates and saves a quarter of the time.

- `tests/long.rs`: the tables of a run that makes its rows again are those of a run that keeps them, for every shard, in any order and with few snapshots. `tests/process.rs` has the same for a run that forks.
- `tests/memory.rs`: nine shards take less than a quarter more memory than one.
- `tests/tables.rs`: `table.get` and `table.set` against the reference: entries from other tables, old ones after a set, indexes at and past the end, null that is called, and long sequences by chance. Whoever changes a table for themselves has no proof.
- `tests/reference.rs`: every integer instruction with awkward operands, memory at every offset and size, growth, tables, branches and calls, and two of the sealed programs give the same output, exit code and fuel as the reference interpreter, and have a proof that holds.
- `tests/ends.rs`: traps of every kind, at the last byte that is there and at the next one, calls at the greatest depth and one deeper, and four programs with every amount of fuel from none to more than enough have the reference's names. Proofs of a trap, of the end of the fuel and of too many calls hold, also of a hidden program, and look like that of an exit. Rows of an end that didn't come don't pass, nor does fuel of instructions that is said to be of calls, or the other way round.
- `tests/floats.rs`: every instruction of floating point, with awkward operands and with random ones, also such whose rounding hangs on a single bit at any place, gives the reference's bits; conversions trap where it does; and proofs hold for these results, of a hidden program too, and for no other result, width, rounding, NaN or way to go. `tests/float.rs` does the same with single rows, by many more operands, and has a search for ways around the constraints: it changes something that the prover brings along and then whatever else breaks fewer of them. Both print the seed of what is random (`SEED`).
- `tests/stated.rs`: a run has the name that the reference gives it, also with refused input, with just enough fuel and in too little memory. A proof holds for its name and for no other. A list of arguments that nobody can give has no proof. Hidden programs: the translation gives the commitment that native code gives, and a line, a cell or an end that the file doesn't have breaks the proof.
- `tests/vectors.rs`: every instruction on vectors gives what the reference gives, for lanes at their limits and random ones, and for floats of every kind, with operands that are known before the run and others, and for memory at the last place that there is and the next one.
- `tests/slots.rs`: random functions with many locals, deep stacks, calls, branches, loops and vectors end as by the reference, with shared slots and without; functions too large to do without them have a proof. In builds with debug assertions a second, independent check follows every value from where it is written to where it is read.
- `src/sizes.rs`: every class commits to just as much as it says, and has room for the rows. In `tests/stated.rs`, proofs of two runs that did different things have the same sizes and lengths.
- `src/wide.rs`: what was committed opens. Another array, other leaves, another point, other weights or another value don't.
- `examples/begins` proves the longest run of a real program that has a proof, which is mostly all of it, and compares its name with the reference. `lower/examples/refused` lists what a module has that is refused.
- `examples/count` proves nothing by itself and says how many rows, words and tuples of each kind a run and its translation have, and how much of them is padding. With `PROVE=1` and `WASM_NATIVE_TIMES=1` it gives the time of each phase and the memory. Counts don't depend on what else the computer does.
- `tests/open.rs`: the file of a module has the lines and cells that the lowering gives, at two places in a run; any bytes can be read as chunks and are at most refused.
- `tests/opened.rs`: runs that list what they used have the reference's names, also runs that start other programs. Refused are lists out of order, with a chunk twice, under another number, with a line or a chunk less, with the head, or written in another way. A cell that isn't zero and lies right beside a listed chunk gives no proof when its chunk is left out: by a load, a load across the edge, `memory.copy`, and a system call. Changed or missing chunks give no verdict. A salt and a list don't go together.
- `tests/cheats.rs`, `tests/bus.rs`: rows that a prover could make up, open and hiding.

An independent reading of the code (2026-12-27) and our own found seven ways to prove something false, all closed: a cell with two histories, the end of a space used as a cell, random numbers that didn't depend on what is claimed, impossible lists of arguments, calls without a memory, a table's segment that reaches into the next table, and calls known only by half of their name. Each has a test, but for the last, which the compiler refuses before. A second reading the same day, of the lowering, the bus, the shards, hidden programs and the commitment, found two more, both in tables: an entry that a later segment takes back could still be called, and with more than 65,535 shapes of functions one passed for another. Nobody but us has read the wrapper that hides, the commitment, the rounds of SHA-256, shards and hidden programs.

The checker has its own tests:

- `checker/tests/refusals.rs`: these proofs hold (`fixtures/`): a public run, a hidden one and a hidden program of `private-balance`, a public run of `private-notes`, two folded runs of `private-balance` with a folded translation, one proof for a list of folded ones, and a folded command that starts another program. Refused are: each with another run's name or another's proof; another program, also one that differs only in a section that does
  nothing; a known program shown as a hidden one and the reverse; another commitment; every byte before the proof itself and 136 places in the proofs changed, by two bits each; cut, longer, and with another number of shards; each table larger, smaller, missing or added; every other class; another version. Of
  folded ones: each with another name, program or commitment, of another size, with a byte changed, cut or longer; a known program's commitment as a hidden one; a proof for a list with another list, another order, or one entry less; and the command with one module less, more, twice, in the other order, or with roots for proofs that aren't folded.
- `packages/materializer/src/wasi-process-wasm-native.test.ts`: the same as certificates, and as answers to derivations by a device without any option.
- `node tools/test-process-proofs.ts`: the same verdict and fuel in Node, Chromium and workerd.
- `node tools/make-wasm-native-proofs.ts` makes the fixtures again. A proof has random numbers in it, so its bytes differ each time.

## For reviewers

The claim, the assumptions, the argument step by step with the code for each, the error in bits and what is open are in [WASM_NATIVE_SECURITY.md](WASM_NATIVE_SECURITY.md). What the checker trusts besides is above, in *Checking one*.

**How to make one and check it**

```sh
node tools/make-wasm-native-proofs.ts                                             # proves two programs, checks each proof, and writes it to proofs/wasm-native/fixtures
cd proofs/wasm-native && cargo test --release                                     # the prover's tests (1 to 3 GB)
cd checker && cargo test --release                                                # what the checker refuses
cd ../../.. && node tools/build-wasm-native-checker.ts && git diff --exit-code    # the shipped checker is the one of these sources (x86-64 Linux)
node tools/test-process-proofs.ts                                               # three engines
```

A false proof that is taken is worth an issue, and so is a step towards one: a row that no execution has and the chips allow is enough.

## Measured

On a laptop (i7-1360P, 6 to 8 threads) that was busy with other work, 2026-12-27. Times on it vary by a factor of two or more.

| Run | Fuel | Proof | Prove | Verify | Size | Memory |
| --- | --- | --- | --- | --- | --- | --- |
| `private-balance` | 31,674 | hiding, with the run's name | 0.66 s | 0.16 s | 1.12 MB | |
| `private-notes` (spends a private note) | 590,983 | hiding, with the run's name | 1.8 s | 0.14 s | 1.24 MB | 1.4 GB |
| | | the program hidden as well | 2.1 s | 0.14 s | 1.25 MB | |
| | | in 2 shards | 2.4 s | 0.19 s | 2.4 MB | 0.8 GB |
| | | in 7 shards | 4.0 s | 0.23 s | 7.8 MB | 0.5 GB |

These are from before a hidden program's file was hashed with BLAKE3. That took the rows of a hidden `private-balance` from 4.05 to 2.88 million words, and its proof from 0.92 to 0.79 s (the medians of 5 runs of each, in turns). For `private-notes` the difference was within the noise.

They are also from before sizes were hidden. That makes the proof of `private-balance` take about 1.3 times as long, and that of `private-notes` about 1.9 times, because it needs the next class. Of 9 programs that we measured, 7 need no larger array than before. Loops that do one thing only need up to four times as large a one.

The three tables for ends without an exit are in every proof, so that nobody sees whether they were used. They add 9 KB. In 5 runs each the median for `private-balance` went from 0.93 to 0.98 s, and for `private-notes` the difference was within the noise (3.9 and 3.8 s).

Floating point: about 131,000 of each in a hiding proof (`examples/float.rs`), the best of three, with 8 threads on the ARM server, and 3 for the last two. Its load was 30 to 45 on 20 cores, so these are rough. Seconds are those of all cores together, less what the loop takes without them.

| Instruction | Rows for each | Core seconds | Core seconds for a million |
| --- | --- | --- | --- |
| `i64.add`, `i64.mul` | 1 | 2.3, 4.9 | 17, 37 |
| `f64.add`, `f32.add` | 1 | 6.6 | 51 |
| `f64.mul`, `f64.div`, `f64.sqrt` | 1 | 9.2 to 9.7 | 70 to 74 |
| `f64.lt` and a `select` | 2 | 6.9 | 53 |
| `f64.floor` | 8 | 25 | 191 |

The other instructions take 1 row (comparisons, with the branch that goes by one, `min`, `max`, `abs`, `neg`, changes of width), 3 (`copysign`), 4 or 7 (from whole numbers of 32 and of 64 bits), 7 or 8 (roundings of an `f64`; `ceil`, `floor` and `trunc` of an `f32` take 2 more), and 4 to 9 (to whole numbers below 2^31 or 2^52). A constant operand is a row more.

How often programs do them, by the kinds of `float.rs`: `sqlite3` with 120 rows of two reals, sums, means and a sort; `jq` over 120 objects; QuickJS with a loop of 400 sines.

| | `sqlite3` | `jq` | `js` |
| --- | --- | --- | --- |
| All lines | 1,757,973 | 6,759,871 | 14,456,502 |
| Sums and differences | 958 | 230 | 6,630 |
| Products, quotients | 276 | 720 | 7,040 |
| Comparisons, of which part of a branch | 2,610, 2,157 | 460, 230 | 6,741, 0 |
| Sums with 2^52 (from whole numbers, and the second row of a rounding) | 1,044 | 1,320 | 7,136 |
| Roundings, and to whole numbers | 240 | 10 | 663 |

For a hidden `private-balance`, which has no floating point, the two tables add 118 KB to a proof of 1.28 MB; a difference in time was within the noise (8.6 to 8.9 core seconds with them, 8.5 to 9.0 without).

A translation is proved once for a program. With upstream's commitment and 3 cores of the ARM server, that of `private-balance` took 500 s (11 shards, 13.3 MB together, 12.7 GB of memory) and that of `private-notes` 628 s (14 shards, 16.9 MB, 13.1 GB). They are checked in 0.7 and 1.0 s. With our commitment and hidden sizes the laptop takes 54 s for the first (14 shards, 18.2 MB, 4.2 GB) and 60 s for the second (20 shards, 26.1 MB, 4.8 GB), and checks each in about 0.5 s.
