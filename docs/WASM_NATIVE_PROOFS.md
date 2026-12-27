# Proofs of WebAssembly as WebAssembly (prototype)

Status: a prototype in `proofs/wasm-native`. **Nothing in Chronolog accepts its proofs.** Proofs that a log takes are those of [WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md). How several proofs become one: [WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md).

Today a run is proved by an interpreter (or a translated program) that itself runs on a RISC-V machine. Every WebAssembly instruction then costs many instructions of that machine. Here the instructions of WebAssembly are what is proved. The proof uses hashes and binary fields only, so a quantum computer doesn't break it.

## What a proof says

For a program and a name ([RUN_STATEMENT.md](RUN_STATEMENT.md)): the program has a run with this name. Arguments, input, both outputs, exit code, fuel and limits are bound to the name and stay hidden, until somebody has single fields opened to them. The rules are those of the reference (`proofs/wasi/core`, `proofs/wasi/compiler`), fuel and depth of calls included. `stated.rs` proves and verifies.

The program is either given in the open, or it is hidden as well. A hidden program is known by a **commitment**: the SHA-256 of a salt, its module's hash, and the BLAKE3 of its *file*, which is what the module is lowered to. There are two proofs then:

- **The run.** Some program with this commitment has a run with this name. Its verifier has nothing of the program and does less work than for one that it knows.
- **The translation**, once for each program. Whoever made the commitment had a module that the rules take in, and lowered it with our code. This is a run of the compiler and of the lowering themselves, as WebAssembly in the same machine (`seal/translate`).

With both, a name is about a real module, though nobody but the prover knows which. Whoever sees two runs with one commitment knows that they are of the same program; another salt needs another translation.

`lower::lower` alone gives a proof of less, for tests and measurements: there are arguments and an input with which the program shows this output, exit code and fuel. Nothing ties them down, and the list of arguments may be one that no caller can give.

A run may also trap, run out of fuel, or have too many calls in each other. Its name then says which of these it was and all that it had cost (its limit, if the fuel ran out in an instruction or a call), and has no output, as by the reference. How much of the fuel was for instructions only an exit says.

What has no proof yet is refused, and never proved differently: `table.get` and `table.set`, programs of more than 16.7 million lines (of ours only clang and llvm, with 22.6 and 19.4 million), and every call but `args_sizes_get`, `args_get`, `fd_read` from standard input, `fd_write` to the two outputs, and `proc_exit`. Some rare uses of those calls are refused too: more than 16 buffers, buffers that lie over the list that names them or outside of the memory, more output than is kept, a call of the system from the deepest frame that the rules allow, and calls that get too deep through a table which also has calls of the system.

Still missing before it can stand where the others do:

- **Runs with a drive, executables other than the program itself, or proofs inside of them** have no proof here.
- **What hiding leaves open.** A hiding proof tells how large the run was, in four steps or fewer for each power of two, and nothing of what it did (*Sizes* below). For a hidden program, the translation tells how large the module is in the same way.
- **Size.** About 1 MB, and no proof of proofs.
- **A review.** The argument between the chips and the joint opening are our own (below).

## How it works

`lower/` turns the register code of `chronolog-wasm-compiler` into lines for a machine: copies and constants go away, a comparison becomes a part of its branch. A line names its three slots, its constants and the line that comes next, so jumps cost nothing.

`machine.rs` has a chip for each kind of line, beside the executor that fills its rows. A chip is a table of 64-bit words with constraints (`&`, addition by its carries, multiplication; shifts and exclusive or are free), proved with [Binius64](https://github.com/binius-zk/binius64). Upstream doesn't constrain what goes between chips, so `bus.rs` does:

- All tables are committed first. Then random numbers are drawn, every message becomes one number, and two products (of all that is sent, and of all that is taken) must be equal.
- **Memory.** Slots, globals, linear memory, input and output are cells of one memory. An access takes the cell's last value and time and puts new ones; a time must be earlier than the access. Each cell is opened and closed once: the cells of a space form a chain in rising order between ends that the verifier gives. This is also the check of bounds. Memory that was added knows since when it is there.
- **The name.** Where the program ends, a second module begins (`seal/`, built into `seal.wasm`), which makes the run's name, as WebAssembly in the same machine. It has a memory, a table and frames of its own, costs no fuel, and reads what the machine kept of the run. It checks that the arguments are a list as a caller gives it, and that the run stayed within its limits. Only the name is shown. The machine has one instruction more for it: a block of SHA-256.
- **A hidden program.** What the verifier would put on the bus for a program that it knows (lines, first values, where memory and tables end) three more chips put there, row by row, each together with the words of the file that it is. Those words are cells of the memory too, and the closing module reads and hashes all of them. Each cell has one first value, so the lines that ran are those that were hashed. Lines of the closing module come first and never depend on the program.
- **Hashes.** One step of SHA-256 is one instruction of the machine, and one step of BLAKE3 is another. Only the closing modules have them. For 64 bytes, a row of BLAKE3 has 370 words and one of SHA-256 has 988. A program's file is hashed with BLAKE3; names, leaves and commitments with SHA-256. The state tree and the log's entries are BLAKE3 too, so a proof can read them without another format.
- **The commitment** (`wide.rs`). All tables lie in one array with 16 numbers in each row. Each of these 16 lanes is encoded by itself, and a leaf of the hash tree holds one position of all lanes and of a mask, which is one more lane of random numbers. Upstream hides an array under a mask as long as the array, with two numbers to a leaf. That took 28 times the memory of the tables; this takes about 7 times, with a fifth of the hashing.
- **Opening** (`opening.rs`). Every chip ends in claims on its table. A sumcheck over the seven coordinates within a field element brings all of them together, and one over the whole array leaves a single point. There the prover says, hidden, what each lane has. Random weights then bring lanes and mask together into one polynomial that is as random as the mask, and upstream's BaseFold opens that in the open. Where it reads the codeword, the leaf of the tables is opened and brought together by the same weights.
- **Sizes** (`sizes.rs`). Tables just large enough would tell roughly how often each kind of instruction ran. So all tables of a proof with a secret grow together, by one list for known programs, one for hidden ones and one for translations, each fitted to measured runs. Only the class shows, which is how much is committed to for each shard as a power of two, and the number of shards. A program that does much more of one thing than the measured ones pays with a larger class or more shards. A public run of a known program has tables that just fit, because anybody can run it again and count. Tables and the array have a power of two of rows; where some tables are just too large for half the array, their chips get a second, smaller table instead of one twice as large.
- **Shards.** The array of a shard, with the random rows that hide what queries see, fills a power of two. A run too large for the prover's memory is spread over several proofs of the same kind. The bus connects them all, so any row can be in any shard. First all shards are committed to, then the numbers for the products are drawn from all of these commitments, and then each is proved by itself. A shard shows only how its own two products differ, and all of these together must come out even. Random numbers that each shard sends to the next hide that. In 7 shards `private-notes` takes 0.5 GB of memory instead of 1.4, but twice as long, and 1.1 MB for each shard.
- **Hiding.** The prover hides each number that it says under a random one, the tables are masked, and a small proof (Iron Spartan, of Binius64) shows that the check would accept what is hidden. What
  follows from the program and from what is shown is computed outside of that proof, so it doesn't grow with the program.
- **Floating point** (`float.rs`, and `lower/src/float.rs`). Two chips: one for sums, which also compares, picks the lesser or the greater of two, and changes between `f32` and `f64`, and one for products, quotients and roots. A row takes any two numbers and gives the reference's bits: rounded to the nearest and to even, subnormal numbers, infinities and the canonical NaN included. The prover brings along how far a fraction is moved, a quotient, a root and the like, and constraints leave one choice for each. A comparison is a difference before it is rounded: whether there is none, and its sign. A branch that goes by it is the same row, which has the other place to go in its constant. Roundings and conversions are lines around these two: next to 2^52 a sum has no place for a fraction, and a sum can also cut it off instead of rounding it. Both tables are in every hiding proof, in room that its class has anyway. Upstream's circuits for `f64.add` and `f64.mul` (Binius64 at `bd4114b`) aren't used: they give wrong bits for some subnormal numbers and for some sums whose rounding hangs on the bits in the middle of what is cut off.
- **Lines of a known program** are a table that the verifier has the hash of, 42 in each row. It's committed to once for a program and a size of the tables, and a run has rows only for the lines that it reads.
- **Fuel** goes into the upper bits of the time that each line passes on to the next one, so it takes no table of its own.
- **Depth** is where a frame lies: one that is too deep lies outside of the space of slots.
- **Ends without an exit.** Most traps are branches like any other: the program compares what the trap depends on, and goes to a line that writes down how it ended. Two kinds have rows of their own, so that they cost nothing where they don't happen. An access beyond the memory has no cells and so no row of the usual kind; its own row shows that the last byte lies beyond the pages that there are. A call that is too deep has no frame; its row shows that. Both are only for lines that the lowering has marked, so that nobody can use them for our own copying loops or for calls of the system.
- **No fuel left.** A run can be stopped anywhere, and the closing module then takes it only if it had cost more than its limit by that point. Fuel only grows, so the rules had ended it there or before, and where exactly shows in nothing that the name says. As by the reference, a trap with no fuel left is an end of the fuel.
- **`memory.init`.** The bytes of such a segment lie behind the program's tables, and a global says how many it still has: none after `data.drop`.

- **Vectors** (`lower/src/vector.rs`) are two halves of 64 bits, each a value like any other, and there is no chip for them. Lanes are computed within a half, all at once for sums, comparisons, shifts and masks, and one by one for products, `swizzle` and floating point, which takes the same rows as single numbers. A store of 16 bytes does the upper half first, so that one beyond the memory writes nothing.
- **Large functions** (`lower/src/slots.rs`). A line names a slot with 12 bits. In a function with more values than that, values that live within one block share slots; all others keep one for themselves. A function that fits is lowered as if this weren't there.

## Checks

`cargo test --release` in `proofs/wasm-native`. Format with `cargo fmt -p chronolog-wasm-native -p chronolog-wasm-lower`: `--all` rewrites `proofs/wasi` and `rust/core` too. A proof takes 1 to 3 GB of memory, so the tests run one after the other. To make proofs, build with `--profile prover`: it links with optimisation across crates and saves a quarter of the time.

- `tests/reference.rs`: every integer instruction with awkward operands, memory at every offset and size, growth, tables, branches and calls, and two of the sealed programs give the same output, exit code and fuel as the reference interpreter, and have a proof that holds.
- `tests/ends.rs`: traps of every kind, at the last byte that is there and at the next one, calls at the greatest depth and one deeper, and four programs with every amount of fuel from none to more than enough have the reference's names. Proofs of a trap, of the end of the fuel and of too many calls hold, also of a hidden program, and look like that of an exit. Rows of an end that didn't come don't pass, nor does fuel of instructions that is said to be of calls, or the other way round.
- `tests/floats.rs`: every instruction of floating point, with awkward operands and with random ones, also such whose rounding hangs on a single bit at any place, gives the reference's bits; conversions trap where it does; and proofs hold for these results, of a hidden program too, and for no other result, width, rounding, NaN or way to go. `tests/float.rs` does the same with single rows, by many more operands, and has a search for ways around the constraints: it changes something that the prover brings along and then whatever else breaks fewer of them. Both print the seed of what is random (`SEED`).
- `tests/stated.rs`: a run has the name that the other provers give it, also with refused input, with just enough fuel and in too little memory. A proof holds for its name and for no other. A list of arguments that nobody can give has no proof. Hidden programs: the translation gives the commitment that native code gives, and a line, a cell or an end that the file doesn't have breaks the proof.
- `tests/vectors.rs`: every instruction on vectors gives what the reference gives, for lanes at their limits and random ones, and for floats of every kind, with operands that are known before the run and others, and for memory at the last place that there is and the next one.
- `tests/slots.rs`: random functions with many locals, deep stacks, calls, branches, loops and vectors end as by the reference, with shared slots and without; functions too large to do without them have a proof. In builds with debug assertions a second, independent check follows every value from where it is written to where it is read.
- `src/sizes.rs`: every class commits to just as much as it says, and has room for the rows. In `tests/stated.rs`, proofs of two runs that did different things have the same sizes and lengths.
- `src/wide.rs`: what was committed opens. Another array, other leaves, another point, other weights or another value don't.
- `examples/begins` proves the longest run of a real program that has a proof, which is mostly all of it, and compares its name with the reference. `lower/examples/refused` lists what a module has that is refused.
- `examples/count` proves nothing by itself and says how many rows, words and tuples of each kind a run and its translation have, and how much of them is padding. With `PROVE=1` and `WASM_NATIVE_TIMES=1` it gives the time of each phase and the memory. Counts don't depend on what else the computer does.
- `tests/cheats.rs`, `tests/bus.rs`: rows that a prover could make up, open and hiding.

An independent reading of the code (2026-12-27) and our own found seven ways to prove something false, all closed: a cell with two histories, the end of a space used as a cell, random numbers that didn't depend on what is claimed, impossible lists of arguments, calls without a memory, a table's segment that reaches into the next table, and calls known only by half of their name. Each has a test, but for the last, which the compiler refuses before. A second reading the same day, of the lowering, the bus, the shards, hidden programs and the commitment, found two more, both in tables: an entry that a later segment takes back could still be called, and with more than 65,535 shapes of functions one passed for another. Nobody but us has read the wrapper that hides, the commitment, the rounds of SHA-256, shards and hidden programs.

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

Floating point: 131,072 of each in a hiding proof (`examples/float.rs`), the best of three, with 8 threads on the ARM server. Its load was 30 to 45 on 20 cores, so these are rough. Seconds are those of all cores together, less what the loop takes without them.

| Instruction | Rows for each | Core seconds | Core seconds for a million |
| --- | --- | --- | --- |
| `i64.add`, `i64.mul` | 1 | 2.3, 4.9 | 17, 37 |
| `f64.add`, `f32.add` | 1 | 6.6 | 51 |
| `f64.mul`, `f64.div`, `f64.sqrt` | 1 | 9.2 to 9.7 | 70 to 74 |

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

RISC Zero's fastest way, a guest translated ahead of time for one program, proved `private-notes` in 23 minutes and `private-balance` in 8, on GitHub's runners and with starting up included. Its verifier doesn't need the program, and its proof is folded into 225 KB, which is part of what that time buys.

Before runs had names, the proof made the reference's journal, which is JSON. That took about 2 s whatever the program was.
