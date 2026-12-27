# Proofs of WebAssembly as WebAssembly (prototype)

Status: a prototype in `proofs/wasm-native`. **Nothing in Chronolog accepts its proofs.** Proofs that a log takes are those of [WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md).

Today a run is proved by an interpreter (or a translated program) that itself runs on a RISC-V machine. Every WebAssembly instruction then costs many instructions of that machine. Here the instructions of WebAssembly are what is proved. The proof uses hashes and binary fields only, so a quantum computer doesn't break it.

## What a proof says

For a program and a name ([RUN_STATEMENT.md](RUN_STATEMENT.md)): the program has a run with this name. Arguments, input, both outputs, exit code, fuel and limits are bound to the name and stay hidden, until somebody has single fields opened to them. The rules are those of the reference (`proofs/wasi/core`, `proofs/wasi/compiler`), fuel and depth of calls included. `stated.rs` proves and verifies.

The program is either given in the open, or it is hidden as well. A hidden program is known by a **commitment**: the SHA-256 of a salt, its module's hash, and the hash of its *file*, which is what the module is lowered to. There are two proofs then:

- **The run.** Some program with this commitment has a run with this name. Its verifier has nothing of the program and does less work than for one that it knows.
- **The translation**, once for each program. Whoever made the commitment had a module that the rules take in, and lowered it with our code. This is a run of the compiler and of the lowering themselves, as WebAssembly in the same machine (`seal/translate`).

With both, a name is about a real module, though nobody but the prover knows which. Whoever sees two runs with one commitment knows that they are of the same program; another salt needs another translation.

`lower::lower` alone gives a proof of less, for tests and measurements: there are arguments and an input with which the program shows this output, exit code and fuel. Nothing ties them down, and the list of arguments may be one that no caller can give.

What has no proof yet is refused, and never proved differently: runs that trap or run out of fuel, floating point, vectors, `memory.init`, and every call but `args_sizes_get`, `args_get`, `fd_read` from standard input, `fd_write` to the two outputs, and `proc_exit`. Some rare uses of those calls are refused too: more than 16 buffers, buffers that lie over the list that names them, more output than is kept.

Still missing before it can stand where the others do:

- **Runs with a drive, executables other than the program itself, or proofs inside of them** have no proof here.
- **What hiding leaves open.** A hiding proof still tells roughly how often each kind of instruction ran: the size of each table, up to a power of two. For a hidden program that includes how many lines it has.
- **Size.** About 1 MB, and no proof of proofs.
- **A review.** The argument between the chips and the joint opening are our own (below).

## How it works

`lower/` turns the register code of `chronolog-wasm-compiler` into lines for a machine: copies and constants go away, a comparison becomes a part of its branch. A line names its three slots, its constants and the line that comes next, so jumps cost nothing.

`machine.rs` has a chip for each kind of line, beside the executor that fills its rows. A chip is a table of 64-bit words with constraints (`&`, addition by its carries, multiplication; shifts and exclusive or are free), proved with [Binius64](https://github.com/binius-zk/binius64). Upstream doesn't constrain what goes between chips, so `bus.rs` does:

- All tables are committed first. Then random numbers are drawn, every message becomes one number, and two products (of all that is sent, and of all that is taken) must be equal.
- **Memory.** Slots, globals, linear memory, input and output are cells of one memory. An access takes the cell's last value and time and puts new ones; a time must be earlier than the access. Each cell is opened and closed once: the cells of a space form a chain in rising order between ends that the verifier gives. This is also the check of bounds. Memory that was added knows since when it is there.
- **The name.** Where the program ends, a second module begins (`seal/`, built into `seal.wasm`), which makes the run's name, as WebAssembly in the same machine. It has a memory, a table and frames of its own, costs no fuel, and reads what the machine kept of the run. It checks that the arguments are a list as a caller gives it, and that the run stayed within its limits. Only the name is shown. The machine has one instruction more for it: a block of SHA-256.
- **A hidden program.** What the verifier would put on the bus for a program that it knows (lines, first values, where memory and tables end) three more chips put there, row by row, each together with the words of the file that it is. Those words are cells of the memory too, and the closing module reads and hashes all of them. Each cell has one first value, so the lines that ran are those that were hashed. Lines of the closing module come first and never depend on the program.
- **Opening.** Every chip ends in claims on its table. A sumcheck over the seven coordinates within a field element brings all of them together, so one opening serves them all (`opening.rs`).
- **Shards.** A run too large for the prover's memory is spread over several proofs of the same kind. The bus connects them all, so any row can be in any shard. First all shards are committed to, then the numbers for the products are drawn from all of these commitments, and then each is proved by itself. A shard shows only how its own two products differ, and all of these together must come out even. Random numbers that each shard sends to the next hide that. With 16 shards `private-notes` takes 0.5 GB of memory instead of 3.3, but three to five times as long, and 0.9 MB for each shard.
- **Hiding.** The prover hides each number that it says under a random one, the tables are masked, and a small proof (Iron Spartan, of Binius64) shows that the check would accept what is hidden. What
  follows from the program and from what is shown is computed outside of that proof, so it doesn't grow with the program.
- **Fuel** is a line's cost times how often it was read, added up over the program and not over the steps.
- **Depth** is where a frame lies: one that is too deep lies outside of the space of slots.

## Checks

`cargo test --release` in `proofs/wasm-native`. A proof takes 1 to 3 GB of memory, so the tests run one after the other:

- `tests/reference.rs`: every integer instruction with awkward operands, memory at every offset and size, growth, tables, branches and calls, and two of the sealed programs give the same output, exit code and fuel as the reference interpreter, and have a proof that holds. What traps there has none here.
- `tests/stated.rs`: names are those that the reference's results have, also with refused input, with just enough fuel and in too little memory. A proof holds for its name and for no other. A list of arguments that nobody can give has no proof. Hidden programs: the translation gives the commitment that native code gives, and a line, a cell or an end that the file doesn't have breaks the proof.
- `tests/cheats.rs`, `tests/bus.rs`: rows that a prover could make up, open and hiding.

An independent reading of the code (2026-12-27) and our own found seven ways to prove something false, all closed: a cell with two histories, the end of a space used as a cell, random numbers that didn't depend on what is claimed, impossible lists of arguments, calls without a memory, a table's segment that reaches into the next table, and calls known only by half of their name. Each has a test, but for the last, which the compiler refuses before. The wrapper that hides, the rounds of SHA-256, shards and hidden programs weren't part of that reading.

## Measured

On a laptop (i7-1360P, 6 to 8 threads) that was busy with other work, 2026-12-27. Times on it vary by a factor of two or more.

| Run | Fuel | Proof | Prove | Verify | Size |
| --- | --- | --- | --- | --- | --- |
| `filter-count` | 5,035 | open | 0.18 s | 20 ms | 584 KB |
| | | hiding | 0.35 s | 37 ms | 803 KB |
| `private-balance` | 31,674 | hiding, with the run's name | 0.59 s | 0.11 s | 0.95 MB |
| | | the program hidden as well | 1.5 s | 0.12 s | 1.06 MB |
| `private-notes` (spends a private note) | 590,983 | open | 1.5 s | 20 ms | 833 KB |
| | | hiding | 3.3 s | 82 ms | 1.09 MB |
| | | hiding, with the run's name | 2.6 s | 0.13 s | 1.10 MB |
| | | the program hidden as well | 2.7 s | 0.12 s | 1.11 MB |

The rows with a name were measured later than those above them, on a quieter computer.

A translation is proved once for a program. That of `private-balance` took 500 s with 3 cores of the ARM server: 11 shards of 32 Mi words, 13.3 MB together, 12.7 GB of memory. It is checked in 0.70 s.

RISC Zero's fastest way, a guest translated ahead of time for one program, makes the older sealed journals of `private-notes` in 23 minutes and of `private-balance` in 8, on GitHub's runners and with starting up included. Its verifier doesn't need the program, and its proof is folded into 225 KB, which is part of what that time buys.

Before runs had names, the proof made the reference's journal, which is JSON. That took about 2 s whatever the program was.
