# Floating point for proofs of WebAssembly as WebAssembly

Status: routines that are tested, and the design by which they come into the prover. **The prover doesn't have them yet**: a run that comes to an instruction of floating point has no proof ([WASM_NATIVE_PROOFS.md](../../../docs/WASM_NATIVE_PROOFS.md)). A program that has such instructions and doesn't run them does.

- `src/lib.rs`: every scalar instruction for `f32` and `f64` in integers, without memory, tables or loops over bits.
- `tests/reference.rs`: each gives the bits of the reference (`proofs/wasi/compiler`: `softfloat.rs` and `eval_host_conv`), also for NaNs, and traps for the same reason.
- `probe/` and `costs/`: what each costs in the machine, beside other libraries and upstream's circuits.

## What the reference does

Rounding is to the nearest, and to even between two. `add`, `sub`, `mul`, `div`, `sqrt`, `min`, `max`, `ceil`, `floor`, `trunc`, `nearest`, `promote` and `demote` turn every NaN into the canonical one (`7fc00000`, `7ff8000000000000`), whatever its sign and payload were. `abs`, `neg`, `copysign`, loads, stores, constants and reinterpretation keep the bits. `min` takes -0 before +0, `max` the other way. A conversion to a whole number traps as "invalid conversion" for a NaN and as "overflow" out of range; the `sat` ones give 0 for a NaN and the nearest number that there is.

An instruction of floating point pays the same fuel here as there: its line has the fuel of the piece of code that it stands in, and the lines of a routine have none.

No answer of the reference depends on the machine that it runs on: it uses the host's `+`, `*` and so on, which IEEE 754 gives exactly, and takes the NaN, which it doesn't, out of the host's hands.

## Tests

`cargo test --release -- --nocapture` compares all special values in pairs (952,576 of `f32`, 2,190,400 of `f64`) and random ones, whose seed it prints. `SEED=… ROUNDS=…` repeats it. `cargo test --release -- --ignored` compares all 4,294,967,296 operands of each instruction that takes one `f32`. Four faults put in on purpose were each found (ties, the bit for what was lost under a root, a quotient that is one too low, a root that is one too high).

`costs` compares the lines too, and not only the routine that they come from: 2,048 ordinary and 2,048 awkward pairs for each operation, run in the machine.

```sh
cargo +1.94.1 build --profile probe --target wasm32-unknown-unknown -p chronolog-wasm-native-float-probe --features others
cargo run --release -p chronolog-wasm-native-float-costs -- target/wasm32-unknown-unknown/probe/chronolog_wasm_native_float_probe.wasm
```

## Costs

Lines, and words that are committed to, for one operation on ordinary numbers (a thousandth to a thousand, both signs). A call of a routine with two operands costs 5 lines and 81 words more. An `i64.add` is 1 line of 22 words.

| f64 | Lines | Words | compiler-builtins | Berkeley SoftFloat 3e | crate `softfloat` |
| --- | --- | --- | --- | --- | --- |
| `add`, `sub` | 38, 40 | 839, 863 | 1,391 | 1,646 | 1,382 |
| `mul` | 53 | 1,132 | 1,809 | 1,547 | 1,760 |
| `div` | 56 | 1,177 | 2,763 | 1,792 | 2,710 |
| `sqrt` | 73 | 1,515 | | 2,394 | 22,173 |
| `lt`, `gt`, `le`, `ge` | 15 | 280 | 404 | 284 | |
| `eq`, `ne` | 4, 5 | 81, 101 | | | |
| `min`, `max` | 18 | 328 | | | |
| `trunc`, `floor`, `ceil`, `nearest` | 6 to 12 | 126 to 261 | 329 (`trunc`) | 390 (`nearest`) | 5,037 (`floor`) |
| from `i32`, `u32` | 39, 33 | 887, 758 | 869 (`u32`) | | |
| from `i64`, `u64` | 43, 41 | 960, 923 | 985 (`u64`) | | |
| to whole numbers | 8 to 10 | 152 to 202 | 253 (`i64`) | | |
| `promote`, `demote` | 9, 21 | 191, 431 | 288, 377 | 1,276 (`demote`) | |
| `abs`, `neg`, `copysign` | 1, 1, 3 | 20, 20, 62 | | | |

`f32` costs the same or less: `add` 841, `mul` 793 (compiler-builtins 1,005, `softfloat` 875, Berkeley 1,230), `div` 925, `sqrt` 1,151 words. Numbers of the others may include one call. `libm`'s `sqrt` and `floor`, which compiler-builtins has too, end in an instruction of floating point, so they are no routines in integers. `rustc_apfloat` computes with numbers of any length and wasn't measured.

So these are our own, and not a library: `add`, `mul`, `div`, `sqrt` and `nearest` of `f64` take 27 to 39 % fewer words than the best of the others (`f32.mul` only 9 %), because the machine has a quotient of two words for the price of an addition, pays for every way that a program works out and doesn't take, and pays for memory. Only `demote` is 50 words cheaper in compiler-builtins, and comparisons are as good in Berkeley's.

A program that does little but compute: one step of the n-body simulation has 280 operations and takes 15,129 lines and 318,300 words, which is 54 lines and 1,137 words for each operation with all that is around it. 40 steps (11,200 operations, 606,054 lines) were proved, hiding, in 4.2 s with 2.6 GB on a laptop that was busy with other work.

**That is fast enough** for programs that print prices, average a column or parse JSON: 10,000 operations cost about 4 s. **It is too slow** for programs that compute: a million operations would take about 6 minutes by the same rate, and one addition or multiplication costs 40 to 55 times as much as an addition of integers.

## Tables of their own

Upstream has circuits for `f64.add` and `f64.mul` (`crates/circuits/src/float64` of Binius64 at `bd4114b`), with 217 and 117 words. A row of ours needs about 20 more for the instruction itself. **They can't be used as they are, for two reasons:**

- **Both give wrong answers.** `float64_mul` gives infinity for products that are too small for a normal number, such as 0x1 times 0x1: an exponent below 0 is compared as a number without a sign. `float64_add` is off by one in the last place for some differences with a subnormal number: `8000000000000003` + `004dac05616f0acd` gives `…0acc`. `costs` counts 17,327 and 102 wrong ones among 145,924 pairs of awkward numbers. Upstream's own tests leave out products that underflow. With a proof, that would be a false statement about what the program computes.
- They choose between two values with multiplications in a binary field (63 and 23 of them, two words each), which `arith.rs` doesn't take. An `and` with a mask does the same with one word.

NaNs are as the reference has them: both give the canonical one.

Written anew for `chip.rs` after their design, with these faults repaired, a row should have about 175 words for `add` and `sub` and 115 for `mul`. That is an estimate from their constraints; nothing is built. It would make these operations 5 and 10 times cheaper than a call of the routine.

## How it comes into the prover

### 1. Every instruction, as code (next)

An instruction becomes a call of a routine, as a call of the system already does (`import` in `lower/`):

- **Where the routines are.** Lowered ahead of time, by the same passes as programs, and kept in `lower/` as lines that only need their first line's number added. `float/build.sh` makes them from `src/lib.rs`, and a test makes them again and compares. A program's unit gets those that its instructions name, once each, after its own functions. So they are in the file of a hidden program and under its commitment, and the translation proves that they are there: it is the lowering itself that runs in it. An open program has them because its verifier lowers it. A line is 40 bytes of the file; all routines together are fewer than 4,600 lines, and a program that adds, multiplies and compares needs some hundreds.
- **What an instruction becomes.** `abs`, `neg`, `copysign`, `eq` and `ne` become lines in place. All others: operands into the next frame (`Put`), `Call`, and the result back (`Get`).
- **Fuel.** The instruction's cost is in the piece's charge, which stays with the lines around it. Lines of routines have no fuel, and a unit with a routine line that costs something is refused.
- **Depth.** The rules let 65,536 frames lie in each other, and the machine has one more, which calls of the system use. A routine calls nothing, so it fits there. It isn't a call by the rules, so it must not count as one that is too deep: what the traps' work does with "too deep" has to leave this frame out, as for calls of the system.
- **Traps.** `to_i32` and the like that find a NaN or a number that is too large end the run with the reference's reason, by whatever the traps' work has for it, and until then without a proof (`End::Never`).
- **What stays without a proof.** Vectors. They end a block as before, so a program that only contains them has proofs of runs that don't come to them.

What keeps a program from the routines, and a prover from cheating:

- *Reaching them.* A line is reached from a line, from a return address, or from an entry of a table. The lowering writes the first two, a program can't read or write its frame's slots, and routines are in no table.
- *Changing what they work with.* They use only the slots of their own frame: no memory, no globals. `build.sh` refuses lines that load, store, or touch a global. The lowering refuses a function that reads a slot before it writes it, so nothing that was left there from before counts.
- *Rows that a prover makes up.* Each line of a routine is one of the instructions that are there already, with the same constraints. There is no new kind of row, no advice from outside, and nothing for the prover to choose.
- *A hidden program with routines of its own making.* Its lines are what the translation says that the lowering makes. Without a translation, nothing holds of a hidden program, now as before.
- *Loops.* Only `f64.div` has one, of at most two rounds.
- What remains to be trusted is that the routines compute what the reference does. A difference would be a proof of a run that no device has. Hence the comparisons above, on the lines themselves.

Tests for it: all instructions in `tests/reference.rs` with awkward operands, output and fuel equal to the reference's and a proof that holds; one at the greatest depth; a conversion that traps; a hidden program with its translation; a program with vectors that it doesn't run; and rows with another result in `tests/cheats.rs`.

### 2. Fewer lines for what is there

These help programs without floats as well:

- Leading zeros by branches: about 12 lines for ordinary numbers in place of 27. `add` with cancellation and all conversions from whole numbers count them.
- A shift and an `and` with a constant are one row: `ShiftI` has a mask already. Taking a float apart is made of these.
- The high half of a product: the table commits to it and doesn't give it out. `f64.mul` would lose about 13 lines.

### 3. Tables for `add`, `sub` and `mul`

As above, after our own reading of the constraints, with the reference's bits as the test, and `f32` through the same rows if that stays small. Every hidden run then has these tables, whether it uses them or not, since its sizes come from one list: they have to begin small in `sizes.rs`. `div` and `sqrt` can stay code.
