# Programs over hidden values, and their circuits

Status: written on 1 January 2027, phase 6 of [PRIVATE_COMPUTE.md](PRIVATE_COMPUTE.md). Code: `rust/secret`. Nobody from outside has reviewed it. What is proved and what is only tested: §5.

One program, written in Rust, runs as ordinary WebAssembly (`trusted`, and on its owner's device) and as a circuit (`split`, `keyed`). **The circuit gives what the WebAssembly gives, bit for bit.**

## 1. How it works

| Part | Where | What |
|---|---|---|
| `chronolog-secret` | `rust/secret/source` | `Secret<u8..u64, i32, i64>`, `Choice`, `Fixed`, `pick`, `lookup`, `sort` |
| `chronolog-wires` | `rust/secret/wires` | one interpreter of whole-number WebAssembly over a kind of value. No dependencies |
| `chronolog-secret-compiler` | `rust/secret/compiler` | module and shape → circuit; the early check; the other two forms of a circuit |
| examples | `rust/secret/programs` | six programs, and four that have to be refused |

**The compiler is the interpreter.** With numbers it runs a program. With wires, a step on something hidden adds a gate, and a step on what is known is done at once, so loops unroll by themselves (the proposal of [PRIVATE_COMPUTE_PROOFS.md](PRIVATE_COMPUTE_PROOFS.md) §5.10, taken as it is).

**Constant time needs no checker that somebody trusts.** The interpreter has one rule: what steers a run has to be known. That is a branch, an address, a length, a callee and a divisor. If one is hidden, there is no circuit, and the compiler says where. So a circuit exists before any secret does.

It starts from the flat form that `proofs/system/compiler` gives a module, the same that Chronolog's proofs of WebAssembly start from. Floats, vectors, references and calls out are refused where a run gets to them.

### What was looked at

- **CT-Wasm** (Watt and others, [POPL 2019](https://arxiv.org/abs/1808.01348)) types WebAssembly with secret numbers and secret memories, with a proved checker. It needs its own instructions, which no compiler of Rust emits. `check.rs` keeps its discipline for plain modules, as a help.
- **Vivienne** ([2021](https://arxiv.org/abs/2109.01386)) finds leaks in plain modules by relational symbolic execution. Its authors note that one label for all of memory refuses good programs. Here the run knows each byte.
- **HEIR** ([2025](https://arxiv.org/abs/2508.11095)) and **CirC** ([2020](https://eprint.iacr.org/2020/1586)) start from other languages. We found no compiler from WebAssembly to circuits for MPC or FHE. That search was short.
- **MP-SPDZ** reads circuits of XOR, AND and INV ([source](https://mp-spdz.readthedocs.io/en/stable/_modules/Compiler/circuit.html)). §4.4 writes those. Nothing of it is in our code.

## 2. Writing a program

```rust
#![cfg_attr(target_arch = "wasm32", no_std)]
use chronolog_secret::{Pick, Secret};

chronolog_secret::areas!(public: 256, secret: 4096, output: 4096);

#[no_mangle]
pub extern "C" fn larger(_public_len: usize, _secret_len: usize) -> usize {
    let (a, b) = (secret::<Secret<u64>>(0), secret::<Secret<u64>>(8));
    output(0, Secret::pick(a.lt(b), b, a));
    8 // bytes of output
}
```

- **In place of `if`:** work out both and `pick`. In place of `table[secret]`: `lookup`, which goes through all of it. `sort` is a fixed network.
- **Loops** end by something public: a length, or a number from `public_u32`.
- **Dividing** by a public number: `div_known`. By a hidden one: `div_rem`, where dividing by 0 gives all ones, since nobody may see it.
- **Panics** are fine where they depend on something public.
- **Nothing is opened on the way.** All that comes out is the output.

### What a module has to export

| Export | Type | |
|---|---|---|
| `public_area`, `secret_area`, `output_area` | `() → i64` | address, plus size · 2^32 |
| each program | `(i32, i32) → i32` | bytes of public and of hidden input → bytes of output |
| `secret_word` | `(i32, i32) → i64` | only for the early check |

A start section is refused.

Inputs and outputs lie in their areas without gaps, lowest byte first. A program in another language needs only these.

**A trusted run** begins with a new instance of the module, since a circuit knows nothing of an earlier run. It writes both inputs into the areas, calls the program and reads the output. It needs no import. *Not built:* a wrapper that makes a WASI process of it.

## 3. Compiling

A **shape** is all that is known before: entry, public input (its bytes), and the widths of the hidden inputs and of the outputs (8, 16, 32 or 64). Another shape is another circuit.

```sh
secret-compiler check   prog.wasm second_price
secret-compiler compile prog.wasm second_price auction.circuit --secret u64*8 --output u32,u64
secret-compiler cost    auction.circuit
secret-compiler mixed   auction.circuit auction.mixed      # for the split engine (§4.3)
secret-compiler keyed   auction.circuit auction.keyed      # for encrypted bits (§4.5)
secret-compiler bristol auction.circuit auction.txt flat   # for others (§4.4)
secret-compiler run     auction.circuit 5 9 7 ...
```

**`check` is a help and nothing trusts it.** It looks at all ways through a program without a shape, and says `refused` where something hidden steers, and `depends on the run` where something read from memory does.

**Limits:** 200 million steps, 50 million gates, 64 MiB of memory. A circuit is as long as the run: there is no form for repeated bodies yet.

## 4. The circuit

**The ring: whole numbers modulo `2^width`, without a sign.** They wrap as WebAssembly's do. Nothing proves that a number stays small. So a sharing has to carry `Z_2^32` and `Z_2^64` themselves: replicated shares over them, or Shamir over a Galois ring. **Shamir over a prime field gives wrong results here** (F3 of PRIVATE_COMPUTE_PROOFS.md). Numbers with a sign are two's complement; their order is made of `less` by turning the top bit.

Three forms, each made from the one before by a function without choices:

### 4.1 Gates (`circuit-word-v1`)

A wire has 1 to 64 bits. `w` is a width.

| Byte | Gate | After it | Gives |
|---|---|---|---|
| 0 | number | `w`, value | `w` bits |
| 1, 2, 3 | add, sub, mul | `w`, a, b | `w` bits, modulo `2^w` |
| 4, 5 | and, xor | `w`, a, b | bit by bit |
| 6, 7 | equal, less | `w`, a, b | 1 bit; less without a sign |
| 8 | select | `w`, on, then, other | `then` where the bit `on` is 1 |
| 9 | slice | low, `w`, of | `w` bits from bit `low` |
| 10 | concat | low's width, high's width, low, high | low, with high above it |
| 11 | spread | `w`, bit | the bit, `w` times |

Shifts, rotations, counting zeros and ones, signs and division are made of these by the interpreter (`word.rs`).

### 4.2 Its file

```text
"clgwire1"
count of inputs,  a byte for each: its width
count of lines,   each: the gate's byte, its sizes (a byte each), its value or its wires
count of outputs, each: the number of a wire
```

- Counts, values and wires are LEB128 without a sign: 7 bits a byte, lowest first, no longer than needed.
- Wires are numbered: inputs, then lines. **Inside a line a wire is how far back it is** (at least 1); in the outputs it is its number.
- A reader refuses widths that don't fit, wires that aren't before, and bytes behind the end. So a circuit has one file.
- Inputs that nothing uses stay, so the shape can be read off.

### 4.3 For groups (`circuit-mixed-v1`): what the split engine takes

The gates of [PRIVATE_COMPUTE_PHASE2-4.md](PRIVATE_COMPUTE_PHASE2-4.md) §5.2, on words of `k` = 1, 32 or 64 bits:

| Byte | Step | After `k` | Gives |
|---|---|---|---|
| 1 | `lin` | add, count, each: factor, wire | `add + Σ factor · wire mod 2^k` |
| 2 | `dot` | count, each: wire, wire | `Σ x · y mod 2^k` |
| 3 | `split` | wire | `k` wires of one bit, lowest first |
| 4 | `join` | count, each: place (a byte), wire | `Σ bit · 2^place`. Places go up, and may leave some out |

The file begins with `"clgmix01"` and is otherwise built like §4.2. An output is: width (a byte), count of wires, their numbers.

- **Inputs** of 32 and 64 bits are one wire, others as many wires of one bit as they have. **Outputs** are one word, or one bit for each place, also for 32 and 64 bits. Opening bits costs less than joining them first.
- **Layers** aren't written down: one more than the highest layer among a step's wires, for `dot`, `split` and `join`; the same for `lin`.
- Products that are only added become one `dot`. Two words are compared for equality with one `split`. A choice between two words is one `join` of a bit and one `dot`.
- `Mixed::cost` counts. Prices for each scheme are the engine's.

**Two things for the engine's builder.** (a) A `join` can have fewer bits than `k`. (b) Going from 64 to 32 bits takes a `split` and a `join` now, though in both sharings every seat could do it alone. A step `low` would save that.

### 4.4 In bits

`bristol` writes XOR, AND and INV in "Bristol Fashion": each value lowest bit first, two helper wires (0 and 1) behind the inputs. `few` has the fewest ANDs; `flat` the fewest rounds.

### 4.5 For encrypted bits (`circuit-keyed-v1`)

What [HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md) evaluates. There an XOR takes as long as an AND, a gate of three inputs as long as one of two, and turning a bit around nothing.

| Byte | Gate | Gives | Bootstrappings |
|---|---|---|---|
| 1 | `Most` | 1 where at least two of the three are | 1 |
| 2 | `Odd` | 1 where one or all three are | 1 |
| 3 | `Pick` | the second where the first is 1, else the third | 2 |

- **Wires:** the bits of all inputs, each input lowest first, then one for each gate.
- **A bit that is taken** is a number: 0 and 1 are known bits; any other is twice how many wires back it is, and one more if it is turned around. For a gate that counts from the gate's own wire, for outputs from behind the last one.
- **The file:** `"clgkey01"`; the count of inputs, and the width of each (a byte, 1 to 64); the count of gates, and for each its byte and three bits; the count of outputs, and for each its width and its bits, lowest first. Counts and bits are LEB128, no longer than needed and at most five bytes.
- **Adding** takes two gates a bit, comparing one. Products reduce three rows to two until two are left. Gates that are the same, or that no output needs, are left out.

## 5. What is proved, and what is tested

| Statement | By |
|---|---|
| If there is a circuit, the program goes the same way and uses the same memory for every secret, and the circuit gives its result | **Lean, over a model** of the interpreter: `same` and `nothing_shown` in `rust/secret/proof/SecretPrograms.lean` |
| A program that branches on a secret has no circuit | the same file (`refused`, one program); `tests/refused.rs`, one test for each kind of steering |
| The Rust interpreter is that model | **not proved.** Charon and Aeneas translate every function of `wires`; eleven functions of the standard library come out as axioms, so `check.sh aeneas` still fails, and no law is proved over the translation |
| Each simplified gate gives what the gate gives (the proof's premise) | **tested:** 3,000 random graphs, each on all 512 inputs |
| The interpreter does what WebAssembly does | **tested** against wasmi: every instruction, and 400 random programs |
| The mixed form, the bits and the keyed form give what the gates give | **tested** on all of the above, and each gate on all inputs up to 5 bits |
| Chronolog's frontend reads modules rightly | its own tests |
| MP-SPDZ and the split engine read the files as we do | **open:** packages 3B and 3G |
| The early check finds every leak | **not claimed** |

**A circuit hides nothing by itself.** That its gates show nothing is the engine's part. What a circuit's size says about the public input is public.

**A trusted run is not constant in time.** Engines and processors may do what they like with WebAssembly.

## 6. Compiling as a derivation

The compiler reads files, writes one, and uses no clock and no random numbers. Built for `wasm32-wasip1` it is the program of a derivation `circuit = derive(compiler, module, shape)`. Whoever doubts a circuit compiles again and compares bytes.

**The pinned module** is `@chronolog/derivations/secret-compiler.wasm`, and the programs of `rust/secret/programs` are `secret-programs.wasm` beside it. `node tools/build-secret-wasm.ts` builds both, with the same bytes in any folder, and `--check` tells whether they are what the sources give.

*Not built:* the profile names in the derivation tables, and the command that joins them.

## 7. Checks

```sh
rust/secret/check.sh                                # programs, tests, clippy, the compiler for WASI, the proof
AENEAS=<folder of charon and aeneas> rust/secret/check.sh aeneas
node tools/build-secret-wasm.ts --check             # the modules in @chronolog/derivations
```

The program tests need the example module, which `check.sh` builds first.

## 8. What comes next

1. Aeneas on `wires`, and `same` over the Rust itself. Before value rests on a compiled program.
2. The rules of `Wires::gate` and the gadgets of `word.rs` in Lean, for every width.
3. A form for repeated bodies. Without it, long loops make long files.
4. Narrower arithmetic: a 64-bit sum of 32-bit numbers is 64 bits wide throughout.
