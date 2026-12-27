# The reference of process runs

What a `wasi-proc-v3` run does and how it is stated, in Rust. The Wasm-native system module is built from here.

- `run-statement`: the form and the name of a run ([RUN_STATEMENT.md](../../docs/RUN_STATEMENT.md)).
- `core`: the system calls, the files, the schedule and the statement, with an interpreter to compare against (feature `reference`).
- `compiler`: Wasm to the register code that the Wasm-native machine takes its lines from, and an executor of it.
- `cases.json`: the cases that the runtime and the reference share. Their programs are in `../wasi/fixtures`.

`proofs/wasi`, with `rust/core/run-statement`, is a frozen copy: the guests and checkers of RISC Zero and SP1 as version 0.9.0 pins them, by the paths and bytes of these files. Nothing in it changes any more. The programs of sealed proofs (`rust/core`) are built from that run statement too, because their receipts name them. Such a guest may refuse a run that this reference states. It never gives the name of a run to another one.

    cargo test --release --features chronolog-wasi-proof-core/reference
