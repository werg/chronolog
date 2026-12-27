# The reference of process runs

What a `wasi-proc-v3` run does and how it is stated, in Rust. The Wasm-native system module is built from here.

- `run-statement`: the form and the name of a run ([RUN_STATEMENT.md](../../docs/RUN_STATEMENT.md)).
- `core`: the system calls, the files, the schedule and the statement, with an interpreter to compare against (feature `reference`).
- `compiler`: Wasm to the register code that the Wasm-native machine takes its lines from, and an executor of it.
- `cases.json`: the cases that the runtime and the reference share. Their programs are in `../wasi/fixtures`.

## Files of packages and of the drive

A run reads the files of the packages that its statement names: `/pkg`, and with `processes` also `/bin` and `/usr` (`packages.rs`, the runtime's `PackageMounts`). A prover hands over the nodes of the store that the run opened, each with the hash it claims (`content.rs`). A node is hashed when it is first looked at, and never twice. So of a package only its own node counts, a library's list once a path below `lib` is asked for, and of a long file the 64 KiB parts that were read. Files of the drive are read the same way, in pages or as a blob (`ref`), and an entry's digest binds the time that a program gave it (`mtimeNs`).

| What a prover hands over | What happens |
| --- | --- |
| Other bytes than those under a hash, a file of another package, a package's node without a file it has | `WITNESS_FORGED` |
| Nothing for a file, or for a package, that the run looks at | `WITNESS_MISSING`: it can't pass for a file that isn't there |
| A package with a path that leads out of it, a file that its links leave out, a library that is no tree, a node that is no package | `package_form` |
| A package in which one path is a file and a directory | `package_both` |
| A list below `/usr` in a run without `packageInodes`, whose inodes go by the order in which files were opened | `package_inodes` |
| Another version of a package | Another name, also when the run sees no difference |

A package that holds no program can't be started (`NOEXEC`), and its node shows it. `tests/packages.rs` has each of these.

The recorder in `packages/materializer` hands over these nodes from the version after 0.9.0.

`proofs/wasi`, with `rust/core/run-statement`, is a frozen copy: the guests and checkers of RISC Zero and SP1 as version 0.9.0 pins them, by the paths and bytes of these files. Nothing in it changes any more. The programs of sealed proofs (`rust/core`) are built from that run statement too, because their receipts name them. Such a guest may refuse a run that this reference states. It never gives the name of a run to another one.

    cargo test --release --features chronolog-wasi-proof-core/reference
