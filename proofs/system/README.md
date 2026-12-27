# The reference of process runs

What a `wasi-proc-v3` run does and how it is stated, in Rust. The Wasm-native system module is built from here.

- `run-statement`: the form and the name of a run ([RUN_STATEMENT.md](../../docs/RUN_STATEMENT.md)).
- `core`: the system calls, the files, the schedule and the statement, with an interpreter to compare against (feature `reference`).
- `compiler`: Wasm to the register code that the Wasm-native machine takes its lines from, and an executor of it.
- `cases.json`: the cases that the runtime and the reference share. Their programs are in `../system/fixtures`, and in `fixtures` those that need this kernel: the older guests go on running theirs. `fixtures/process-state.txt` and `script-lines.json` are what Linux did (`guests/process-state/build.sh --linux`).

Sizes have 32 bits in a guest and 64 here. Each number that becomes one goes through `fit`, which ends the run without a proof if it is too large; `tools/check-proof-casts.ts` finds the casts that don't. What the runtime answers for a large number is compared in 64 bits first.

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

## The log as files

`/src`, `/db`, `/www` and `/sys` are one read-only tree (`log_files.rs`), made of answers of the log (`log.rs`) and of content that they name. The statement names each question with
its answer, as for `log_query`, and an answer names its content by hash, so the statement needs nothing more for these files. A prover hands over the nodes of that content.
`tests/log_files.rs` changes and leaves out each node and each answer: `WITNESS_FORGED`, `WITNESS_MISSING`, or another name.

Refused by name:

- `/proc`, but for its own `stat`, and content by `/sys/cas/<hash>` that the run was not told of.
- A change of what may be written there: `/src` with the right to its topic, and the `exec` and `ctl` files. Commands go through `/dev/chronolog` or `topic_write`. Without the right it is the runtime's error.
- A source directory that is sealed or has another form than a push gives it, and a source topic that answers with an error.
- A run whose fuel ends while a source directory is read. The runtime pays for it on the way, the core after the call.
- A run with the input `chronologFs`, which chooses what these folders show: no statement has a place for it.

## Outputs by reference

`core/src/staging.rs` makes the drive commands that the runtime makes: small files in the command, larger ones as `writeFile { casRef }` or
`{ pageRoot }`, several as one `writeTree`, and where the output would be over its limit all files, deletes and times as lists. The core makes each
reference from the bytes that the run has, by the runtime's own hashes; only a file that the run left as it was keeps the reference by which it was
opened. stdout and stderr that are no text, or too large, are named by their blob's root in the output. The statement has them as they are in their own
fields and says in `effects` (`byReference`) which the output names so, without the root: a hidden run that opens its effects gives nothing to guess its
stdout by.

## Content by hash

A run gets the content that it has heard of, and nobody else (`cas_get`, `cas_put`, `spawn { program }`; [the rule](../../docs/WASI_PROCESSES.md#content-by-hash)). The
core makes the list of it (`Shared::heard`) from the arguments, the environment and the packages, from the answers of the log as they come, from the links of the
nodes that the run got, and from what it kept. The prover hands over the nodes and says nothing about that list: one that leaves a node out has no proof, one
that adds a node changes nothing, and a node with other bytes or links has another hash. `tests/content.rs` tries each.

A program that a run starts by its reference has to be one of the run's packages, since the statement says only of these what they are (`program_by_reference`).

## Turns

A process that has used 100,000,000 fuel in one turn makes way for others that could run. The runtime can stop it only at the head of a loop or at the beginning of a function that may run long, once what comes next is paid for. `core/src/stops.rs` says where these places are, for the reference and for the compiler alike:

- The compiler keeps them with each function (`CompiledFunc::asks`). Its executor stops there.
- The interpreter can stop only in a call. So the metered program has one at each of these places, which it makes once its fuel is down to where the turn ends (`meter::instrument_asking`). It costs no fuel.
- The interpreter can't copy a process, so a copy repeats what its parent did. For a cut it is told how much fuel the parent had used since its last call, and what the parent took over from shared memory as its next turn began.

If somebody else sees how far a process has come, the place of the cut is in the run's name: the cases `posix-long-turns` and `threads-long-turns` get another name if the turn is one round of the loop longer or shorter. A program that the runtime may be unable to stop is refused if it computes for that long while others wait (`posix-long-turn-whole`).

`proofs/wasi`, with `rust/core/run-statement`, is a frozen copy: the guests and checkers of RISC Zero and SP1 as version 0.9.0 pins them, by the paths and bytes of these files. Nothing in it changes any more. The programs of sealed proofs (`rust/core`) are built from that run statement too, because their receipts name them. Such a guest may refuse a run that this reference states. In one kind of run its interpreter differs from the runtime: a process that forks after another process has written into memory that they share. The copy there has the memory as it was before (`posix-shared-then-fork`). Its proofs are of runs by the earlier rules, which are not taken any more.

    cargo test --release --features chronolog-wasi-proof-core/reference
