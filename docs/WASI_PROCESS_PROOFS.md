# WASI process proofs

A process proof shows that one `wasi-proc-v3` run happened: that this module ran from this invocation over this input, saw exactly this of the
drive, log and accounts, and gave this output and these durable effects with this much fuel. A device checks the proof instead of running the command, and
takes the result as the answer to a derivation.

There is one proof system, ours ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)). It proves the instructions of WebAssembly as they are, with hashes and
binary fields only. **It has had no outside review yet.** Whoever takes such a proof trusts our construction and our code.

This page says what a run is as a statement, what a certificate holds and what is checked. The other pages:
[runs with files and several programs](WASM_NATIVE_PROCESSES.md), [one proof for long and for many runs](WASM_NATIVE_FOLDING.md), [jobs in slices](WASM_NATIVE_JOBS.md), and
[what we claim and on what it rests](WASM_NATIVE_SECURITY.md). What a run does is written in Rust, too, as the measure for all of this: [`proofs/system`](../proofs/system/README.md).

## The statement

A run is stated by 16 fields, and a proof shows one hash over them: the run's name
([RUN_STATEMENT.md](RUN_STATEMENT.md)). A process run fills the fields so:

| Field | Its bytes |
| --- | --- |
| `program` | Blob DAG root of the root module's bytes, also when the descriptor names a package |
| `rules` | `wasi-proc-v3.2 chronolog-wasm-rules/v3`: what is refused, its fuel, its call depth, its NaNs, its outcomes ([WASM_RULES.md](WASM_RULES.md)). No proof names the bytes that an engine makes of a module |
| `args`, `input` | the arguments, and standard input as it is |
| `environment` | the time, the intent id, and the variables that the program sees, each once, after the root package's tool defaults. Every run begins in `/`, so there is no directory to name |
| `grants` | JSON of what it may do besides: `packages`, `executables`, `programLimits`, `queriesLog`, `writes`. Empty: nothing |
| `limits` | the most fuel and memory |
| `place` | what the run is for. Empty for a derivation |
| `outcome` | how it ended, the exit code and the signal |
| `stdout`, `stderr` | as they are, text or not, also where the output has them by reference |
| `effects` | JSON of what a replica applies: the staged `commands` and topic `writes`, and `cwd`, the directory in which the first process ended, if that is there and not `/`. `byReference`: which of `stdout` and `stderr` the output names by their blob's root. Empty: nothing |
| `reads` | JSON of the read set that the run observed, for every outcome: `entries`, `dirs`, `log`, `users`. Empty: nothing |
| `state` | empty: a process leaves nothing behind but its effects |
| `fuel` | all of it (the limit when exhausted, 0 when rejected), and how much of that was for instructions |
| `given` | each other proof that the run took: what its program is known by, and the SHA-256 of the proved run's name |

The JSON has its keys in UTF-16 order, only those that say something, and strings as `JSON.stringify` writes them. A public run has a salt of 32 zero bytes, so
everybody can open all of its fields. A run with another salt is [hidden](#hidden-runs).

A program that throws or catches is named, as `program` and in `executables`, by the plain Wasm that the
runtime runs in its place: what `lowerWasmExceptions` makes of it (`wasiProcessProofModule`). Neither
the runtime nor a proof runs exception instructions. The certificate says so in that executable's
`lowering`, `chronolog-wasm-exception-lowering/v1`. A checker makes the module from the program's own bytes
with that lowering again and refuses one that differs (`WASI_PROCESS_EXECUTABLE_MISMATCH`), or a lowering
it does not have (`WASI_PROCESS_LOWERING_UNKNOWN`). `verifyWasiProcessProof` alone checks no program: it
says what module ran. A program with threads is named likewise, by what `lowerWasmThreads` makes of it
(`chronolog-wasm-threads-lowering/v1`), and one with both by the two names in the order in which they are
applied, joined with `+`. Every other program is named by its own bytes.

`grants` names every program that the run resolved (`executables`: the package reference, the binary name, the wasm blob root, the tool environment and the
package's `tool.limits`). `programLimits` are those of the root package, which bound the run's first program, and `writes` the topics that the run may write.

`limits` of a program and `programLimits` appear only when a package sets them. A program's effective limits follow
from these and the descriptor's caps ([Program limits](WASI_PROCESSES.md#program-limits)): the
reference engine meters each program with its own memory maximum and runs it within its own
fuel budget, so a `SIGXCPU` status in a proven run is proven too. `fuel` counts the whole
run's, also when the root has a budget of its own, and what a child used before it trapped:
the parent's counter is brought up to date however a child ends, as the runtime does.

The drive is a committed prolly tree, bound through the read set: each entry
the run opened, stat'ed, listed or deleted, with the digest of what it saw (`vfsEntryDigest`:
kind, inode, version, mode, size, page root, target and mtime), and each listing with the digest
of its child names. A run that moved a directory in `/mnt`, or tried to, also says whether there was a drive at all (`mountedDrive`): without one that
is refused, and no path shows it. A replica checks the read set against its own drive the same way it checks
a replayed run's (`validateWasiProcV3Reads`, prolly lookups without Wasm). The effects are the
staged commands and writes, which the reducer applies as it does for an executed run.

`runWasiProcessForProof()` runs a process with the ordinary runtime and returns the run (its `fields` and their names, `stated`), the output, the
observed read set and the witness for the prover (`chronolog-wasi-proof-input/v4`):
- the committed drive entries and listings the run observed;
- the nodes of the store that it opened, of the drive's files in pages and of its packages;
- the recorded log and SQL answers;
- the account lookups.

It refuses (`WASI_PROCESS_NOT_PROVABLE`) a run that called an import outside the profile, or got a
topic answer whose key order is not canonical. It meters the root
instance of the last attempt, so fuel stays exact when the runtime restarts a run to fetch a
topic answer.

## The provable host (`posix/v1`)

`chronolog-wasi-proof-core` ports the runtime's host to Rust, bit for bit:
- **Process calls:** argument, environment, clock and random calls.
- **Files:** standard streams; the `/` preopen; `/dev` (`null`, `zero`, `full`, `stdin`,
  `stdout`, `stderr`); `/tmp`; `/pkg/<name>`.
- **The `/mnt` drive** (`vfs.rs`, the `DemandVfs` port): open, read, write, seek, truncate,
  stat, readdir, mkdir, unlink, rmdir and rename over the committed entries, with the overlay
  and staged commands. Files are read from the witness and every node is checked against
  its CAS hash, so a forged witness gives no proof (`WITNESS_FORGED`).
- **`chronolog_proc`:** `sha256`, `sha1`, `last_out_len`, `read_last_out`, `user_lookup`,
  `topic_write`, `log_query`, `sql_query`, `source_query`, `sql_exec`, `source_push` and
  `spawn`. Answers come from the witness and are recorded in the read set exactly as the
  runtime records them.
- **`wasi_ext`:** `pipe`, `dup2`, `posix_spawn` (all file actions), [scripts](WASI_PROCESSES.md#scripts) whose interpreter is a package's program, the directory, umask, blocked and ignored signals and close-on-exec of a process, `fork`, `waitpid`,
  `proc_ids`, process groups and sessions, `sig_next`, `tty_get` and `tty_set`, FIFOs, sockets with the descriptors that go over them, shared maps, `fd_stat`,
  `path_stat`, `path_chmod` and `fd_chmod`, file locks, and signals between processes.
  A job that `chronolog_proc.spawn` runs inside its call may have others inside it in turn, up to the runtime's bounds:
  64, and 1,024 units of call depth for all that wait, 8 more for each. Both sides count the same units (`Instance::call_depth`, `frameUnits`).
  The processes of a job take turns as in the runtime: `schedule.rs` is `process-schedule.ts`, and `sockets.rs` the sockets
  of `wasi-ext.ts`, call for call ([WASI_PROCESSES.md](WASI_PROCESSES.md), "Who runs").

Host fuel charges, the fuel global synchronization, the order of range faults and the trap
classification follow `wasi-proc-v3.ts`. A child's trap ends only the child, by a signal. That of the first process ends the run, classified with
its own globals: `fuel_exhausted` when the fuel global is at or below zero,
then `stack_exhausted` above the weighted depth 65,536, else `trapped`. A call the profile does not
cover ends the proof (`UNSUPPORTED_IMPORT`): nothing is proved rather than something different.
The metering rewriter is ported as well (`meter.rs`), so the fuel is the same number everywhere.

This Rust code is compiled to WebAssembly and runs inside of the proof, as a trusted module beside the program. So a proof goes by the same text as the reference that is compared
with the runtime. `proofs/system/cases.json` pins the compared runs: a scenario (module, drive files, packages, accounts, topic answers, invocation) with its witness and the
name that the runtime gives the run. `wasi-process-proof.test.ts` checks the runtime against them, and the tests of `proofs/system` and `proofs/wasm-native` the reference and the prover.

## Certificates

A proof and what is shown of its run are public blob DAGs named by reference, so a certificate is small and its blobs travel as CAS nodes:

```ts
{
  format: 'chronolog-wasi-process-proof/v3',
  proof: {
    profile: 'wasm-native/v1',
    engine: 'program' | 'hidden-program',
    image: string,                   // the program's hash, or what a hidden one is known by
    modules?: { module, exceptions? }[], // the other programs and libraries of the run
    verifierRef: string,             // the pinned verifier (WASM_NATIVE_CHECKER_CAS_REF)
    receiptRef: string,              // the proof
    batchRef?: string,               // of one proof for many runs: the list of them
  },
  runRef: string,                    // the run as it is handed over: its 16 leaves, and the fields that are open
}
```

`putWasiProcessProof(cas, { proof, run })` puts the blobs and gives the certificate, and `wasiProcessProofBundle()` the self-contained form `{ certificate, blobs }`. The other options are for what isn't usual: `open`
for a hidden run, `hiddenProgram`, `modules`, and `batch`. A public run is handed over with all fields open but `input`, which can be long and which an adopting replica has anyway.
The certificates of a hidden run and of a public one have the same form.

`verifyWasiProcessProof(cas, certificate)` checks, in this order:
1. the certificate's form and the pinned verifier's reference;
2. the leaves, and each open field against its leaf;
3. `place`, which has to be open and what the caller expects (default: nothing), `rules`, which have to be this device's, and each other field that the caller expects;
4. the program: the one that the run opens, or a hidden one that the caller trusts (`hiddenPrograms`);
5. last, the proof for the run's name, with the pinned verifier under the caller's fuel meter. Of a batch, that the run is in the list, and the proof of the list once for all its runs.

No step takes a caller callback. What it returns has only the fields that were opened: a caller that needs another one refuses.

| Option | |
| --- | --- |
| `place` | what the caller takes the proof for. Default: nothing |
| `expect` | fields as the caller expects them |
| `hiddenPrograms` | what the hidden programs are known by that this device takes proofs of ([Hidden programs](#hidden-programs)) |
| `moduleRoots` | roots of modules that are too large for the verifier to make them itself ([Checking one](WASM_NATIVE_PROOFS.md#checking-one)) |
| `fuel`, `verifiedBatches` | the caller's meter, and which batches it has checked already |

None is needed for an ordinary proof. In a session, `modules.derive.processProofs` takes `hiddenPrograms` and `moduleRoots`.

## Hidden runs

A run with a salt (32 random bytes, new for each run) is hidden. Its proof says that *some* program ran by these rules and has this name. Which one, on what, how it ended and what it took stay
with the run's owner, field by field.

- **Opening.** Whoever gets a field's key and bytes can check them against its leaf, and learns nothing of the others. Whoever has the salt can open all of them, so the salt
  stays with the owner. A salt used twice shows which fields of the two runs are equal.
- **To show less than a field**, a program that everybody may know runs over the field and prints what may be known: its `program`, `stdout` and `outcome` are opened, its `input` is not.
- **`rules`** names the rules that the run went by, and is always open. Whoever checks a proof has one name of them (`PROCESS_RULES`), and a run by any other is refused (`WASI_PROCESS_RULES_MISMATCH`). The verifier has the name in it as well.
- **`place`** says what the proof is for, and is always open. A proof made for one use is refused for another. To accept a proof once only, a checker puts
  something new into it, for example the digest of its own question.
- **How well it hides.** The proof's tables are masked and every number that the prover says is hidden under a random one. The construction is ours and nobody outside has reviewed it ([For reviewers](WASM_NATIVE_PROOFS.md#for-reviewers)).
  Not hidden: that a run of these rules was proved, its `place`, the class of its size, and to whoever watches the prover, how long it took. The prover itself sees everything: a run stays hidden only from those it is not proved by.

### Hidden programs

A run with files or other programs has a proof only with its programs in the open. A program that uses only its arguments, input and outputs can stay hidden, too. It is known by a commitment then, and the proof of the run
doesn't show that this is of a real module, or of the one that the run names. The proof of its translation does ([What a proof says](WASM_NATIVE_PROOFS.md#what-a-proof-says)). No certificate carries one yet.
So a device refuses the run (`WASI_PROCESS_PROGRAM_UNTRUSTED`) unless it is told in `hiddenPrograms` that the commitment is a good one.

### Runs that take other proofs

A run may call `chronolog_proc.zk_verify(proof, run, knownBy)` or `zk_verify_module(proof, run, module)`. `run` is the proved run's name. The statement names each proof once, in `given`.

- **That there is such a proof, not that the program held it.** So a run that took proofs is no answer to a derivation: `adoptWasiProcessProof` refuses it (`WASI_PROCESS_TAKES_PROOFS`) and the device runs the program.
- **Such a run has no proof itself yet.** The prover doesn't fold the inner proof into the outer one, so the programs that read hidden runs (`run-axioms`, `private-history`, `root-follows`, `kept-code`) run, and their runs can't be shown to others yet. What they are for is in [HIDDEN_CODE.md](HIDDEN_CODE.md).
- **Only proofs that hold.** Nothing shows that there is no proof. Where a device would answer 0 or -3, the run isn't provable (`WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify`).
- A program that is to be believed prints or checks the `place` of what it took.

## Adoption

A `DerivationTable` with `proofs` takes a proven answer for a `wasi-proc-v3` derivation
instead of running it, under every policy (no signer is trusted; basis `proven`).
`adoptWasiProcessProof()` makes the run's question again from the descriptor and the inputs on this replica, and takes only a proof whose name
has that question:
- every program in `grants` must resolve to the same module, tool environment and limits in this CAS;
- the root program must be the descriptor's;
- the salt is zero and `place` empty;
- output, effects and read set must be open.

What the output names by reference, the device must have or get before it takes the answer: stdout and stderr stand in the run itself, a file or a list of files
comes from whoever proved the run (`WasiProcessRun.made` names what to publish, with the content that the run made and its topic writes name). Without it the proof is passed over (`WASI_PROCESS_CONTENT_MISSING`).

The table then validates the observed read set against the request's context, as it validates a
claimed one. The answer's read set is what executing it reports (the observed set, for a rejection
too), so executing and adopting replicas store the same roots. A proof that does
not bind or verify is reported (`onProofRejected`) and the derivation resolves as before: an
executing replica runs it, and a claims-only replica waits.

## The verifier

It is one WebAssembly module without imports (`packages/materializer/assets/wasm-native-checker.wasm`), pinned by its hash and by that of its sources, and metered like any other code of a log. Every log's registry names it as
`wasm-native`. `node tools/build-wasm-native-checker.ts` builds it, and [WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md#checking-one) says what a check takes. `tools/test-process-proofs.ts` checks the committed proofs with the same fuel in Node, Chromium and workerd.

It loads with the first proof, and no other page or run loads it. A runtime that compiles no WebAssembly by itself (workerd) is given the module: `installProcessProofVerifier(module)` from `@chronolog/peer-session/proofs`, with
`@chronolog/peer-session/wasm-native-checker-metered.wasm`. Where it can't be loaded, that is a fault of the device: nothing is decided, and a fold tries again by itself.

**Inside of a process.** To interpret the verifier there would cost more than the default budget of 500 M fuel. So the runtime has `chronolog_proc.zk_verify` and `zk_verify_module`:
- they run the pinned verifier natively on a budget of its own (`ZK_VERIFY_BUDGET`, 4 M units, of which a proof takes about 440,000), so the verdict is a function of the bytes;
- a call costs `ZK_VERIFY_FUEL`, 20 M, and the host's charge for each byte;
- the answer is 1 (valid), 0 (invalid), -2 (bad arguments) or -3 (over the fixed budget);
- `zk_verify_module` takes a run's one program, or, where the proof is of more, all that the check takes (`packages/materializer/src/zk-verify-of.ts`): the other modules of a run with files or programs, whose roots the verifier
  makes, at 20 M more for each, and the list of a proof for many runs. There is no list of roots here, so a run with a module that the verifier has no room for is not checked inside.

`proofs/system/zk` is the `zk` command that Chronolog OS installs as `/pkg/zk`. With it a reducer can check a proof file in its drive, as a shell does, and every replica folds the same verdict.

A program outside of a log checks a run that somebody hands it with `verifyWasiProcessProof` from `@chronolog/peer-session/proofs`. It names the `place` it takes the proof
for and the fields it expects, and reads the open ones with `wasiProcessOutput` and `wasiProcessFuel`.

## What has no proof

Such a run is refused by name, and never proved differently. What the prover itself doesn't do yet is in [WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md#what-a-proof-says).

- **Files of packages** in an unusual form (`package_form`, `package_both`).
- **Imports outside the profile:** `deflate_raw` and `inflate_raw`, `zk_verify`, and non-integer JSON numbers in topic answers. A program
  may import them: the run has no proof once one is called.
- **A program started by reference** that is no package of the run (`program_by_reference`).
- **Long turns** of a program that the runtime may be unable to stop ([proofs/system](../proofs/system/README.md#turns)).
- **Jobs whose order isn't known.** One in which a program starts another or waits that the runtime may be unable to stop
  there (`may_run_whole` in `admission.rs`): with passive segments, reference values, several tables or very large functions.
- **Terminals and stopped processes.** A run that opens a terminal (`/dev/ptmx`), in which a
  signal stops a process or drops one that is queued.
- **Exchanges with the outside.** A run that opens `/dev/http`. One that only looks at it or at a terminal's device, or lists `/dev`, has a proof.
- **Watching files, waiting for many descriptors, and holding a place.** A run that calls `watch_open`, `event_open`, `sig_open`, `epoll_open` or `path_hold`.
- **Bounds of the runtime that a proof doesn't follow.** A `posix_spawn` or exec
  of a program that cannot start (or, in jobs that `chronolog_proc.spawn` runs inside one another to the limit, of one that cannot stop), a file's time before 1970, and a run that may hold more than 1 GiB in files, past which the runtime counts what is held. Each page that
  is written counts as a new one, so 16,000 writes to one file may be too many.
- **What is in `/proc`**: its listing, and every path below it. The directory itself (its stat, and its name in the listing of `/`) is the same in every run, and has a proof. And of [the log as files](../proofs/system/README.md#the-log-as-files) `/sys/procs` and `/sys/info.json`.
- **Libraries.** A run in which a library is refused for what it holds, but for one that waits or wakes by itself
  (`refused (WASM_MODULE_REJECTED:side_atomic_wait)`), or in which one takes a function for one of another type: the runtime may load such a library, or say something else in `dlerror`. Nor
  one in which a constructor waits or starts a process, asks for its children while another process or thread could run, or calls deeper than 504 units,
  or a process forks after it asked the linker for anything. An `aligned_alloc` that the linker calls is like a constructor.
- **Programs** with a feature of Wasm that only
  some engines have (`wasm_features`), one over the compile budget (`module_too_complex`), and one whose
  `_start` takes a floating-point number (`start_float`): an engine passes a NaN with bits of its choice. Any
  other program the runtime refuses before it starts is proved to be refused: `admission.rs` checks a
  program as the runtime does, in the same order.
- **Large files and outputs.** A changed file of more than 16 MiB or than the run's
  memory limit (`large_file`), and an output that the runtime
  refuses, too: more than 4 MiB on stdout or stderr, or more than 64 KiB with its files and streams by reference (`large_output`).
- **Many questions.** JSON nested more than 30 deep, a question of more than 1,000,000 bytes, and so many questions, or so late in a
  long run, that the runtime may end it with `wasi:too_many_queries`: about 2,900 in a short run.
- **Broken files.** A drive file whose pages contradict themselves: a page, or a node's child, that
  is not among the links of the node naming it. The runtime answers the read with `EIO`.
- **Large read sets.** What a certificate opens of a run is limited to 16 MiB.
