# WASI process proofs

Status: implemented for the `posix/v1` profile of `wasi-proc-v3`: drive, pipes, child processes
and recorded reads. See [What is not covered](#what-is-not-covered).

A process proof is a RISC Zero receipt that one `wasi-proc-v3` run happened. The receipt says
that this module ran from this invocation over this input, observed exactly this read set of the
drive, log and accounts, and produced this output and these durable effects with this much fuel.
A verifier checks the receipt instead of re-running the command, and a replica adopts the result
as a derivation answer. What a run does is in Rust in [`proofs/system`](../proofs/system/README.md). The guests of RISC Zero and SP1 are in
[`proofs/wasi`](../proofs/wasi/README.md), with a copy of it that stays as version 0.9.0 pins it. The statement,
witness and certificate code is in
[`wasi-process-proof.ts`](../packages/materializer/src/wasi-process-proof.ts).

## The statement

A run is stated by 16 fields, and a proof shows one hash over them: the run's name
([RUN_STATEMENT.md](RUN_STATEMENT.md)). Every engine makes the same name for the same run. A process run fills the fields so:

| Field | Its bytes |
| --- | --- |
| `program` | Blob DAG root of the root module's bytes, also when the descriptor names a package |
| `rules` | `wasi-proc-v3.2 chronolog-wasm-rules/v3`: what is refused, its fuel, its call depth, its NaNs, its outcomes ([WASM_RULES.md](WASM_RULES.md)). No receipt names the bytes that an engine makes of a module |
| `args`, `input` | the arguments, and standard input as it is |
| `environment` | the time, the intent id, and the variables that the program sees, each once, after the root package's tool defaults. Every run begins in `/`, so there is no directory to name |
| `grants` | JSON of what it may do besides: `packages`, `executables`, `packageInodes`, `processes`, `programLimits`, `queriesLog`, `writes`. Empty: nothing |
| `limits` | the most fuel and memory |
| `place` | what the run is for. Empty for a derivation |
| `outcome` | how it ended, the exit code and the signal |
| `stdout`, `stderr` | as they are, text or not, also where the output has them by reference |
| `effects` | JSON of what a replica applies: the staged `commands` and topic `writes`, and `cwd`, the directory in which the first process ended, if that is there and not `/`. `byReference`: which of `stdout` and `stderr` the output names by their blob's root. Empty: nothing |
| `reads` | JSON of the read set that the run observed, for every outcome: `entries`, `dirs`, `log`, `users`. Empty: nothing |
| `state` | empty: a process leaves nothing behind but its effects |
| `fuel` | all of it (the limit when exhausted, 0 when rejected), and how much of that was for instructions |
| `given` | each other proof that the run took: the image, and the SHA-256 of the journal |

The JSON has its keys in UTF-16 order, only those that say something, and strings as `JSON.stringify` writes them. A public run has a salt of 32 zero bytes, so
everybody can open all of its fields. A run with another salt is [hidden](#hidden-runs).

**The journal** of a proof is the run's name, 32 bytes. If the run could take other proofs without naming their image, the image that it was told follows, 32 bytes more
([Runs that take other proofs](#runs-that-take-other-proofs)).

A program that throws or catches is named, as `program` and in `executables`, by the plain Wasm that the
runtime runs in its place: what `lowerWasmExceptions` makes of it (`wasiProcessProofModule`). Neither
the runtime nor a guest runs exception instructions. The certificate says so in that executable's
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

`runWasiProcessForProof()` runs a process with the ordinary runtime and returns the statement, the
journal its proof must commit, the observed read set and the witness the guest opens
(`chronolog-wasi-proof-input/v4`, which every prover reads with `chronolog_wasi_proof_core::request`):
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
  and staged commands. Page files are read from the witness and every node is checked against
  its CAS hash, so a forged witness stops the guest (`WITNESS_FORGED`).
- **`chronolog_proc`:** `sha256`, `sha1`, `last_out_len`, `read_last_out`, `user_lookup`,
  `topic_write`, `log_query`, `sql_query`, `source_query`, `sql_exec`, `source_push` and
  `spawn`. Answers come from the witness and are recorded in the read set exactly as the
  runtime records them.
- **`wasi_ext`:** `pipe`, `dup2`, `posix_spawn` (all file actions), [scripts](WASI_PROCESSES.md#scripts) whose interpreter is a package's program, the directory, umask, blocked and ignored signals and close-on-exec of a process, `fork`, `waitpid`,
  `proc_ids`, process groups and sessions, `sig_next`, `tty_get` and `tty_set`, FIFOs, sockets with the descriptors that go over them, shared maps, `fd_stat`,
  `path_stat`, `path_chmod` and `fd_chmod`, file locks and, where the descriptor sets `processes`, signals between processes.
  The processes of a job take turns as in the runtime: `schedule.rs` is `process-schedule.ts`, and `sockets.rs` the sockets
  of `wasi-ext.ts`, call for call ([WASI_PROCESSES.md](WASI_PROCESSES.md), "Who runs"). A process that waits is a
  suspended call of the interpreter. It cannot copy one, so a forked process runs its program again up to the `fork`
  with the answers its parent got.

Host fuel charges, the fuel global synchronization, the order of range faults and the trap
classification follow `wasi-proc-v3.ts`. A child's trap ends the whole run (with `processes` only the child, by a signal), classified with
its own globals: `fuel_exhausted` when the fuel global is at or below zero,
then `stack_exhausted` above the weighted depth 65,536, else `trapped`. Where the guest itself has no room for a program's
frames, nothing is proved. A call the profile does not
cover stops the guest (`UNSUPPORTED_IMPORT`): nothing is proved rather than something different.
The metering rewriter is also ported (`meter.rs`), so every engine runs the same metered program
and the fuel is the same number everywhere.

## Two engines, one journal

**Reference** (`guest/src/bin/wasi-reference.rs`). One pinned image proves any `posix/v1` run,
children included: the guest receives the root module and every executable, hashes each into its
blob DAG root, meters and validates it, and interprets it with wasmi (2.0.6, portable dispatch).
The image id never changes with the module, so verifiers pin a single image.

**Jet** (`guest-jet`). The metered module is translated ahead of time to C with wasm2c and
compiled for RV32IM with clang, then linked into a guest that shares the host, outcome mapping
and journal code with the reference. A jet runs one module, with every process
of it: copies by `fork`, and starts of the same module by `posix_spawn` or `exec`. A run that starts another module is
refused in a jet and proved by the reference image, as is a run whose root package limits its
memory below the descriptor's cap (the jet is built for the cap). The image id is bound to the translation:
- the module's blob DAG root and `maxMemoryBytes` are constants in the binary;
- the translator pin (`chronolog-wasi-jet-translator/v2`) is a digest over the wasm2c binary and
  version, the clang and llvm-ar binaries, the wasm2c flags, and every file of `proofs/wasi`
  the jet guest compiles: its source, lockfile, jet runtime and vendored headers, and the core
  crate's sources (`chronolog_wasi_proof_core::sources`). `chronolog-wasi-prover translator`
  prints it and the build pins it as `WASI_PROCESS_JET_TRANSLATOR`. The build also pins the
  digest of those files as `WASI_PROCESS_JET_SOURCES` (`chronolog-wasi-prover sources`), and
  `wasi-process-jet-sources.test.ts` fails when a compiled file changes without the pins being
  rebuilt, so a jet built from other core code is never trusted under an older pin;
- the jet build record (`chronolog-wasi-jet-build/v2`) names the modules it runs, the memory
  limit, the translator pin and the image id. Anyone holding the module rebuilds the jet with
  `chronolog-wasi-prover jet-build` and gets the same image id.

A verifier accepts the reference image always and a jet image only when it trusts the build
record, by rebuilding it or by trusting whoever did (`trustedJetImages`, data). The certificate's
`image` field is a claim and is never trusted by itself.

**Equivalence.** The evidence is differential:
- `proofs/wasi/fixtures/cases.json` pins the compared runs. Each case is a scenario (module, drive files,
  packages, accounts, topic answers, invocation) with the witness and the journal the runtime
  produces. The scenarios include:
  - every outcome, an unprovable import and a `zk_verify` call;
  - drive reads, listings with mtimes, writes, appends, mkdir, rename, unlink, a missing path,
    an unmounted drive and `/tmp` with a working-directory change;
  - two-stage `posix_spawn` pipelines, a failing child, a missing package and nested pipelines
    inside a `chronolog_proc.spawn` child;
  - each rule of the schedule (`processes`, a mode for each): order at a pipe's end, `sched_yield`, two readers of one pipe,
    full pipes, orphans, deadlock, `WNOHANG` and `O_NONBLOCK`, random bytes after a `fork`; and a program that cannot stop;
  - spawn environments;
  - log, SQL and account reads, staged writes, a salted run and fuel exhaustion mid-listing;
  - per-program limits: a child's own fuel budget and memory maximum (a child that traps under
    it, through `chronolog_proc.spawn` and through `posix_spawn`), the fuel a child is started with (either way, and what neither takes), and the
    root's budget;
  - small `no_std` programs (`fixtures/pipeline`): `pipeline` (drive read, pipe, child,
    waitpid, drive write) and `notes` (drive read and write in one module, proved on both
    engines).

  `wasi-process-proof.test.ts` checks the TypeScript runtime produces each journal and witness;
  `reference_matches_the_runtime_journals` checks the native reference engine commits the same
  journal from the witness alone;
- `chronolog-wasi-prover execute` and `prove` recompute the native reference journal for every
  zkVM run and refuse to report a diverging one (`ENGINE_DIVERGENCE`);
- tests refuse these defects:
  - an off-by-one fuel reading, and metering the first attempt instead of the last;
  - a missing profile guard;
  - listings that do not record their children, and an entry digest without mtime;
  - a `zk_verify` call without its fixed charge;
  - adoption that does not bind the executables' tool environments or limits;
  - a statement that leaves out a program's limits, and a root budget's reserve counted as fuel used;
  - a parent's fuel counter left as it was when a child traps (either spawn);
  - a jet build record accepted for a module it does not name;
  - a derivation table or log session that does not hand the verifier to `zk_verify`, and
    derive options that drop it.

## Certificates

Receipts and journals are public blob DAGs named by reference, so a certificate is small and its blobs travel as CAS nodes:

```ts
{
  format: 'chronolog-wasi-process-proof/v3',
  proof: {
    profile: 'risc0-wasi/v1', engine: 'reference' | 'jet',
    verifierRef: string,             // the pinned verifier (RECEIPT_VERIFIER_CAS_REF)
    image: string,                   // RISC Zero image id (claim)
    receiptRef: string,
    jet?: { format: 'chronolog-wasi-jet-build/v2', modules, maxMemoryBytes, translator, imageId },
  },
  runRef: string,                    // the run as it is handed over: its 16 leaves, and the fields that are open
  by?: string,                       // the image that its journal names, if it names one
}
```

Our own proofs ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)) go by the same form and functions, with `profile: 'wasm-native/v1'`, and `engine: 'program'` (`image` is the program's hash, and a bundle has the program in it) or
`'hidden-program'` (`image` is its commitment). A device takes the first without any option, the second only if `trustedJetImages` names the commitment.

The certificate holds no journal: whoever checks it makes the name from the leaves. A public run is handed over with all fields open but `input`, which can be long and which an adopting replica has anyway.
The certificates of a hidden run and of a public one have the same form.

A packet is `{ certificate, nodes }`.
`putWasiProcessProof()` puts the blobs, and `wasiProcessProofBundle()` gives the self-contained
form `{ certificate, blobs }` that `zk verify` reads. `chronolog-wasi-prover prove` writes
`receipt.bin`, `journal.bin`, `output.json`, `reads.json` and `proof.json`;
`tools/wasi-process-proof.ts certify` turns them into a certificate and a bundle.

The proving itself can run on another computer, on any architecture risc0's `r0vm` 3.1.0 is built for:

1. `chronolog-wasi-prover witness request.json dir [--jet jet]` writes `dir/guest.bin` and `dir/guest.input`.
2. There, `r0vm --elf guest.bin --initial-input guest.input --receipt receipt --receipt-kind succinct --po2 19`.
3. `chronolog-wasi-prover prove request.json out [--jet jet] --receipt receipt` checks the receipt against the
   image and the native reference, and writes the same files as a run that proves (`stats.json` then has
   no cycle counts).

The receipt profile (`proofs/wasi/verifier/src/profile.rs`): one succinct
STARK under the pinned recursion root, Poseidon2 only, no fake, composite or Groth16 receipts.
`verifyWasiProcessProof()` checks, in this order:
1. the certificate format and pinned verifier reference;
2. the leaves, and each open field against its leaf;
3. `place`, which has to be open and what the caller expects (default: nothing), `rules`, which have to be this device's, and each other field that the caller expects;
4. the engine: the pinned reference image, or a trusted jet whose build record names the pinned translator and the
   statement's `program` and memory limit, so that both have to be open;
5. last, the receipt for the name, with the pinned verifier Wasm under the caller's fuel meter.

No step takes a caller callback. What it returns has only the fields that were opened: a caller that needs another one refuses.

## Hidden runs

A run with a salt (32 random bytes, new for each run) is hidden. Its proof says that *some* program ran by these rules and has this name. Which one, on what, how it ended and what it took stay
with the run's owner, field by field.

- **Opening.** Whoever gets a field's key and bytes can check them against its leaf, and learns nothing of the others. Whoever has the salt can open all of them, so the salt
  stays with the owner. A salt used twice shows which fields of the two runs are equal.
- **To show less than a field**, a program that everybody may know runs over the field and prints what may be known: its `program`, `stdout` and `outcome` are opened, its `input` is not.
- **`rules`** names the rules that the run went by, and is always open. Whoever checks a proof has one name of them (`PROCESS_RULES`), and a run by any other is refused (`WASI_PROCESS_RULES_MISMATCH`). Our own checker has the name in it as well.
- **`place`** says what the proof is for, and is always open. A proof made for one use is refused for another. To accept a proof once only, a checker puts
  something new into it, for example the digest of its own question.

### Runs that take other proofs

A run may call `chronolog_proc.zk_verify(receipt, journal, image)`, whether it is hidden or public. The guest takes the other proof as an assumption (`env::verify`), and the prover resolves it with that proof's own
receipt. So the run's receipt has the other proof in it: whoever checks it needs neither the other receipt nor its journal, and it is as large as before, however many there were. The witness has the
proofs the run checked (`proofs`), and `chronolog-wasi-prover` checks each of them before it starts. The statement names each once, in `given`.

- **That there is such a proof, not that the program held it.** The guest checks the other proof by what it says and by which image, and never sees its receipt. Anything could have stood in the receipt's place, and a device that runs
  the program would then get 0. So a run that took proofs is no answer to a derivation: `adoptWasiProcessProof` refuses it (`WASI_PROCESS_TAKES_PROOFS`) and the device runs the program. `verifyWasiProcessProof` and
  `zk verify` say what was proved, `given` included.
- **By which image.** Image 0 means the reference image, which a guest can't know of itself. It takes the one it is told, and that is right only if it is the checker's own. So the journal names it behind the
  run's name, and a checker refuses another one. The other proof's journal, if it names an image, has to name the same.
- **A hidden run always names the image**, also if it took no proof: otherwise the journal would tell. A public run names it only if it took one.
- **Only proofs that hold.** No guest can show that there is no proof. Where a device would answer 0 or -3, the run isn't provable (`WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify`).
- **SP1's proofs are taken by SP1's guests** (`allowSp1HostImports`), and RISC Zero's by RISC Zero's. A program names an SP1 proof's key itself, so an SP1 journal is the run's name alone.
- **What a hidden run shows of it.** The receipt ends in the recursion program `resolve` and not in `join`, so it tells that other proofs were checked. How many and which, it doesn't, unless `given` is opened. A program that is to be believed
  prints or checks their `place`.

**What hides, and how far that is known.** The verdict says it (`hiding`), and nothing falls back to something weaker:

| Proof system | `WASI_PROCESS_PROOF_HIDING` | Why |
|---|---|---|
| RISC Zero, reference image | `upstream-claim` | its last proof has random rows (`risc0-circuit-recursion` 4.1.0, `witgen.rs`). Upstream says that it hides and that there is no written proof of that |
| RISC Zero, jet | `upstream-claim`, if the run opens `program` and `limits` | the image is made for one program with one memory, and so names both. A run that doesn't open them is refused (`WASI_PROCESS_JET_MISMATCH`; the prover wants `--public-program`) |
| SP1, compressed | refused | its provers put no random values into the trace. What the receipt opens are values of the run. Its guests refuse a salt (`SP1_PROOFS_DO_NOT_HIDE`) |
| Wasm-native | `own-claim`, if the run opens `program` or its program is hidden, too | tables are masked and every number that the prover says is hidden under a random one. The construction is ours and nobody outside has reviewed it ([For reviewers](WASM_NATIVE_PROOFS.md#for-reviewers)) |

A receipt also names its last recursion program. `chronolog-wasi-prover` cuts a hidden run into at least two segments, so that this is always the same one (`join`, or `resolve` after proofs inside of the run) and doesn't tell the size of a short run.
Not hidden: that a run of these rules was proved, its `place`, and to whoever watches the prover, how long it took. The prover itself sees everything: a run stays hidden only from those it is not proved by.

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

## Verifier

Process receipts verify with Chronolog's one receipt verifier, the import-free library the
TypeScript runtime meters (`assets/receipt-verifier.wasm`, built from `proofs/wasi/verifier` by
`tools/build-receipt-verifier.ts`, its metered form and digests pinned in
`receipt-verifier-artifact.ts`). Every log's registry names it as `risc0`. It takes only
journals of 32 bytes, or of 64 whose second half is the reference image. The reference image is compiled in
(`proofs/wasi/verifier/src/image-id.rs`, `chronolog_zk_verify`), and `chronolog_zk_verify_image`
takes an explicitly named jet image. `tools/build-wasi-process-proof.mjs` pins a new reference image
and rebuilds the checker with it. `tools/test-receipt-verifier.ts` checks the committed receipts
with the same fuel in Node, Chromium and workerd.

`proofs/system/zk` is the `zk` command that Chronolog OS installs as `/pkg/zk`. It checks Wasm-native proofs only ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md#in-a-session-and-in-the-os)).

**In-OS verification.** Interpreting the verifier inside a process would cost more than the
default budget of 500 M fuel. The runtime therefore provides `chronolog_proc.zk_verify` and
`zk_verify_module` (`ZK_VERIFY_FUEL`, a fixed 20 M charge plus the per-byte host charge):
- it runs the pinned verifier natively on a fixed verifier budget (`ZK_VERIFY_BUDGET`, 4 M
  sandbox units; a RISC Zero receipt uses 51,403, a Wasm-native proof about 440,000), so the verdict is a function of the bytes;
- it returns 1 (valid), 0 (invalid), -2 (bad arguments) or -3 (over the fixed budget);
- the verifier is a part of the package (`receipt-verifier-wasm.ts`, over 400 kB), and no option. It
  loads with the first call that needs it, the run starts again once it is there, and no other run
  or page loads it. Where it can't be loaded the call is a fault of the device: nothing is decided,
  and the fold tries again by itself (`log-zk-verify.test.ts`).

So a reducer can run `zk verify` on a proof file in its drive, as a shell does, and every replica
folds the same verdict. A runtime that compiles no WebAssembly by itself (workerd) is given the
module: `installReceiptVerifierModule` from `@chronolog/peer-session/proofs`, with
`@chronolog/peer-session/receipt-verifier-metered.wasm`. `modules.derive.processProofs` only says
which jet images a replica trusts (`trustedJetImages`).

A program outside of a log checks a run that somebody hands it with `verifyWasiProcessProof` from `@chronolog/peer-session/proofs`. It names the `place` it takes the proof
for and the fields it expects, and reads the open ones with `wasiProcessOutput` and `wasiProcessFuel`.

Both
metering rewriters admit the import, so the reference cannot prove a false `module_rejected`
for a module that imports it. A run that calls `zk_verify` is itself provable if the
proofs it checks hold ([Runs that take other proofs](#runs-that-take-other-proofs)).

## Measurements

Cycle counts are exact. Times are upper bounds, since the computers ran other jobs too; those that name
no computer are from one with 16 threads and 30 GB.

**posix/v1 runs**, by the guests before the [run statement](RUN_STATEMENT.md) (reference image `9f1d6665…`,
translator `1e71c1ba…`). Proved on 2026-12-26 with `r0vm` 3.1.0 on 4 threads of an x86-64 computer, without a
graphics card and beside other work. Rows without a time were only executed.

| Run | Fuel used | Engine | User / total cycles | Segments | In all |
| --- | ---: | --- | ---: | --- | ---: |
| `notes` (1.4 KB `no_std` module): drive read, drive write | 1,079 | reference | 1,186,802 / 2,097,152 | 4 (po2 19) | |
| | | jet | 270,843 / 524,288 | 1 (po2 19) | 3 min 01 s |
| `drive-cat` (121 KB Rust `tool` module) | 14,032 | reference | 50,479,252 / 57,671,680 | 55 (po2 20) | |
| | | jet | 869,917 / 1,572,864 | 2 (po2 20) | |
| `pipeline` (1.9 KB module): drive read, pipe, `/pkg` child, waitpid, drive write | 1,449 | reference | 2,773,529 / 4,456,448 | 9 (po2 19) | 34 min 35 s |
| `drive-mv-dir` (121 KB `tool`): a directory moved by reference, then a read through its new path | 16,744 | reference | 50,873,664 / 57,933,824 | 56 (po2 20) | |
| | | jet | 839,524 / 1,572,864 | 3 (po2 19) | 10 min 20 s |

Nearly all of the time is the proof of the segments, and it grows with the total cycles. An ARM computer
with 6 free cores took between a quarter and a sixth of these times for an earlier guest. Peak memory was 4.8 GB at
po2 19 and 9.6 GB at po2 20, and every receipt is about 225 KB. The
`drive-mv-dir` jet proves the one `move` a one-shot run stages for a directory rename.

By the present guests, on GitHub's computers with 4 threads: `notes` 5 min 36 s (268,843 user cycles),
`drive-mv-dir` 11 min 58 s (518,494), `private-balance` 5 min 02 s (193,272) and `bound-code` 14 min 07 s
(1,152,572), all jets. `pipeline` took 38 min 23 s on the reference (2,783,222). Each receipt has 223 KB. The committed receipts are in `proofs/wasi/fixtures/proofs`.
`tools/test-receipt-verifier.ts` names every one that there has to be, and those that the present guests have
yet to prove (`TODO`). Tests that need one of these are `todo` and name it.

**SP1 Hypercube `v6.10.0` RV64IM (`sp1-rv64-wasi/v1`)** — single-pass `#![no_std]` Wasm →
RV64IM compiler (`proofs/wasi/compiler`, with 6-register basic-block operand cache, dead-temp
elision, inlined `GlobalGet`/`GlobalSet` via `globals_base`, 2-instruction natural-alignment fast
path for strict-aligned loads/stores, direct-register `Conv`/`Un`, and 200-module IR-vs-RV64IM
differential fuzzer) plus three reproducibly built `#![no_std]` RV64IM guests
(`tools/build-sp1-guests.mjs`, pinned in `packages/materializer/src/sp1-guest-artifacts.ts` and
gated by `packages/verify/src/receipt-verifier-pins.test.ts`):
- **`wasi-sp1-base`** (`proofs/wasi/sp1/guest-base`): Mode B base host ELF stamped per module in
  0.3–9 ms with zero LLVM, hardware `SHA_EXTEND`/`SHA_COMPRESS` precompile (`sha2-sp1`), zero-copy
  `CHB2` `BundleMetaView`, `CHMH` pre-hashed child executables, `fork()` by copying the state, monotonic bump allocation, and provable recursive `chronolog_proc.zk_verify` via `VERIFY_SP1_PROOF` (`0x1B`) + KoalaBear
  Poseidon2 `COMMIT_DEFERRED` (`0x1A`).
- **`wasi-sp1-ref`** (`proofs/wasi/sp1/guest-ref`, pinned `WASI_SP1_REFERENCE_VK`): universal SP1
  reference guest running any arbitrary Wasm module under one pinned VK with zero `trustedJetImages`
  allowlist (`engine: 'reference'`).
- **`wasi-sp1-aggregator`** (`proofs/wasi/sp1/aggregator`, pinned `WASI_SP1_AGGREGATOR_VK`): 52 KiB
  recursive guest supporting both N-to-1 batch aggregation (`CHBA` -> `chronolog-wasi-process-batch/v1`,
  adopted natively by `DerivationTable` with 1 STARK check per batch) and recursive multi-quantum
  resident process chains (`CHCH` -> `chronolog-wasi-process-chain/v1`, enforcing contiguous
  `ramRoot_0 -> … -> ramRoot_k` and `checkpointRoot_0 -> … -> checkpointRoot_k` continuity). A chain
  names what each step was given (`inputDigests`) and how much each could take (`maxStepFuel`), since
  the state at the end follows only from both.
- **`wasi-sp1-compiler`** (`proofs/wasi/sp1/guest-compiler`, pinned `WASI_SP1_COMPILER_VK`):
  proof-carrying Mode B compiler guest (`CHCO` -> `chronolog-wasi-sp1-compile/v1`) running the
  `#![no_std]` Wasm → RV64IM compiler and ELF stamper inside SP1 to cryptographically attest
  `(baseHost, compiler, modules, maxMemoryBytes) -> stampedElfSha256` with zero compiler trust.

Mode B builds need no list of `trustedJetImages` where members give their word on them: a note in an
ordinary entry says which key a build has (`wasiSp1VkNote`). The entry's author is who says so, and
nothing else is signed. `DerivationClaimIndex` takes the words from the entries (`vkWords`), and
`trustedVkSigners` and `vkThreshold` say whose count and how many it takes. Anybody can check one by
stamping the program again. `LogSession` uses them
alongside single and recursive batch proof notes (`wasiProcessProofClaimNote`,
`wasiProcessBatchProofClaimNote`). Proved on 2026-12-26 by the guests before the run statement, on an ARM computer with 8 cores and no graphics
card, beside other work; peak memory was 15 GB, and 37 to 47 GB for the runs above 10 million instructions:

| Run | Fuel used | RV64IM insns (SHA syscalls) | SP1 gas | In all | Receipt size (`CGZ1`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `notes` (1.4 KB module, Mode B) | 1,079 | 337,583 (362) | 436,051 | 1 min 54 s | 814,696 B |
| `notes-ref` (1.4 KB module, universal `wasi-sp1-ref`, zero allowlist) | 1,079 | 840,702 (500) | 1,105,008 | 2 min 42 s | 794,358 B |
| `filter-upper` (11.7 KB module) | 2,427 | 126,771 (62) | 159,559 | 2 min 24 s | 818,190 B |
| `drive-cat` (121 KB Rust `tool`) | 14,032 | 508,974 (636) | 733,555 | 2 min 18 s | 801,914 B |
| `drive-mv-dir` (121 KB Rust `tool` directory rename) | 16,744 | 430,164 (366) | 583,995 | 2 min 14 s | 802,957 B |
| `pipe` (121 KB multi-process pipe + `waitpid`) | 35,440 | 432,591 (72) | 553,383 | 2 min 18 s | 822,184 B |
| `pipeline` (drive read, pipe, `/pkg` child, `waitpid`, drive write) | 1,449 | 411,994 (370) | 503,242 | 1 min 47 s | 794,562 B |
| `call-fork` (O(state) `fork()` + `waitpid`, zero replay) | 1,030 | 558,756 (60) | 562,690 | 1 min 48 s | 811,717 B |
| `fuel-limits` (3-module bundle, `SIGXCPU` budget) | 250,861 | 1,067,335 (80) | 977,311 | 2 min 16 s | 799,066 B |
| `cxx-exceptions` (42 KB lowered C++ EH) | 6,574 | 153,331 (62) | 190,870 | 2 min 03 s | 809,668 B |
| `zk-verify-smoke` (provable recursive `chronolog_proc.zk_verify` of `notes`) | 20,000,201 | 36,538,942 (25,562) | 42,960,429 | 15 min 58 s | 809,343 B |
| `compile-notes` (proof-carrying Mode B compilation of `notes.wasm`) | — | 34,038,622 (51,850) | 49,680,973 | 16 min 28 s | 815,900 B |
| `chain-3` (recursive 3-step quantum chain `ramRoot_0 -> ramRoot_3`) | — | — | — | 2 min 46 s | 809,759 B |
| `batch-3` (recursive `wasi-sp1-aggregator` folding `notes` + `pipeline` + `call-fork`) | — | — | — | 2 min 57 s | 798,110 B |

By the present guests, those that are committed took 1 to 5 minutes. Memory depends on how many workers SP1 runs at
once: with its defaults a single small proof reached 55 GB.

The committed SP1 receipts are in `proofs/wasi/fixtures/proofs-sp1/` in deterministic `CGZ1`
framing (`CGZ1 || u32_le(rawLen) || raw_deflate || u32_le(adler32)`, 800 to 815 KB in place of 1.27 MB, which
fits in a single 1 MiB CAS leaf and in the 1 MiB buffer of `chronolog_proc.zk_verify`).
They are verified by the pinned import-free `wasm32` checker `sp1-receipt-verifier-metered.wasm`
(built by `tools/build-sp1-receipt-verifier.ts`) in
`wasi-process-sp1-proof.test.ts`, `log-wasi-sp1-proofs.test.ts`,
`packages/verify/src/wasi-process-sp1-replication.test.ts`, and, with those of RISC Zero, in Node, Chromium and
Cloudflare's `workerd` by `tools/test-receipt-verifier.ts`: the same answers, the same fuel, and changed receipts refused. `proofs/wasi/sp1/prover` provides the
standalone CLI (`stamp`, trustless local CPU `vk`, `execute`, `prove` with `--deferred`,
`prove-batch`, and warm HTTP `serve --aggregator` worker consumed by `createSp1ProverClient`).

The reference pays a fixed cost per module in the guest (hashing, metering, validating and
compiling every executable with wasmi), which dominates small runs: about 1 M cycles for the
1.4 KB `notes` and 40 M for the 121 KB `tool`. The jet's fixed cost is about 0.27 M cycles in
posix/v1 (decoding the witness, hashing the executables and the drive pages, the statement).
For a large program the jet needs 49 times fewer user cycles (31 times fewer in total, with
paging) on `drive-cat`; for a tiny `no_std` one, 4 times. Building a jet takes 28 s once the guest's dependencies are compiled, and an
independent rebuild of the `notes` jet under the same translator reproduced its build record
and image id (`2f975426…`). A run with children still needs the reference image.

**Differential.** `tools/wasi-process-proof.ts jet-differential` executes every proven case in the zkVM,
on the reference image and on a jet built for its (module, memory limit). Each commits the runtime's
journal byte for byte, except on a jet:
- a case that starts a program of another module is refused as a child process in a jet;
- a program the run refuses before it starts, or whose segments lie outside its memory or tables, has no
  jet (the reference proves how it ends).

What an engine or a host fills in by itself is compared there too:

| What | Cases |
| --- | --- |
| What `_start` is given and returns, and a `_start` or `memory` that is an export of another kind | `start-*`, `call-offered`, `memory-global` |
| Values things begin with (locals, references, table entries, memory, grown memory), bits of NaN, 118 operations over edge values | `numbers` |
| Each way to crash (division, conversion, memory, tables, calls through a table, `unreachable`) | `trap-*` |
| A call that needs a memory the program does not export or that has no pages: declined by name | `memory-missing`, `memory-empty` |

A mutation of the jet guest (trap depth read as 0) turns `recurse` from `stack_exhausted` into
`trapped`, and the prover refuses it (`ENGINE_DIVERGENCE`).

Verifying the `pipeline` receipt:
- `verifyWasiProcessProof` (TypeScript, pinned verifier Wasm): 51,403 sandbox fuel units and about
  100 ms, against the fixed `ZK_VERIFY_BUDGET` of 4,000,000.

**stdio runs** (stage 1, statement v1 image; the engines' per-module and per-instruction costs
are unchanged):

| Run | Fuel used | Reference cycles | Jet cycles | Ratio |
| --- | ---: | ---: | ---: | ---: |
| `chronolog-filter --count`, 27 bytes | 5,910 | 6,675,875 | 89,353 | 75x |
| `chronolog-filter --upper` | 2,730 | 6,318,071 | 81,140 | 78x |
| Rust `sum --sort`, 3 lines | 41,352 | 37,114,073 | 194,560 | 191x |
| Rust `sum --fail 7`, 256 bytes | 93,548 | 38,741,747 | 271,426 | 143x |
| WAT trap after output | 19 | 163,206 | 45,014 | 3.6x |
| `chronolog-filter --count`, 49,633 bytes | 4,670,332 | 120,025,423 | 4,638,325 | 26x |
| Rust `sum --sort`, 49,633 bytes | 15,379,639 | 497,327,318 | 30,800,120 | 16x |

The reference pays a fixed cost per module in the guest (hashing, metering, validating and
compiling it with wasmi): about 6.2 M cycles for the 12 KiB C command and 30 M for the 90 KiB
Rust one. Per metered instruction it then costs 24–30 cycles, the jet 1–2 (64-bit arithmetic
and bounds checks on RV32IM). The jet's fixed cost is about 45 k cycles.

Proving `chronolog-filter --count` (succinct receipt, 224,526 bytes either way):

| Engine | Segments | Total cycles | Prove time | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Reference, po2 20 | 8 | 8,388,608 | 50 min 28 s | 9.6 GB |
| Jet, po2 18 | 1 | 262,144 | 2 min 11 s | 2.4 GB |

That is 23x faster wall time (32x fewer total cycles; the jet's time is dominated by the fixed
recursion to a succinct receipt). Building the jet took 23 s for the first module after the
guest's dependencies were compiled, and rebuilding it in another directory or target produced
the same image id. Proving time grows with segments, so for the 49 KB runs the cycle ratio
(16–26x) is the expected proving speedup.

## What is not covered

- **Files of packages.** The guests of RISC Zero and SP1 prove no run that reads one under `/pkg`, `/bin` or `/usr`. The Wasm-native
  system does ([proofs/system](../proofs/system/README.md)), but for packages in an unusual form (`package_form`, `package_both`).
- **Imports outside the profile:** `deflate_raw` and `inflate_raw`, `zk_verify` of a proof that doesn't hold, and non-integer JSON numbers in topic answers. A program
  may import them: the guest refuses the run once one is called.
- **Content by hash.** The guests of RISC Zero and SP1 prove no run that calls `cas_get` or `cas_put`, or that starts a program by reference. The Wasm-native system does
  ([proofs/system](../proofs/system/README.md#content-by-hash)), but for the start of a program that is no package of the run (`program_by_reference`).
- **Long turns.** The guests of RISC Zero and SP1 prove no run in which a process uses 100,000,000 fuel in one turn while others are ready.
  The Wasm-native system cuts it where the runtime does ([proofs/system](../proofs/system/README.md#turns)), unless the runtime may be unable to stop that program.
- **Jobs whose order the guest does not know.** One in which a program starts another or waits that the runtime may be unable to stop
  there (`may_run_whole` in `admission.rs`): with passive segments, reference values, several tables or very large functions.
- **Threads on the compiled engines.** Only the reference engine runs a program that calls `wasi_ext.thread_start`
  ([THREADS.md](THREADS.md)).
- **Terminals and stopped processes.** A run that opens a terminal (`/dev/ptmx`), in which a
  signal stops a process or drops one that is queued, or that calls `waitpid` with 2, 8 or a process group.
- **Exchanges with the outside.** A run that opens `/dev/http`. The Wasm-native system proves runs that only look at it or at a terminal's device, or list `/dev`. The guests of
  RISC Zero and SP1 refuse to list `/dev` in a run with `processes`, and say of `/dev/http` that it isn't there: a proof of theirs in which a program looked for it is wrong.
- **Questions to `$content`.** A private domain tells a program that it isn't there. The guests of RISC Zero and SP1 take the prover's answer, and an answer of the log with its fields in any order:
  a proof of theirs in which a program asked for `$content`, or saw the order of an answer's fields, may be wrong.
- **Watching files.** A run that calls `watch_open`.
- **Times that a program set.** The guests of RISC Zero and SP1 prove no run that reads a drive entry with one. The Wasm-native system does.
- **With `processes`:** `chronolog_proc.spawn` (how deep such jobs nest depends on the frames of each on the host's stack), a start
  of a program that cannot start, a file's time before 1970, and a run that may hold more than 1 GiB in files, past which the runtime counts what is held. The
  guest takes each page that is written for a new one, so 16,000 writes to one file may be too many.
- **The log as files.** The guests of RISC Zero and SP1 prove no run that may ask the log and looks at `/src`, `/db`, `/proc`, `/sys` or `/www`, lists `/` or opens `/dev/chronolog`.
  The Wasm-native system proves what is read there, but for `/proc` ([proofs/system](../proofs/system/README.md#the-log-as-files)).
- **Libraries.** The reference engine loads them with `dlopen` as the runtime does (`dylink.rs`; the compiled engines
  refuse such a program). It proves no run in which a library is refused for what it holds, but for one that waits or wakes by itself
  (`refused (WASM_MODULE_REJECTED:side_atomic_wait)`), or in which one takes a function for one of another type: the runtime may load such a library, or say something else in `dlerror`. Nor
  one in which a constructor waits or starts a process, asks for its children while another process or thread could run, or calls deeper than 504 units,
  or a process forks after it asked the linker for anything. An `aligned_alloc` that the linker calls is like a constructor.
- **Programs.** One with a feature of Wasm that only
  some engines have (`wasm_features`), one over the compile budget (`module_too_complex`), and one whose
  `_start` takes a floating-point number (`start_float`): an engine passes a NaN with bits of its choice. Any
  other program the runtime refuses before it starts is proved to be refused: `admission.rs` checks a
  program as the runtime does, in the same order.
- **Large files and outputs.** The guest holds a file whole. It refuses, by name, a changed file of more than 16 MiB or than the run's
  memory limit (`large_file`; the runtime counts only what is written, so such a run may well have an outcome), and an output that the runtime
  refuses, too: more than 4 MiB on stdout or stderr, or more than 64 KiB with its files and streams by reference (`large_output`).
  The guests of RISC Zero and SP1 prove no output by reference: stdout or stderr that is no text, more than 16 KiB or more than 64 files written to the drive, or more than 64 KiB in all.
- **Many questions.** JSON nested more than 30 deep, a question of more than 1,000,000 bytes (the guests of RISC Zero and SP1: 64 KiB), and so many questions, or so late in a
  long run, that the runtime may end it with `wasi:too_many_queries`: about 2,900 in a short run (those guests: more than 255).
- **Files by reference.** The guests of RISC Zero and SP1 read no drive file that is stored as a blob and not in pages. The Wasm-native system does.
- **Broken files.** A drive file whose pages contradict themselves: a page, or a node's child, that
  is not among the links of the node naming it. The runtime answers the read with `EIO`.
- **Quanta.** `wasi-proc-v3` quanta (continuations: one quantum from a pre-snapshot
  commitment to a post-snapshot commitment) are refused. The quantum runtime is a separate
  1,655-line path whose snapshot format would need its own port.
- **Other modules in a jet.** Proving a pipeline of several programs with jets needs one translation per module.
- **Deep recursion in a jet.** Its processes run on the lower 1.5 MiB of the zkVM's stack. A program whose frames need
  more reads and writes below it, which the zkVM refuses, so the run is not proved.
- **The translator is not verified.** Jet equivalence rests on the differential cases (the
  runtime, the native reference and every jet the cases can run) and on determinism of the
  pinned toolchain.
- **Disclosed output size.** Disclosed outputs and read sets are limited to one blob tree level
  (1 MiB).

## SP1 Hypercube `v6.10.0` RV64IM Profile (`sp1-rv64-wasi/v1`)

Alongside `risc0-wasi/v1`, Chronolog ships a pure hash-based STARK profile on SP1 Hypercube `v6.10.0`
(RV64IM, KoalaBear Poseidon2, zero trusted setup) with an import-free, metered wasm32 verifier
(`packages/materializer/assets/sp1-receipt-verifier-metered.wasm`, verified identically on Node,
Chromium, and Cloudflare `workerd`).

### Guests & Pinned Artifacts (`packages/materializer/src/sp1-guest-artifacts.ts`)

1. **`wasi-sp1-base` (Mode B base host ELF)**: `proofs/wasi/compiler` compiles Wasm modules directly
   to RV64IM machine code in a single deterministic pass and stamps them into `wasi-sp1-base` in ~1 ms
   (no `wasm2c`, no LLVM). Supports multi-process pipelines (`call-fork`, `pipe`, `pipeline`),
   and recursive `chronolog_proc.zk_verify` of proofs that hold. SP1 says nothing of memory that nothing was written to: the
   prover chooses what it holds. So whatever a program expects to be zero is written as zero, its memory first of all.
2. **`wasi-sp1-ref` (Universal reference guest)**: Runs any Wasm module under one pinned verifying
   key (`WASI_SP1_REFERENCE_VK`) with zero `trustedJetImages` allowlist or VK attestation.
3. **`wasi-sp1-compiler` (Proof-carrying Mode B compiler)**: Runs `compile_module` + `emit_rv64im` +
   `stamp_sp1_elf` inside SP1 under one pinned `WASI_SP1_COMPILER_VK`, committing
   `chronolog-wasi-sp1-compile/v1` (`baseHost`, `modules`, `maxMemoryBytes`, `stampedElfSha256`).
   `verifyWasiProcessProof` accepts Mode B executions via `compileProofs` + `trustedVkBindings`
   without trusting an external compiler toolchain.
4. **`wasi-sp1-quantum` (Merkle-paged resident continuation guest)**: Executes bounded Wasm
   continuation quanta (`chronolog-wasi-quantum-step/v1`) over sparse 4 KiB SHA-256 Merkle linear
   memory (`merkle_ram_root`) and canonical VM checkpoints (`CQCK` v1) under one pinned
   `WASI_SP1_QUANTUM_VK`.
5. **`wasi-sp1-aggregator` (Recursive N-to-1 batch & chain guest)**: Folds up to 64 compressed SP1
   receipts into one ~812 KiB `CGZ1` STARK receipt under `WASI_SP1_AGGREGATOR_VK` — either arbitrary
   process batches (`chronolog-wasi-process-batch/v1`) or continuous multi-quantum chains
   (`chronolog-wasi-process-chain/v1`, checking `ramRoot_i -> ramRoot_{i+1}`,
   `checkpointRoot_i -> checkpointRoot_{i+1}`, and `stepIndex` continuity).

### Measured NVIDIA GB10 GPU Performance (`wasi-sp1-prover --gpu`)

Measured with earlier guests, whose instruction counts were up to 13% lower.

| Workload | Guest | RV64IM Insns | SP1 Gas | GB10 GPU Prove | Receipt (`CGZ1`) |
| --- | --- | ---: | ---: | ---: | ---: |
| `notes` | Mode B | 328,494 | 425,348 | 12.86 s (cold) / ~2.5 s (warm) | 799.6 KiB |
| `pipeline` (2-proc) | Mode B | 398,329 | 488,410 | 3.72 s | 808.7 KiB |
| `call-fork` | Mode B | 550,711 | 551,961 | 2.43 s | 802.1 KiB |
| `notes-ref` | `wasi-sp1-ref` | 823,094 | 1,088,622 | 2.70 s | 809.1 KiB |
| `batch-3` (3 runs -> 1) | `wasi-sp1-aggregator` | — | — | ~3.6 s | 811.9 KiB |
| `qchain` (3 real quanta of `float.wasm`) | `wasi-sp1-quantum` + `aggregator` | 806k–870k / step | 0.97M–1.11M / step | 2.53–2.72 s / step + chain fold | 813.0 KiB |
| `heavy-sum-sort` (32 KiB, 11.18M Wasm fuel) | Mode B (multi-shard) | 34,392,412 | 31,949,399 | 14.73 s (2.34M insns/s) | 806.8 KiB |
| `compile-notes` (Mode B self-compile) | `wasi-sp1-compiler` | 29,686,336 | 44,362,477 | 18.55 s | 808.7 KiB |
| `zk-verify-smoke` (recursive `zk_verify=1`) | Mode B + deferred | — | — | 18.46 s | 807.6 KiB |

### Prover Worker, On-Log Plumbing & In-OS `zk`

- **Warm worker (`wasi-sp1-prover serve`)**: Enforces 16 MiB body cap (`413`), 64 KiB header cap,
  30 s read timeout (`408`), bounded queue backpressure (`--max-queue-depth`, returning `503` +
  `Retry-After: 5`), client-disconnect cancellation before burning GPU time, pure-Rust native TLS
  and optional mutual TLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`, `tokio-rustls` + `ring`),
  and optional constant-time Bearer token auth (`--bearer-token` / `CHRONOLOG_SP1_PROVER_TOKEN`,
  returning `401` on unauthorized `POST`s while keeping `GET /health` and `GET /metrics` open).
  Exposes `/health`, `/metrics`, `/vk`, `/prove`, `/prove-batch`, `/prove-chain`, `/prove-compile`,
  and `/prove-quantum-step`, mirrored by `createSp1ProverClient`.
- **Trustless Wasm32 ELF-to-VK setup (`sp1-vk-setup.wasm`)**: Pure-Rust, import-free `160.5 KiB`
  wasm32 module (`proofs/wasi/sp1/vk-setup`, `computeSp1ElfVk` / `deriveTrustedVkBindingFromElf`)
  that reproduces `SP1LightNode::setup(elf).hash_koalabear()` bit-for-bit in ~10.9 MiB peak linear
  memory, eliminating out-of-band `trustedVkBindings` in browsers, Workers, and Node.
- **Mode B AOT quanta & `ContinuationChain` unification**: `emit_rv64im_quantum` +
  `wasi-sp1-quantum-aot` (`251.7 KiB` base ELF, `0.32 ms` stamp time) compile resident Wasm quanta
  to native RV64IM with per-function yield/resume dispatch (`AQCK` v1 / `CHQA`), folding directly
  into `wasi-sp1-aggregator` (`chain-aot-3`: 542k–587k total insns/step vs 809k–873k in the IR
  quantum guest, ~1.9x faster on `wat/float.wasm`). `ContinuationChain.advanceFromSp1Chain` advances
  a `ContinuationChain` frontier directly from a verified `WasiProcessChainProof`. Whether the program has ended is read from the
  last checkpoint (`endCheckpoint`), whose root the proof names. The steps have to be as large as the definition's `quantumWork`
  and to have had the input that the caller gives (`stdin`, default: none); a definition with `inputs` has no SP1 chain. Steps count only by the pinned `WASI_SP1_QUANTUM_VK`, unless `trustedStepVks` names others.
- **On-log plumbing & opt-in orchestration**: `DerivationClaimIndex` auto-ingests
  `chronolog-wasi-process-proof/v3`, `chronolog-wasi-process-batch-proof/v2`,
  `chronolog-wasi-sp1-vk/v1`, `chronolog-wasi-sp1-compile-proof/v1`, and
  `chronolog-wasi-process-chain-proof/v1`; `DerivationTable` prefetches missing proof/compile blob
  DAGs and drive Prolly nodes from cold CAS; `LogSession` and `PastReads` filter words on builds
  through live `authorityView` + withdrawn-entry checks and support opt-in background proving via
  `modules.derive.sp1Prover`.
- **Other proofs & quantum VFS**: `wasi-sp1-base` supports recursive `chronolog_proc.zk_verify`, and refuses
  `cas_get`, `cas_put`, `deflate_raw` and `inflate_raw`, as RISC Zero's guests do. `wasi-sp1-quantum` supports both `CHQW` v1 and
  `/mnt` read-only VFS `CHQ2` v2 + `chronolog_proc.sha256` with persistent open file descriptors
  across `CQCK` v2 checkpoints.
- **4-layer verification & CI**: Layer 1 `specs/tla/Sp1ProofTrust.tla`, Layer 3 `DstCluster`
  revocation/withdrawal/compile/chain replication (`wasi-process-sp1-replication.test.ts`), Layer 4
  Lean 4 `ChronologCore.lean` (`chain_telescope`, `chain_append_valid`, `revocation_monotone`,
  `compile_binding_authorizes`, verified by `nanoda-lean4.wasm`), and `.github/workflows/process-proof.yml`
  (`sp1-guests` two-path ELF reproducibility matrix via `node tools/build-sp1-guests.mjs --guest all --check`).