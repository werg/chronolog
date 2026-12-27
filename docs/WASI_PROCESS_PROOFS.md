# WASI process proofs

Status: implemented for the `posix/v1` profile of `wasi-proc-v3`: drive, pipes, child processes
and recorded reads. See [What is not covered](#what-is-not-covered).

A process proof is a RISC Zero receipt that one `wasi-proc-v3` run happened. The receipt says
that this module ran from this invocation over this input, observed exactly this read set of the
drive, log and accounts, and produced this output and these durable effects with this much fuel.
A verifier checks the receipt instead of re-running the command, and a replica adopts the result
as a derivation answer. The code is in [`proofs/wasi`](../proofs/wasi/README.md). The statement,
witness and certificate code is in
[`wasi-process-proof.ts`](../packages/materializer/src/wasi-process-proof.ts).

## The statement

Both proving engines commit the same journal, a fixed-order JSON object:

```json
{"format":"chronolog-wasi-process-run/v3","profile":"wasi-proc-v3","io":"posix/v1",
 "module":"cas:sha256-…","rules":"chronolog-wasm-rules/v3","maxMemoryBytes":N,
 "preState":"…","input":"…","reads":"…","postState":"…","outputs":"…",
 "outcome":"exit|fuel_exhausted|stack_exhausted|trapped|module_rejected","exitCode":N|null,
 "fuel":{"limit":N,"used":N}}
```

| Field | Meaning |
| --- | --- |
| `module` | Blob DAG root of the root module's bytes (`cas:sha256-…`), also when the descriptor names a package |
| `rules` | The rules the module ran by: what is refused, its fuel, its call depth, its NaNs, its outcomes ([WASM_RULES.md](WASM_RULES.md)). No receipt names the bytes that an engine makes of a module |
| `preState` | `H("chronolog-wasi-pre-state/v2", salt ‖ stableJson{args, cwd, env, executables, intentId, io, maxFuel, maxMemoryBytes, packageInodes, packages, programLimits?, queriesLog, timeMs, writes})` |
| `input` | `H("chronolog-wasi-input/v1", salt ‖ stdin)` |
| `reads` | `H("chronolog-wasi-reads/v1", salt ‖ stableJson{entries, dirs, log, pure, users?})`: the read set the run observed, for every outcome |
| `outputs` | `H("chronolog-wasi-outputs/v1", stableJson(output))`, where `output` is exactly the runtime's result: `{exitCode, stdout, stderr, cwd?, commands, writes, usage}` or `{rejected:"wasi:<outcome>"}` |
| `postState` | `H("chronolog-wasi-post-state/v1", stableJson{commands, writes})`: the staged drive commands and topic writes a replica applies |
| `fuel` | `limit` is the effective `maxFuel`; `used` is the root meter's consumption (the limit when exhausted, 0 when rejected) |

`H(d, x)` is `SHA-256(u32be(len d) ‖ d ‖ 0x00 ‖ x)`. The salt is 32 zero bytes here. A run with
any other salt is hidden as a whole and has another journal ([Sealed runs](#sealed-runs)).
`stableJson` sorts keys in UTF-16 order and writes strings as `JSON.stringify` does.

A program that throws or catches is named, as `module` and in `executables`, by the plain Wasm that the
runtime runs in its place: what `lowerWasmExceptions` makes of it (`wasiProcessProofModule`). Neither
the runtime nor a guest runs exception instructions. The certificate says so in that executable's
`lowering`, `chronolog-wasm-exception-lowering/v1`. A checker makes the module from the program's own bytes
with that lowering again and refuses one that differs (`WASI_PROCESS_EXECUTABLE_MISMATCH`), or a lowering
it does not have (`WASI_PROCESS_LOWERING_UNKNOWN`). `verifyWasiProcessProof` alone checks no program: it
says what module ran. A program with threads is named likewise, by what `lowerWasmThreads` makes of it
(`chronolog-wasm-threads-lowering/v1`), and one with both by the two names in the order in which they are
applied, joined with `+`. Every other program is named by its own bytes.

The pre-state names everything a run may depend on besides the drive:
- `env`: the sorted `K=V` list the guest sees, `PWD` included, after the root package's tool
  defaults;
- `packages`: the descriptor's package map with valid `inputs.packages` overrides;
- `executables`: every program the run resolved (`{package, bin, module, env, limits?}`: the
  package reference, the binary name, the wasm blob root, the tool environment and the
  package's `tool.limits`), the root included;
- `programLimits`: the root package's `tool.limits`, which bound the run's first program;
- `writes`: the topics the run may write.

`limits` and `programLimits` appear only when a package sets limits, so a run without them
commits the pre-state it committed before limits existed. A program's effective limits follow
from these and the descriptor's caps ([Program limits](WASI_PROCESSES.md#program-limits)): the
reference engine meters each program with its own memory maximum and runs it within its own
fuel budget, so a `SIGXCPU` status in a proven run is proven too. `fuel.used` counts the whole
run's fuel, also when the root has a budget of its own, and what a child used before it trapped:
the parent's counter is brought up to date however a child ends, as the runtime does.

The drive is a committed prolly tree. Its pre-state is bound through the read set: each entry
the run opened, stat'ed, listed or deleted, with the digest of what it saw (`vfsEntryDigest`:
kind, inode, version, mode, size, page root, target and mtime), and each listing with the digest
of its child names. A replica checks the read set against its own drive the same way it checks
a replayed run's (`validateWasiProcV3Reads`, prolly lookups without Wasm). The post-state is the
staged commands and writes, which the reducer applies as it does for an executed run.

`runWasiProcessForProof()` runs a process with the ordinary runtime and returns the journal its
proof must commit, the observed read set and the witness the guest opens
(`chronolog-wasi-proof-input/v3`):
- the committed drive entries and listings the run observed;
- every Merkle page-file node of the files it opened;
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
- **`wasi_ext`:** `pipe`, `dup2`, `posix_spawn` (file actions dup2, close, env, cwd, group), `fork`, `waitpid`,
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
and `fuel.used` is the same number everywhere.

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
  - a pre-state that leaves out a program's limits, and a root budget's reserve counted as fuel used;
  - a parent's fuel counter left as it was when a child traps (either spawn);
  - a jet build record accepted for a module it does not name;
  - a derivation table or log session that does not hand the verifier to `zk_verify`, and
    derive options that drop it.

## Certificates

Receipts and journals are public blob DAGs named by reference, so a certificate is small and its blobs travel as CAS nodes:

```ts
{
  format: 'chronolog-wasi-process-proof/v2',
  proof: {
    profile: 'risc0-wasi/v1', engine: 'reference' | 'jet',
    verifierRef: string,             // the pinned verifier (RECEIPT_VERIFIER_CAS_REF)
    image: string,                   // RISC Zero image id (claim)
    receiptRef: string, journalRef: string,
    jet?: { format: 'chronolog-wasi-jet-build/v2', modules, maxMemoryBytes, translator, imageId },
  },
  executables: [{ package, bin, module, env, limits? }],   // what the pre-state commits
  outputRef?: string,                // disclosed output (stable JSON); must hash to `outputs`
  readsRef?: string,                 // disclosed read set (stable JSON); must hash to `reads`
}
```

A packet is `{ certificate, nodes }`.
`putWasiProcessProof()` puts the blobs, and `wasiProcessProofBundle()` gives the self-contained
form `{ certificate, blobs }` that `zk verify` reads. `chronolog-wasi-prover prove` writes
`receipt.bin`, `journal.json`, `output.json`, `reads.json` and `proof.json`;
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
2. the engine: the pinned reference image, or a trusted jet whose build record names the
   statement's module, memory limit and the pinned translator;
3. the expected module and invocation;
4. the disclosed output against `outputs` and `postState`;
5. the disclosed read set against `reads`;
6. last, the receipt, with the pinned verifier Wasm under the caller's fuel meter.

No step takes a caller callback.

## Sealed runs

A run with a salt (32 random bytes, new for each run) is hidden. Its proof commits `chronolog-wasi-process-sealed/v1`
(`wasi-process-sealed.ts`, `sealed_journal` in the proof core) instead of the journal above:

```json
{"format":"chronolog-wasi-process-sealed/v1","reference":"<32 bytes>","profile":"wasi-proc-v3","io":"posix/v1","rules":"…","purpose":"<32 bytes>","sealed":{"args":"…", … ,"stdout":"…"}}
```

It says that *some* program ran by these rules. Which one, on what, how it ended and what it took are 13 commitments:

| Field | Value |
|---|---|
| `module`, `programs` | the program; the ones it may start, the packages and its own limits |
| `args`, `environment`, `input` | arguments; working directory and environment; standard input |
| `context`, `limits` | time, intent id, topics it may write and the like; the most fuel and memory it may use |
| `outcome`, `fuel` | exit code, outcome and signal; the fuel used |
| `stdout`, `stderr`, `effects` | the streams; staged commands, writes and the last working directory |
| `reads` | what it read of the drive, the log and the accounts |

- **Opening.** A field's commitment is `H("chronolog-wasi-seal/v1", key ‖ value)` with `key = H("chronolog-wasi-seal-key/v1", salt ‖ field)`.
  An opening is the key and the value of one field (`openWasiProcessFields`). It shows nothing of the others. Whoever has the salt can open all of them, so the salt
  stays with the run's owner. A salt used twice shows which fields of the two runs are equal.
- **To show less than a field**, a program that everybody may know runs over the field and prints what may be known: its `module`, `stdout` and `outcome` are opened, its `input` is not.
- **`purpose`** says what the proof is for, and a checker has to name the one it expects. A proof made for one use is refused for another. To accept a proof once only, a checker puts
  something new into it, for example the digest of its own question.
- **`reference`** is the image of the reference guest. Every sealed journal names it, and the receipt checker refuses one that names another image than its own (see below).

### Proofs inside of a sealed run

A sealed run may call `chronolog_proc.zk_verify(receipt, journal, image)`. The guest takes the other proof as an assumption (`env::verify`), and the prover resolves it with that proof's own
receipt. So the run's receipt has the other proof in it: whoever checks it needs neither the other receipt nor its journal, and it is as large as before, however many there were. The witness has the
proofs the run checked (`proofs`), and `chronolog-wasi-prover` checks each of them before it starts.

- **By which image.** Image 0 means the reference image, which a guest can't know of itself. Its journal names the one it was told (`reference`), and that is right only if it is the checker's own. The
  other proof's journal, if it is a sealed one, has to name the same.
- **SP1: that there is such a proof, not that the program held it.** An SP1 guest checks another proof by what it says and by which key. Something else could have stood in the receipt's place, and a device that runs the
  program would then get 0. SP1's journal doesn't say that proofs were taken, so an SP1 proof of a program that imports `zk_verify` is no answer to a derivation: adopting it is refused (`WASI_PROCESS_TAKES_PROOFS`) and the
  device runs the program. `verifyWasiProcessProof` and `zk verify` check it as before.
- **Only proofs that hold.** No guest can show that there is no proof. Where a device would answer 0 or -3, the run isn't provable (`WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify`). The same goes
  for SP1's receipts and for a public run, whose journal has no place for the image.
- **What it shows.** The receipt ends in the recursion program `resolve` and not in `join`, so it tells that other proofs were checked. How many and which, it doesn't. A program shows of them what it
  prints, so one that is to be believed prints or checks their purpose.

`verifyWasiProcessSealedProof()` checks the certificate, the purpose, each opening and last the receipt. What it returns has only the fields that were opened: a checker that needs another one refuses.

**What hides, and how far that is known.** The verdict says it (`hiding`), and nothing falls back to something weaker:

| Proof system | `WASI_PROCESS_PROOF_HIDING` | Why |
|---|---|---|
| RISC Zero, reference image | `upstream-claim` | its last proof has random rows (`risc0-circuit-recursion` 4.1.0, `witgen.rs`). Upstream says that it hides and that there is no written proof of that |
| RISC Zero, jet | `upstream-claim`, if the run opens `module` and `limits` | the image is made for one program with one memory, and so names both. A run that doesn't open them is refused (`WASI_PROCESS_JET_MISMATCH`; the prover wants `--public-program`) |
| SP1, compressed | refused | its provers put no random values into the trace. What the receipt opens are values of the run |

A receipt also names its last recursion program. `chronolog-wasi-prover` cuts a sealed run into at least two segments, so that this is always the same one (`join`, or `resolve` after proofs inside of the run) and doesn't tell the size of a short run.
Not hidden: that a run of these rules was proved, the purpose, and to whoever watches the prover, how long it took. The prover itself sees everything: a run stays hidden only from those it is not proved by.

## Adoption

A `DerivationTable` with `proofs` takes a proven answer for a `wasi-proc-v3` derivation
instead of running it, under every policy (no signer is trusted; basis `proven`).
`adoptWasiProcessProof()` binds the proof to the request on this replica:
- every committed executable must resolve to the same module, tool environment and limits in this CAS;
- the root executable must be the descriptor's program;
- the statement must name the invocation the descriptor and inputs give (zero salt);
- output and read set must be disclosed.

The table then validates the observed read set against the request's context, as it validates a
claimed one. The answer's read set is what executing it reports (the observed set, for a rejection
too), so executing and adopting replicas store the same roots. A proof that does
not bind or verify is reported (`onProofRejected`) and the derivation resolves as before: an
executing replica runs it, and a claims-only replica waits.

## Verifier

Process receipts verify with Chronolog's one receipt verifier, the import-free library the
TypeScript runtime meters (`assets/receipt-verifier.wasm`, built from `proofs/wasi/verifier` by
`tools/build-receipt-verifier.mjs`, its metered form and digests pinned in
`receipt-verifier-artifact.ts`). Every log's registry names it as `risc0`. It takes only
`chronolog-wasi-process-run/v3` and `chronolog-wasi-process-sealed/v1` journals. The reference image is compiled in
(`proofs/wasi/verifier/src/image-id.rs`, `chronolog_zk_verify`), and `chronolog_zk_verify_image`
takes an explicitly named jet image. `tools/build-wasi-process-proof.mjs` pins a new reference image
and rebuilds the checker with it. `tools/test-receipt-verifier.mjs` checks the committed receipts
with the same fuel in Node, Chromium and workerd.

`proofs/wasi/verifier` builds the `zk` WASI command Chronolog OS installs as `/pkg/zk`.

**In-OS verification.** Interpreting the verifier inside a process costs about 522 M fuel,
above the default 500 M budget. The runtime therefore provides `chronolog_proc.zk_verify`
(`ZK_VERIFY_FUEL`, a fixed 20 M charge plus the per-byte host charge), and `zk verify` costs
about 70 M in all:
- it runs the pinned verifier natively on a fixed verifier budget (`ZK_VERIFY_BUDGET`, 4 M
  sandbox units; one receipt uses 51,403), so the verdict is a function of the bytes;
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

`zk verify` uses it by default; `--portable` runs the verifier compiled into the command. Both
metering rewriters admit the import, so the reference cannot prove a false `module_rejected`
for a module that imports it. A run that calls `zk_verify` is itself provable if it is a sealed one and the
proofs it checks hold ([Proofs inside of a sealed run](#proofs-inside-of-a-sealed-run)); in a public run the
`posix/v1` host refuses the call.

## Measurements

Cycle counts are exact. Times are upper bounds, since the computers ran other jobs too; those that name
no computer are from one with 16 threads and 30 GB.

**posix/v1 runs** (statement v2), with the reference image `9f1d6665…` and jets of the translator
`1e71c1ba…`. Proved on 2026-12-26 with `r0vm` 3.1.0 on 4 threads of an x86-64 computer, without a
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
`drive-mv-dir` jet proves the one `move` a one-shot run stages for a directory rename. The committed
receipts are `proofs/wasi/fixtures/proofs/notes-jet` and `drive-mv-dir-jet` (jets) and
`proofs/wasi/fixtures/proofs/pipeline` (reference), each verified in `wasi-process-proof.test.ts`.

**SP1 Hypercube `v6.10.0` RV64IM (`sp1-rv64-wasi/v1`)** — single-pass `#![no_std]` Wasm →
RV64IM compiler (`proofs/wasi/compiler`, with 6-register basic-block operand cache, dead-temp
elision, inlined `GlobalGet`/`GlobalSet` via `globals_base`, 2-instruction natural-alignment fast
path for strict-aligned loads/stores, direct-register `Conv`/`Un`, and 200-module IR-vs-RV64IM
differential fuzzer) plus three reproducibly built `#![no_std]` RV64IM guests
(`tools/build-sp1-guests.mjs`, pinned in `packages/materializer/src/sp1-guest-artifacts.ts` and
gated by `packages/verify/src/receipt-verifier-pins.test.ts`):
- **`wasi-sp1-base`** (`proofs/wasi/sp1/guest-base`): Mode B base host ELF stamped per module in
  0.3–9 ms with zero LLVM, hardware `SHA_EXTEND`/`SHA_COMPRESS` precompile (`sha2-sp1`), zero-copy
  `CHB2` `BundleMetaView`, `CHMH` pre-hashed child executables, sparse 4 KiB page copy in
  `fork_clone()`, zero-touch monotonic bump allocation, deterministic `chronolog_proc.inflate_raw`,
  and provable recursive `chronolog_proc.zk_verify` via `VERIFY_SP1_PROOF` (`0x1B`) + KoalaBear
  Poseidon2 `COMMIT_DEFERRED` (`0x1A`).
- **`wasi-sp1-ref`** (`proofs/wasi/sp1/guest-ref`, pinned `WASI_SP1_REFERENCE_VK`): universal SP1
  reference guest running any arbitrary Wasm module under one pinned VK with zero `trustedJetImages`
  allowlist (`engine: 'reference'`).
- **`wasi-sp1-aggregator`** (`proofs/wasi/sp1/aggregator`, pinned `WASI_SP1_AGGREGATOR_VK`): 52 KiB
  recursive guest supporting both N-to-1 batch aggregation (`CHBA` -> `chronolog-wasi-process-batch/v1`,
  adopted natively by `DerivationTable` with 1 STARK check per batch) and recursive multi-quantum
  resident process chains (`CHCH` -> `chronolog-wasi-process-chain/v1`, enforcing contiguous
  `ramRoot_0 -> … -> ramRoot_k` and `checkpointRoot_0 -> … -> checkpointRoot_k` continuity).
- **`wasi-sp1-compiler`** (`proofs/wasi/sp1/guest-compiler`, pinned `WASI_SP1_COMPILER_VK`):
  proof-carrying Mode B compiler guest (`CHCO` -> `chronolog-wasi-sp1-compile/v1`) running the
  `#![no_std]` Wasm → RV64IM compiler and ELF stamper inside SP1 to cryptographically attest
  `(baseHost, compiler, modules, maxMemoryBytes) -> stampedElfSha256` with zero compiler trust.

Mode B builds eliminate manual `trustedJetImages` via on-log ML-DSA-65 `chronolog-attestation/v1`
(`chronolog-wasi-sp1-vk/v1`) claims (`signWasiSp1VkAttestation` / `wasiSp1VkClaimNote`),
automatically indexed from log entries by `DerivationClaimIndex` and wired directly into `LogSession`
alongside single and recursive batch proof notes (`wasiProcessProofClaimNote`,
`wasiProcessBatchProofClaimNote`). Proved on 2026-12-26 on an ARM computer with 8 cores and no graphics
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
| `inflate-smoke` (provable `chronolog_proc.inflate_raw`) | 123 | 304,944 (160) | 383,316 | 2 min 01 s | 812,312 B |
| `zk-verify-smoke` (provable recursive `chronolog_proc.zk_verify` of `notes`) | 20,000,201 | 36,538,942 (25,562) | 42,960,429 | 15 min 58 s | 809,343 B |
| `zk-verify-neg` (one good receipt, a corrupted and a cut one) | 60,000,263 | 72,862,227 (51,022) | 85,652,995 | 30 min 02 s | 810,739 B |
| `compile-notes` (proof-carrying Mode B compilation of `notes.wasm`) | — | 34,038,622 (51,850) | 49,680,973 | 16 min 28 s | 815,900 B |
| `chain-3` (recursive 3-step quantum chain `ramRoot_0 -> ramRoot_3`) | — | — | — | 2 min 46 s | 809,759 B |
| `batch-3` (recursive `wasi-sp1-aggregator` folding `notes` + `pipeline` + `call-fork`) | — | — | — | 2 min 57 s | 798,110 B |

All 20 committed SP1 receipts live in `proofs/wasi/fixtures/proofs-sp1/` in deterministic `CGZ1`
framing (`CGZ1 || u32_le(rawLen) || raw_deflate || u32_le(adler32)`, 794–823 KB vs 1,272,546 B
raw, fitting within a single 1 MiB CAS leaf and the 1 MiB in-OS `chronolog_proc.zk_verify` buffer).
They are verified by the pinned import-free `wasm32` checker `sp1-receipt-verifier-metered.wasm`
(`592 KB` raw, `849 KB` metered, built by `tools/build-sp1-receipt-verifier.mjs`) in
`wasi-process-sp1-proof.test.ts`, `log-wasi-sp1-proofs.test.ts`,
`packages/verify/src/wasi-process-sp1-replication.test.ts`, and across Node, Chromium, and Cloudflare
`workerd` in `tools/test-receipt-verifier.mjs` (all 18 receipts — 3 RISC Zero + 15 SP1 — verify with
bit-exact identical fuel and 143/143 tamper/refusal checks). `proofs/wasi/sp1/prover` provides the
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
  100 ms, against the fixed `ZK_VERIFY_BUDGET` of 4,000,000;
- `zk verify` in a `wasi-proc-v3` process through `chronolog_proc.zk_verify`: about 69.9 M fuel
  (between 69,843,750 and 70,000,000), 14% of the default 500 M budget. 20,000,000 is the fixed
  charge; the rest (49.9 M metered instructions) is the guest decoding the 302 KB bundle and
  hashing its blob DAGs;
- `zk verify --portable` (the verifier interpreted in the process): over the default 500 M
  (stage 1 measured about 522 M, 0.3–0.7 s).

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

- **Imports outside the profile:** CAS reads (`cas_get`, `cas_put`), `deflate_raw` and
  `inflate_raw`, `zk_verify` in a public run or of a proof that doesn't hold, spawning a program by CAS reference, and non-integer JSON numbers in topic answers. A program may import
  them: the guest refuses the run once one is called.
- **Jobs whose order the guest does not know.** One in which a process uses 100,000,000 fuel in one turn while others are ready:
  the runtime lets them go on in between. And one in which a program starts another or waits that the runtime may be unable to stop
  there (`may_run_whole` in `admission.rs`): with passive segments, reference values, several tables or very large functions.
- **Threads on the compiled engines.** Only the reference engine runs a program that calls `wasi_ext.thread_start`
  ([THREADS.md](THREADS.md)).
- **Terminals and stopped processes.** A run that opens or lists a terminal (`/dev/ptmx`, `/dev/pts`, and `/dev` in a run with `processes`), in which a
  signal stops a process or drops one that is queued, or that calls `waitpid` with 2, 8 or a process group.
- **Exchanges with the outside.** A run that opens `/dev/http` or looks at it.
- **Watching files.** A run that calls `watch_open`.
- **Times that a program set.** A run that reads a drive entry with one (`drive_entry`).
- **With `processes`:** `chronolog_proc.spawn` (how deep such jobs nest depends on the frames of each on the host's stack), a start
  of a program that cannot start, a file's time before 1970, and a run that may hold more than 1 GiB in files, past which the runtime counts what is held. The
  guest takes each page that is written for a new one, so 16,000 writes to one file may be too many.
- **The log as files.** `/src`, `/db`, `/proc`, `/sys` and `/www`, and the list of `/`, in a run that may
  ask the log, and an open of `/dev/chronolog` in any run.
- **Libraries.** The reference engine loads them with `dlopen` as the runtime does (`dylink.rs`; the compiled engines
  refuse such a program). It proves no run in which a library is refused for what it holds, has atomic instructions or
  takes a function for one of another type: the runtime may load such a library, or say something else in `dlerror`. Nor
  one in which a constructor waits or starts a process, or a process forks after it asked the linker for anything.
- **Programs.** One with a feature of Wasm that only
  some engines have (`wasm_features`), one over the compile budget (`module_too_complex`), and one whose
  `_start` takes a floating-point number (`start_float`): an engine passes a NaN with bits of its choice. Any
  other program the runtime refuses before it starts is proved to be refused: `admission.rs` checks a
  program as the runtime does, in the same order.
- **Large files and outputs.** The guest holds a file whole, and records what the runtime records
  inline. It refuses, by name, a drive file or a changed file of more than 16 MiB or than the run's
  memory limit (`large_file`; the runtime counts only what is written, so such a run may well have an
  outcome), and an output with stdout or stderr that is no text, more than 16 KiB or
  more than 64 files written to the drive, or more than 64 KiB in all (`large_output`).
- **Many questions.** More than 255 questions to the log, a question of more than 64 KiB, and JSON
  nested more than 30 deep.
- **Files by reference.** A drive file that is stored as a blob and not in pages (`file_by_reference`).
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
   `chronolog_proc.inflate_raw`, and recursive `chronolog_proc.zk_verify` with full `CGZ1` + Adler-32
   validation so corrupted or truncated receipts genuinely prove `zk_verify == 0`.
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
| `zk-verify-neg` (valid=1, corrupt=0, trunc=0) | Mode B + deferred | — | — | 42.33 s | 802.4 KiB |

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
  a `ContinuationChain` frontier directly from a verified `WasiProcessChainProof`.
- **On-log plumbing & opt-in orchestration**: `DerivationClaimIndex` auto-ingests
  `chronolog-wasi-process-proof/v2`, `chronolog-wasi-process-batch-proof/v1`,
  `chronolog-wasi-sp1-vk/v1`, `chronolog-wasi-sp1-compile-proof/v1`, and
  `chronolog-wasi-process-chain-proof/v1`; `DerivationTable` prefetches missing proof/compile blob
  DAGs and drive Prolly nodes from cold CAS; `LogSession` and `PastReads` filter VK attestations
  through live `authorityView` + withdrawn-entry checks and support opt-in background proving via
  `modules.derive.sp1Prover`.
- **Host extensions & quantum VFS**: `wasi-sp1-base` supports `chronolog_proc.inflate_raw`, exact
  bit-for-bit `fflate@0.8.3` level-6 `chronolog_proc.deflate_raw` (`deflate-smoke`, 311/311
  differential fuzz parity), recursive `chronolog_proc.zk_verify` (with `CGZ1` + Adler-32
  validation), and `chronolog_proc.cas_get` / `cas_put` (via hash-verified `SP1X` `admittedCas`
  trailer without modifying `proofs/wasi/core/`). `wasi-sp1-quantum` supports both `CHQW` v1 and
  `/mnt` read-only VFS `CHQ2` v2 + `chronolog_proc.sha256` with persistent open file descriptors
  across `CQCK` v2 checkpoints.
- **4-layer verification & CI**: Layer 1 `specs/tla/Sp1ProofTrust.tla`, Layer 3 `DstCluster`
  revocation/withdrawal/compile/chain replication (`wasi-process-sp1-replication.test.ts`), Layer 4
  Lean 4 `ChronologCore.lean` (`chain_telescope`, `chain_append_valid`, `revocation_monotone`,
  `compile_binding_authorizes`, verified by `nanoda-lean4.wasm`), and `.github/workflows/process-proof.yml`
  (`sp1-guests` two-path ELF reproducibility matrix via `node tools/build-sp1-guests.mjs --guest all --check`).
- **In-OS `zk verify`**: Verifies `chronolog-wasi-process-proof/v2` (`risc0-wasi/v1` + `sp1-rv64-wasi/v1`),
  `chronolog-wasi-process-batch-proof/v1`, `chronolog-wasi-sp1-compile-proof/v1`, and
  `chronolog-wasi-process-chain-proof/v1` (`--step-vk`, `--compiler-vk`, `--aggregator-vk`).
