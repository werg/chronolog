# WASI process proofs

Status: implemented for the `stdio/v1` profile of `wasi-proc-v3`; see [What is not covered](#what-is-not-covered).

A process proof is a RISC Zero receipt that one `wasi-proc-v3` run happened: this module, started
from this invocation, read this input, and produced this output with this much fuel. A
verifier checks the receipt instead of re-running the command. The code is in
[`proofs/wasi`](../proofs/wasi/README.md). The statement builder and certificate checks are in
[`wasi-process-proof.ts`](../packages/materializer/src/wasi-process-proof.ts).

## The statement

Both proving engines commit the same journal, a fixed-order JSON object:

```json
{"format":"chronolog-wasi-process-run/v1","profile":"wasi-proc-v3","io":"stdio/v1",
 "module":"cas:sha256-…","metered":"<sha256 of the metered module>"|null,"maxMemoryBytes":N,
 "preState":"…","input":"…","postState":"…","outputs":"…",
 "outcome":"exit|fuel_exhausted|stack_exhausted|trapped|module_rejected","exitCode":N|null,
 "fuel":{"limit":N,"used":N}}
```

| Field | Meaning |
| --- | --- |
| `module` | Blob DAG root of the module bytes, as in a descriptor's `program` (`cas:sha256-…`) |
| `metered` | SHA-256 of the bytes the metering rewriter produced (`instrumentWasmModule`); `null` when it rejected the module |
| `preState` | `H("chronolog-wasi-pre-state/v1", salt ‖ stableJson{args, cwd, env, fds:"stdio/v1", intentId, maxFuel, maxMemoryBytes, timeMs})`. `env` is the sorted `K=V` list the guest sees, `PWD` included |
| `input` | `H("chronolog-wasi-input/v1", salt ‖ stdin)` |
| `outputs` | `H("chronolog-wasi-outputs/v1", stableJson(output))`, where `output` is exactly the runtime's result: `{exitCode, stdout, stderr, commands, writes, usage}` or `{rejected:"wasi:<outcome>"}` |
| `postState` | `H("chronolog-wasi-post-state/v1", stableJson{commands, writes})`: the durable effects. Empty in `stdio/v1` |
| `fuel` | `limit` is the effective `maxFuel`; `used` is the runtime meter's consumption (the limit when exhausted, 0 when rejected) |

`H(d, x)` is `SHA-256(u32be(len d) ‖ d ‖ 0x00 ‖ x)`. The salt is 32 bytes, zero for public
inputs; a private salt hides low-entropy arguments and input from the receipt. `stableJson` sorts
keys in UTF-16 order and writes strings as `JSON.stringify` does.

`runWasiProcessForProof()` runs a process with the ordinary runtime and returns the journal its
proof must commit. It refuses (`WASI_PROCESS_NOT_PROVABLE`) a run that used anything outside the
profile: drive paths, CAS, topics, SQL, `spawn`, exception handling or any import the provable
host does not implement.

## The provable host (`stdio/v1`)

`chronolog-wasi-proof-core` ports the runtime's host to Rust, bit for bit: argument and
environment calls, clocks (fixed at `timeMs`), the deterministic random stream, standard
streams (stdin, stdout and stderr, the 4 MiB cap), the `/` preopen, `chronolog_proc.sha256`,
`sha1`, `last_out_len`, `read_last_out`, and `wasi_ext` `dup2`, `proc_ids`, `sig_next`, `tty_get`
and `tty_set`. Host fuel charges, the fuel global synchronization, the order of range faults and
the trap classification (`fuel_exhausted` when the fuel global is at or below zero, then
`stack_exhausted` above the weighted depth 1024, else `trapped`) follow `wasi-proc-v3.ts`. A call
the profile does not cover stops the guest: nothing is proved rather than something different.

The metering rewriter is also ported (`meter.rs`). For a module and memory limit it produces
the same bytes as `instrumentWasmModule`. That makes fuel engine-independent: every engine runs
the same metered program, so `fuel.used` is the same number in the runtime, in the reference
interpreter and in the translated jet.

## Two engines, one journal

**Reference** (`guest/src/bin/wasi-reference.rs`). One pinned image proves any module. The guest
receives the module bytes, hashes them into the blob DAG root, meters them, validates them and
interprets the metered module with wasmi (2.0.6, portable dispatch). The image id never changes
with the module, so verifiers pin a single image, like the sequence guests.

**Jet** (`guest-jet`). The metered module is translated ahead of time to C with wasm2c and
compiled for RV32IM with clang, then linked into a guest that shares the host, outcome mapping
and journal code with the reference. Each module gets its own image. The image id is bound to
the translation:

- the module's blob DAG root, the metered digest and `maxMemoryBytes` are constants in the
  binary, and the guest commits them in the journal;
- the translator pin (`chronolog-wasi-jet-translator/v1`) is a digest over the wasm2c binary
  and version, the clang and llvm-ar binaries, the wasm2c flags, the vendored `wasm-rt.h`, the
  freestanding headers, the jet runtime, the guest source and its lockfile. It is stored in the
  ELF (`.rodata.chronolog_jet_translator`) and in the build record;
- the jet build record (`chronolog-wasi-jet-build/v1`) names module, metered digest, memory limit,
  translator pin and image id. Anyone holding the module rebuilds the jet with
  `chronolog-wasi-prover jet-build` and gets the same image id.

A verifier accepts the reference image always and a jet image only when it trusts the build
record, by rebuilding it or by trusting whoever did. The certificate's `image` field is a claim
and is never trusted by itself.

**Equivalence.** The jet runs the same metered bytes, so fuel is identical by construction; the
fuel global, depth global and grow flag are read through wasm2c's exported globals. A trap ends
the guest through the shared outcome mapping (wasm2c's trap handler never returns). Linear
memory is reserved at its declared maximum, so `memory.grow` fails exactly when the runtime's
does. Floating point is soft float in the zkVM: IEEE-exact for the operations Wasm defines
(`nearbyint` is `rint`, round half to even). NaN payloads are canonicalized by the rewriter.
`-ffp-contract=off` forbids fused operations. The evidence is differential, not a proof of the
translator:

- `proofs/wasi/fixtures/cases.json` pins the journal of 15 runs (a C command built with WASI SDK,
  a Rust coreutil using `chronolog_proc.sha256` and floats, and WAT cases for every outcome:
  fuel exhaustion in a loop and in a host call, recursion, a trap after output, `proc_exit`,
  memory growth past the maximum, float edge cases, a rejected module and an unprovable import).
  `wasi-process-proof.test.ts` checks the TypeScript runtime produces each journal;
  `reference_matches_the_runtime_journals` checks the native reference engine does;
- `chronolog-wasi-prover execute` and `prove` recompute the native reference journal for every zkVM
  run and refuse to report a diverging one (`ENGINE_DIVERGENCE`). Every case was executed in the
  zkVM on both guests and committed the pinned journal;
- implementation mutations are detected by those checks: reading the jet's fuel global off by
  one, ignoring the depth global when classifying a trap, letting `memory.grow` pass the
  declared maximum, and rounding `nearest` by truncation each made the jet's zkVM journal
  diverge (`ENGINE_DIVERGENCE` on `filter-count`, `recurse`, `grow` and `float`); dropping the
  base host-call charge made `reference_matches_the_runtime_journals` fail; on the TypeScript
  side the fuel and profile-guard mutations in `tools/mutations/wasm.json` fail
  `wasi-process-proof.test.ts`;
- the metering port produces byte-identical output to `instrumentWasmModule` on
  chronolog-filter, jq, wcc, the Chronolog OS shell and sqlite3.

## Certificates

```ts
{
  format: 'chronolog-wasi-process-proof/v1',
  journal: string,                 // the journal text, byte for byte
  outputJson?: string,             // the disclosed output; must hash to `outputs`
  proof: {
    profile: 'risc0-wasi/v1', engine: 'reference' | 'jet',
    image: string,                 // RISC Zero image id (claim)
    receipt: string,               // base64 bincode succinct receipt
    jet?: { format: 'chronolog-wasi-jet-build/v1', module, metered, maxMemoryBytes, translator, imageId },
  },
}
```

The receipt profile is the one every Chronolog receipt uses (`proofs/common`): one succinct
STARK under the pinned recursion root, Poseidon2 only, no fake, composite or Groth16 receipts.
`verifyWasiProcessProof()` checks the receipt through a caller-supplied verifier (the pinned
verifier WASM for the reference image), the jet record against the statement, the disclosed
output against `outputs` and `postState`, and optionally the expected module and invocation.

A certificate is self-contained, so it travels in a page-observation packet as
`{ certificate, nodes: [] }`. For a page-observation certificate it is the evidence that a
`wasi-proc-v3` derivation produced its output; a receiver checks it instead of replaying the
command. Evidence kind `process-proof` is not yet registered in the page-observation verifier.

## Verifier

`proofs/wasi/verifier` builds the portable verifier: the library ABI of the other Chronolog
verifiers (`chronolog_zk_verify` for the pinned reference image, `chronolog_zk_verify_image` for
an explicitly named jet image) and the `zk` WASI command Chronolog OS installs as `/pkg/zk`.

## Measurements

One machine (16 threads, 30 GB, CPU prover through `r0vm` 3.1.0, `RISC0_PROVER=ipc`), shared
with other jobs at a load average of about 45 during the proofs, so wall times are upper bounds;
cycle counts are exact. User cycles from `chronolog-wasi-prover execute`; every run committed
the same journal on both guests.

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

Verifying either receipt with the `zk` command (1.5 MB WASI) under the runtime's fuel meter
costs about 522 M metered instructions, 0.3–0.7 s.

That is 23x faster wall time (32x fewer total cycles; the jet's time is dominated by the fixed
recursion to a succinct receipt). Building the jet took 23 s for the first module after the
guest's dependencies were compiled, and rebuilding it in another directory or target produced
the same image id. Proving time grows with segments, so for the 49 KB runs the cycle ratio
(16–26x) is the expected proving speedup.

## What is not covered

- Runs that touch the drive, CAS, topics, SQL, sockets, `spawn`/`posix_spawn`, the log, or
  exception handling. These need the read set in the statement and are refused today.
- `wasi-proc-v3` quanta (Asyncify continuations) and multi-instance process trees.
- The translator is not verified; jet equivalence rests on the differential cases and on
  determinism of the pinned toolchain. Reproducibility of the jet image across machines was not
  checked (one machine built every jet).
- The TypeScript verifier has no jet path built in; callers pass `verifyJet`.
