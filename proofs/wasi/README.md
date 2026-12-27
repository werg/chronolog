# WASI process proofs

RISC Zero guests that prove one `wasi-proc-v3` run in the `posix/v1` profile: drive, pipes,
child processes and recorded reads. The statement,
the engines and the trust model are in [WASI_PROCESS_PROOFS.md](../../docs/WASI_PROCESS_PROOFS.md).

| Crate | Role |
| --- | --- |
| `core` | Statement ([RUN_STATEMENT.md](../../docs/RUN_STATEMENT.md)), witness, metering rewriter port, provable host, outcome mapping; `reference` feature: wasmi engine |
| `guest` | Reference guest (`wasi-reference`): one image for every run, children included |
| `guest-jet` | Jet guest: links one module translated by wasm2c + clang; per-module image; no children |
| `methods` | Embeds the reference guest |
| `host` | `chronolog-wasi-prover`: native runs, jet builds, zkVM execution, proving, verification |
| `verifier` | Chronolog's one receipt checker (`receipt-verifier.wasm`), its profile, and the `zk` WASI command |
| `fixtures` | Differential cases shared with `wasi-process-proof.test.ts`, their programs (`posix`, `pipeline` with `notes`, `coreutil`, `wat`) and proved runs (`proofs/pipeline` on the reference, `proofs/notes-jet` and `proofs/drive-mv-dir-jet`, a directory moved by reference, on jets) |

## Use

Source the proof toolchain (`tools/install-proof-toolchain.sh`, then `env.sh`) and build:

```sh
cargo +1.93.1 build -j4 -p chronolog-wasi-prover --features zkvm
B=target/debug/chronolog-wasi-prover
$B run request.json                          # native reference journal: the run's name
$B run request.json --output                 # the runtime output it digests
$B execute request.json                      # reference guest in the zkVM: cycles, segments
$B jet-build module.wasm 16777216 jets/m     # translate and build the jet (jet.json, jet.bin)
$B execute request.json --jet jets/m         # jet guest in the zkVM
$B prove request.json out --po2 19           # out/{receipt,journal,output,reads,proof,stats}
$B verify out/receipt.bin out/journal.bin --jet jets/m
```

A request is the guest witness `runWasiProcessForProof()` records
(`chronolog-wasi-proof-input/v4`, read by `chronolog_wasi_proof_core::request`): the normalized invocation, the package programs, the
committed drive entries, listings and page-file nodes the run opened, and the recorded topic
answers and account lookups. `node --import tsx tools/wasi-process-proof.ts input <case> out.json`
writes a fixture case's witness; `certify out.json out bundle.json` turns `prove` output into a
certificate and the bundle `zk verify` reads. `execute` and `prove` recompute the native
reference journal and refuse a zkVM journal that differs.

The jet translator pin covers `/usr/bin/wasm2c` (wabt 1.0.36) and `~/llvm/bin/clang` and
`llvm-ar` (LLVM 19.1.7); override them with `CHRONOLOG_WASI_JET_{WASM2C,CC,AR}`. Any change
of tool or flags, or of a file the jet guest compiles (`guest-jet` and the `core` crate's
sources), changes the pin and every jet image.

`guest-jet/runtime/include/wasm-rt.h` is vendored unchanged from wabt 1.0.36 (Apache-2.0); the
other headers there are minimal freestanding stand-ins for the C library.

`node tools/build-wasi-process-proof.mjs` pins the reference image and the jet translator
(`wasi-process-proof-artifact.ts`). It ends with `node tools/build-receipt-verifier.mjs`, which builds
the import-free checker the TypeScript runtime meters and the `zk` command, and which a change to
`verifier` alone needs.
`node --import tsx tools/wasi-process-proof.ts fixtures` regenerates `fixtures/cases.json` from
its scenarios.

## Tools and receipt profile

`tools/install-proof-toolchain.sh <absolute-cache> all` installs the pinned tools, and `jets` also the
translator's; source the `env.sh` it writes. The workflow `process-receipts.yml` builds the guests, pins
them and proves every directory of `fixtures/proofs` again: push to the branch `build/receipts`, and
commit what its artifact `process-receipts` holds. The SP1 receipts in `fixtures/proofs-sp1` are made by
[`scripts/sp1-receipts.sh`](scripts/sp1-receipts.sh) on a computer with 48 GB or more; a round that was stopped goes on where it was. RISC Zero and r0vm are 3.1.0, and the host compiler is Rust 1.93.1. Keep
`RISC0_HOME` and `RISC0_SERVER_PATH` when using an isolated installation. Host and guests have
separate committed lockfiles. `scripts/rustc-reproducible.sh` keeps paths out of what is built.

`verifier/src/profile.rs` pins the recursion control root and po2 18. The public format is one
resolved succinct STARK: the checker refuses development, composite and Groth16 receipts before it
decodes them, checks the exact image and journal, and requires a successful exit and no unresolved
assumptions. Poseidon2 is the only proof hash suite.

The [upstream security model](https://dev.risczero.com/api/security-model) states 96-bit execution
and 99-bit recursion soundness targets under its Random Oracle Model and Toy Problem conjecture.
These are separate from ML-DSA-65's security category and from any measured cost of an attack with a
quantum computer. Upstream qualifies the mathematical status of its zero-knowledge argument. No
external audit or complete proof of the implementation is claimed.

## Checks

- `cargo test -p chronolog-wasi-verifier`: a receipt holds for its image and its exact bytes only.
- `node tools/test-receipt-verifier.ts`: the committed receipts in Node, Chromium and workerd.

- `cargo test -p chronolog-wasi-prover`: the reference engine commits every pinned fixture journal.
- `vitest run packages/materializer/src/wasi-process-proof.test.ts`: the runtime produces them.
- zkVM: `node --import tsx tools/wasi-process-proof.ts jet-differential <prover> <work-dir>`
  builds a jet per module and executes every proven case on it (each compares against the native
  reference and the runtime's journal); cases that start a child must be refused.

## Measurements

See [WASI_PROCESS_PROOFS.md](../../docs/WASI_PROCESS_PROOFS.md#measurements).
