# WASI process proofs

RISC Zero guests that prove one `wasi-proc-v3` run in the `posix/v1` profile: drive, pipes,
child processes and recorded reads. The statement,
the engines and the trust model are in [WASI_PROCESS_PROOFS.md](../../docs/WASI_PROCESS_PROOFS.md).

| Crate | Role |
| --- | --- |
| `core` | Journal, metering rewriter port, provable host, outcome mapping; `reference` feature: wasmi engine |
| `guest` | Reference guest (`wasi-reference`): one image for every run, children included |
| `guest-jet` | Jet guest: links one module translated by wasm2c + clang; per-module image; no children |
| `methods` | Embeds the reference guest |
| `host` | `chronolog-wasi-prover`: native runs, jet builds, zkVM execution, proving, verification |
| `verifier` | Portable verifier library and the `zk` WASI command |
| `fixtures` | Differential cases shared with `wasi-process-proof.test.ts`, their programs (`posix`, `pipeline` with `notes`, `coreutil`, `wat`) and proved runs (`proofs/pipeline` on the reference, `proofs/notes-jet` and `proofs/drive-mv-dir-jet`, a directory moved by reference, on jets) |

## Use

Source the proof toolchain (`tools/install-proof-toolchain.sh`, then `env.sh`) and build:

```sh
cargo +1.93.1 build -j4 -p chronolog-wasi-prover --features zkvm
B=target/debug/chronolog-wasi-prover
$B run request.json                          # native reference journal
$B run request.json --output                 # the runtime output it digests
$B execute request.json                      # reference guest in the zkVM: cycles, segments
$B jet-build module.wasm 16777216 jets/m     # translate and build the jet (jet.json, jet.bin)
$B execute request.json --jet jets/m         # jet guest in the zkVM
$B prove request.json out --po2 19           # out/{receipt,journal,output,reads,proof,stats}
$B verify out/receipt.bin out/journal.json --jet jets/m
```

A request is the guest witness `runWasiProcessForProof()` records
(`chronolog-wasi-proof-input/v2`): the normalized invocation, the package programs, the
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

`node tools/build-wasi-process-proof.mjs` pins the reference image into the verifier, builds
`artifacts/zk.wasm` and the import-free verifier the TypeScript runtime meters, and writes the
pins (`wasi-process-proof-artifact.ts`, including the jet translator pin).
`node --import tsx tools/wasi-process-proof.ts fixtures` regenerates `fixtures/cases.json` from
its scenarios.

## Checks

- `cargo test -p chronolog-wasi-prover`: the reference engine commits every pinned fixture journal.
- `vitest run packages/materializer/src/wasi-process-proof.test.ts`: the runtime produces them.
- zkVM: `node --import tsx tools/wasi-process-proof.ts jet-differential <prover> <work-dir>`
  builds a jet per module and executes every proven case on it (each compares against the native
  reference and the runtime's journal); cases that start a child must be refused.

## Measurements

See [WASI_PROCESS_PROOFS.md](../../docs/WASI_PROCESS_PROOFS.md#measurements).
