# WASI process proofs

RISC Zero guests that prove one `wasi-proc-v3` run in the `stdio/v1` profile. The statement,
the engines and the trust model are in [WASI_PROCESS_PROOFS.md](../../docs/WASI_PROCESS_PROOFS.md).

| Crate | Role |
| --- | --- |
| `core` | Journal, metering rewriter port, provable host, outcome mapping; `reference` feature: wasmi engine |
| `guest` | Reference guest (`wasi-reference`): one image for every module |
| `guest-jet` | Jet guest: links one module translated by wasm2c + clang; per-module image |
| `methods` | Embeds the reference guest |
| `host` | `chronolog-wasi-prover`: native runs, jet builds, zkVM execution, proving, verification |
| `verifier` | Portable verifier library and the `zk` WASI command |
| `fixtures` | Differential cases shared with `wasi-process-proof.test.ts` |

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
$B prove request.json out --jet jets/m --po2 18   # out/{receipt.bin,journal.json,proof.json,stats.json}
$B verify out/receipt.bin out/journal.json --jet jets/m
```

A request is the invocation: `{ "module": path, "args": [], "env": {}, "cwd": "/mnt",
"stdin" | "stdinBase64", "timeMs", "intentId", "maxFuel", "maxMemoryBytes", "saltHex"? }`.
`execute` and `prove` recompute the native reference journal and refuse a zkVM journal that
differs. `node --import tsx tools/wasi-process-proof.ts run request.json` prints the journal the
TypeScript runtime produces for the same request.

The jet translator pin covers `/usr/bin/wasm2c` (wabt 1.0.36) and `~/llvm/bin/clang` and
`llvm-ar` (LLVM 19.1.7); override them with `CHRONOLOG_WASI_JET_{WASM2C,CC,AR}`. Any change
of tool or flags changes the pin and every jet image.

`guest-jet/runtime/include/wasm-rt.h` is vendored unchanged from wabt 1.0.36 (Apache-2.0); the
other headers there are minimal freestanding stand-ins for the C library.

`node tools/build-wasi-process-proof.mjs` pins the reference image into the verifier and builds
`artifacts/zk.wasm`.

## Checks

- `cargo test -p chronolog-wasi-prover`: the reference engine commits every pinned fixture journal.
- `vitest run packages/materializer/src/wasi-process-proof.test.ts`: the runtime produces them.
- zkVM: `execute` every fixture on both guests (each compares against the native reference).

## Measurements

See [WASI_PROCESS_PROOFS.md](../../docs/WASI_PROCESS_PROOFS.md#measurements).
