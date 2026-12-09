# Machine test emulator

`riscv-reactor.wasm` is the RISC-V core's WebAssembly reactor build from chronolog-os
(`packages/riscv-core/reactor`, `cargo build --release --target wasm32-unknown-unknown`,
chronolog-os commit 102f5f2). The `chronolog:machine` tests (`src/machine-bridge.test.ts`) run it as a
pinned emulator. It is test content only: a log pins its emulator by CAS hash in a derivation
descriptor, and nothing in this package depends on this copy.
