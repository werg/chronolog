// Build proofs/wasm-native/prover: what makes our own proofs of WebAssembly in a session's worker (docs/WASM_NATIVE_PROOFS.md), as packages/materializer/src/wasm-native-prover-wasm.ts.
// Nobody has to trust it, since each device checks what it makes. It has to be of the same version as the checker: build both after a change to proofs/wasm-native.
//
//   node tools/build-wasm-native-prover.ts
import { spawnSync } from 'node:child_process'
import { readFile, writeFile } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'
import { packedSource } from './lib/packed-wasm.ts'
import { embeddedWasmNativeProverBefore } from './lib/receipt-verifier-inputs.ts'

const root = fileURLToPath(new URL('../', import.meta.url)), crate = `${root}proofs/wasm-native/prover`
const { status } = spawnSync(process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo', ['build', '-j4', '--locked', '--release', '--lib', '--target', 'wasm32-unknown-unknown', '--target-dir', 'target/pinned'], {
  cwd: crate, stdio: 'inherit',
  env: {
    ...process.env, RUSTC_WRAPPER: `${root}proofs/wasi/scripts/rustc-reproducible.sh`, CHRONOLOG_EVERY_CRATE: '1',
    // The most that WebAssembly with 32 bits can have
    RUSTFLAGS: `--cfg getrandom_backend="custom" -C target-feature=+simd128,+bulk-memory -C link-arg=--max-memory=${2 ** 32}`,
  },
})
if (status !== 0) throw new Error('the build of the Wasm-native prover failed')
const module = await readFile(`${crate}/target/pinned/wasm32-unknown-unknown/release/chronolog_wasm_native_prover.wasm`)
if (WebAssembly.Module.imports(new WebAssembly.Module(module)).length > 0) throw new Error('The Wasm-native prover imports something')
const embedded = `${root}packages/materializer/src/wasm-native-prover-wasm.ts`
await writeFile(embedded, packedSource(embeddedWasmNativeProverBefore, module, await readFile(embedded, 'utf8').catch(() => '')))
console.log(`wasm-native-prover: ${module.length} bytes`)
