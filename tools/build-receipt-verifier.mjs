// Build proofs/wasi/verifier: Chronolog's one receipt checker as an import-free wasm module, its
// metered form, the `zk` WASI command, and their pins (packages/materializer/src/receipt-verifier-artifact.ts).
//
//   source <risc0-cache>/env.sh && node tools/build-receipt-verifier.mjs
//
// The reference image it compiles in is pinned by tools/build-wasi-process-proof.mjs, which runs this last.
import { spawnSync } from 'node:child_process'
import { copyFile, mkdir } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url))
const base = `${root}proofs/wasi`
const target = process.env.CHRONOLOG_PROOF_TARGET ?? `${base}/target/reproducible`
const env = { ...process.env, CARGO_TARGET_DIR: target, RUSTC_WRAPPER: `${base}/scripts/rustc-reproducible.sh` }
const run = (/** @type {string} */ command, /** @type {string[]} */ args, env = process.env) => {
  if (spawnSync(command, args, { cwd: root, env, stdio: 'inherit' }).status !== 0) throw new Error(`Receipt verifier build failed: ${command} ${args.join(' ')}`)
}
const cargo = (/** @type {string[]} */ what, more = {}) =>
  run(process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo', ['+1.93.1', 'build', '--locked', '-j4', '--release', '--manifest-path', `${base}/Cargo.toml`, '-p', 'chronolog-wasi-verifier', ...what], { ...env, ...more })
cargo(['--lib', '--target', 'wasm32-unknown-unknown'], { RUSTFLAGS: '-C link-arg=--max-memory=16777216' })
cargo(['--bin', 'zk', '--target', 'wasm32-wasip1'])
await mkdir(`${base}/artifacts`, { recursive: true })
await copyFile(`${target}/wasm32-unknown-unknown/release/chronolog_wasi_verifier.wasm`, `${base}/artifacts/receipt-verifier.wasm`)
await copyFile(`${target}/wasm32-wasip1/release/zk.wasm`, `${base}/artifacts/zk.wasm`)
run(process.execPath, ['--import', 'tsx', 'tools/pin-receipt-verifier.ts'])
