// Build proofs/wasi/sp1/verifier: Chronolog's import-free wasm32 STARK verifier for SP1 Hypercube
// v6.10.0 RV64IM Mode B process proofs, its metered form, and its pins
// (packages/materializer/src/sp1-receipt-verifier-artifact.ts).
//
//   node tools/build-sp1-receipt-verifier.ts
import { spawnSync } from 'node:child_process'
import { copyFile, mkdir } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url))
const sp1Dir = `${root}proofs/wasi/sp1/verifier`
const artifactsDir = `${root}proofs/wasi/artifacts`
const run = (command: string, args: readonly string[], env: NodeJS.ProcessEnv = process.env): void => {
  if (spawnSync(command, [...args], { cwd: root, env, stdio: 'inherit' }).status !== 0) {
    throw new Error(`SP1 receipt verifier build failed: ${command} ${args.join(' ')}`)
  }
}

run(
  process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo',
  ['+1.93.1', 'build', '-j4', '--locked', '--release', '--manifest-path', `${sp1Dir}/Cargo.toml`, '--lib', '--target', 'wasm32-unknown-unknown'],
  {
    ...process.env,
    RUSTC_WRAPPER: `${root}proofs/wasi/scripts/rustc-reproducible.sh`,
    RUSTFLAGS: '-C link-arg=--max-memory=16777216',
  },
)
await mkdir(artifactsDir, { recursive: true })
await copyFile(
  `${sp1Dir}/target/wasm32-unknown-unknown/release/chronolog_wasi_sp1_verifier.wasm`,
  `${artifactsDir}/sp1-receipt-verifier.wasm`,
)
run(process.execPath, ['--import', 'tsx', 'tools/pin-sp1-receipt-verifier.ts'])
