// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import console from 'node:console'
import process from 'node:process'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, URL } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const proof = new URL('../proofs/common/', import.meta.url)
const workspace = new URL('keccak-qualification/', proof)
const target = fileURLToPath(new URL('target/', workspace))
const env = { ...process.env, CARGO_TARGET_DIR: target, RISC0_BUILD_LOCKED: '1',
  RUSTC_WRAPPER: fileURLToPath(new URL('scripts/rustc-reproducible.sh', proof)) }
function run(command, args, extraEnv = {}) {
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit', env: { ...env, ...extraEnv } })
  if (result.status !== 0) throw new Error(`Keccak qualification failed (${result.status}): ${command}`)
}
const cargo = process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo'
const manifest = fileURLToPath(new URL('Cargo.toml', workspace))
run(cargo, ['+1.93.1', 'test', '--locked', '--manifest-path', manifest, '-p', 'chronolog-proof-keccak-vectors'])
run(cargo, ['+1.93.1', 'build', '--locked', '--manifest-path', manifest, '-p', 'chronolog-proof-keccak-check', '--release'])
const checker = fileURLToPath(new URL('target/release/chronolog-proof-keccak-check', workspace))
for (const po2 of ['16', '17']) run(checker, [], { RISC0_KECCAK_PO2: po2 })
console.log('SHAKE native/guest parity passed at Keccak po2=16 and 17; execution only, no proof generated.')
