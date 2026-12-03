import console from 'node:console'
import process from 'node:process'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile, writeFile, mkdir, copyFile, chmod, rm } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const workspace = new URL('../proofs/device-registry/', import.meta.url)
const cargo = process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo'
const reproducibleEnv = { ...process.env, CARGO_TARGET_DIR: fileURLToPath(new URL('target/reproducible/', workspace)), RUSTC_WRAPPER: fileURLToPath(new URL('scripts/rustc-reproducible.sh', workspace)) }
function run(args, options = {}) {
  const result = spawnSync(cargo, args, { cwd: root, encoding: 'utf8', stdio: 'inherit', ...options })
  if (result.status !== 0) throw new Error(`Proof build failed (${result.status}): ${args.join(' ')}`)
  return result.stdout
}
const manifest = fileURLToPath(new URL('Cargo.toml', workspace))
// Cargo fingerprints RUSTC_WRAPPER's path, not its contents. A normalization
// change must rebuild the nested guest and its methods embedding, while keeping
// unrelated native dependency caches. Save the stamp only after a full build.
const wrapperHash = createHash('sha256').update(await readFile(reproducibleEnv.RUSTC_WRAPPER)).digest('hex')
const wrapperStamp = new URL('target/reproducible/guest-wrapper-sha256', workspace)
let previousWrapperHash
try { previousWrapperHash = (await readFile(wrapperStamp, 'utf8')).trim() } catch (error) { if (error.code !== 'ENOENT') throw error }
if (previousWrapperHash !== wrapperHash) {
  await rm(new URL('target/reproducible/riscv-guest/', workspace), { recursive: true, force: true })
  run(['+1.93.1', 'clean', '--manifest-path', manifest, '-p', 'chronolog-device-registry-methods', '--release'], { env: reproducibleEnv })
}
run(['+1.93.1', 'build', '--locked', '--manifest-path', manifest, '-p', 'chronolog-device-registry-prover', '--release'], {
  env: { ...reproducibleEnv, RISC0_BUILD_LOCKED: '1' },
})
const prover = fileURLToPath(new URL('target/reproducible/release/chronolog-device-registry-prover', workspace))
const image = spawnSync(prover, ['image'], { encoding: 'utf8' })
if (image.status !== 0 || !/^pub const IMAGE_ID: \[u32; 8\] = \[[0-9, ]+\];\s*$/.test(image.stdout)) throw new Error('Invalid guest image ID output')
await writeFile(new URL('verifier/src/image-id.rs', workspace), `// Generated from the pinned guest; never supplied by a proof publisher.\n${image.stdout}`)
run(['+1.93.1', 'build', '--locked', '--manifest-path', manifest, '-p', 'chronolog-device-registry-verifier', '--target', 'wasm32-unknown-unknown', '--release'], {
  env: { ...reproducibleEnv, RUSTFLAGS: '-C link-arg=--max-memory=16777216' },
})
const wasmPath = new URL('target/reproducible/wasm32-unknown-unknown/release/chronolog_device_registry_verifier.wasm', workspace)
const bytes = await readFile(wasmPath)
const module = await globalThis.WebAssembly.compile(bytes)
if (globalThis.WebAssembly.Module.imports(module).length !== 0) throw new Error('Verifier has ambient imports')
const artifactDir = new URL('artifacts/', workspace)
await mkdir(artifactDir, { recursive: true })
await copyFile(wasmPath, new URL('device-registry-verifier.wasm', artifactDir))
await chmod(new URL('device-registry-verifier.wasm', artifactDir), 0o644)
const hash = createHash('sha256').update(bytes).digest('hex')
const words = image.stdout.match(/= (\[[0-9, ]+\]);/)[1]
await writeFile(new URL('../packages/materializer/src/device-registry-proof-artifact.ts', import.meta.url),
  `/** Experimental v2 build metadata; the runtime rejects all device-registry proofs.\n * Rebuilding these artifacts does not enable or qualify a proof backend. */\nexport const DEVICE_REGISTRY_VERIFIER_SHA256 = '${hash}'\nexport const DEVICE_REGISTRY_IMAGE_ID: readonly number[] = ${words}\n`)
console.log(`Built experimental import-free verifier (profile remains disabled): ${bytes.length} bytes, sha256 ${hash}`)

const instrumented = spawnSync(process.execPath, ['--import', 'tsx', 'tools/instrument-device-registry-proof.ts'], { cwd: root, stdio: 'inherit' })
if (instrumented.status !== 0) throw new Error('Proof instrumentation failed')
await writeFile(wrapperStamp, `${wrapperHash}\n`)
