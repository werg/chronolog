// Build proofs/wasi/sp1/vk-setup: Chronolog's import-free wasm32 SP1 Hypercube v6.10.0 RV64IM
// ELF-to-VK computer (`compute_sp1_elf_vk`), outputting `proofs/wasi/artifacts/sp1-vk-setup.wasm`
// and `packages/materializer/assets/sp1-vk-setup.wasm`.
//
//   node tools/build-sp1-vk-setup.ts
import './lib/contain-tmp.ts'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url))
const crateDir = `${root}proofs/wasi/sp1/vk-setup`
const artifactsDir = `${root}proofs/wasi/artifacts`
const assetsDir = `${root}packages/materializer/assets`
const jobs = process.env.CHRONOLOG_PROOF_CARGO_JOBS ?? '2'

const run = (command: string, args: readonly string[], env: NodeJS.ProcessEnv = process.env): void => {
  if (spawnSync(command, [...args], { cwd: root, env, stdio: 'inherit' }).status !== 0) {
    throw new Error(`SP1 VK setup build failed: ${command} ${args.join(' ')}`)
  }
}

run(
  process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo',
  ['+1.93.1', 'build', `-j${jobs}`, '--locked', '--release', '--manifest-path', `${crateDir}/Cargo.toml`, '--lib', '--target', 'wasm32-unknown-unknown'],
  {
    ...process.env,
    RUSTC_WRAPPER: `${root}proofs/wasi/scripts/rustc-reproducible.sh`,
    RUSTFLAGS: '-C link-arg=--max-memory=268435456',
  },
)

const builtPath = `${crateDir}/target/wasm32-unknown-unknown/release/chronolog_wasi_sp1_vk_setup.wasm`
const wasmBytes = await readFile(builtPath)

// Verify the built module is completely import-free and exports the exact expected C ABI.
const compiled = await globalThis.WebAssembly.compile(wasmBytes)
const imports = globalThis.WebAssembly.Module.imports(compiled)
if (imports.length !== 0) {
  throw new Error(`SP1 VK setup wasm must be import-free, found ${imports.length} imports: ${imports.map(i => `${i.module}.${i.name}`).join(', ')}`)
}
const exportsMap = new Map(globalThis.WebAssembly.Module.exports(compiled).map(e => [e.name, e.kind]))
const expectedExports: readonly (readonly [string, WebAssembly.ImportExportKind])[] = [
  ['memory', 'memory'],
  ['chronolog_sp1_vk_alloc', 'function'],
  ['chronolog_sp1_vk_free', 'function'],
  ['chronolog_sp1_elf_vk', 'function'],
]
for (const [name, kind] of expectedExports) {
  if (exportsMap.get(name) !== kind) {
    throw new Error(`SP1 VK setup wasm missing expected export ${name} (${kind})`)
  }
}

await mkdir(artifactsDir, { recursive: true })
await mkdir(assetsDir, { recursive: true })
await copyFile(builtPath, `${artifactsDir}/sp1-vk-setup.wasm`)
await copyFile(builtPath, `${assetsDir}/sp1-vk-setup.wasm`)

const sha256 = createHash('sha256').update(wasmBytes).digest('hex')
console.log(`Built sp1-vk-setup.wasm (${wasmBytes.byteLength} bytes, sha256=${sha256}, 0 host imports)`)
