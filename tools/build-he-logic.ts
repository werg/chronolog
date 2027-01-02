#!/usr/bin/env node
// Builds `logic.wasm` (rust/he/logic, docs/HOMOMORPHIC_LOGIC.md §7) with the pinned toolchain into packages/he/wasm, with a manifest of the hashes of sources and module. It imports nothing.
// `--check` rebuilds nothing: it fails when they no longer match.
import { createHash } from 'node:crypto'
import { readdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { anyFolder, builtHere, NOT_TO_COMMIT } from './lib/built-on.ts'
import { sourceBytes } from './lib/workspace-source.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const crate = 'rust/he/logic'
const wasmFile = join(root, 'packages/he/wasm/logic.wasm'), manifestFile = join(root, 'packages/he/wasm/logic.manifest.json')
const EXPORTS = ['memory', ...['alloc', 'free', 'out_ptr', 'out_len', 'key', 'seal', 'open', 'load', 'begin', 'step', 'output'].map(name => `logic_${name}`)]
/** What the linker tells of the memory's layout. Nobody uses it. */
const LAYOUT = ['__data_end', '__heap_base']
// A key and a run take some 200 MB. The digits' transforms are what takes the time, and SIMD does them about three times as fast
const FLAGS = '-C target-feature=+simd128 -C link-arg=--max-memory=2147483648 -C link-arg=-zstack-size=262144'
const sources = ['rust-toolchain.toml', `${crate}/Cargo.lock`, `${crate}/Cargo.toml`, 'rust/he/Cargo.toml', 'rust/core/Cargo.toml', 'rust/core/tree/Cargo.toml']
for (const folder of [`${crate}/src`, 'rust/he/src', 'rust/core/tree/src']) for (const f of await readdir(join(root, folder), { recursive: true })) if (f.endsWith('.rs')) sources.push(`${folder}/${f.replaceAll('\\', '/')}`)
sources.sort()
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

const h = createHash('sha256').update(FLAGS)
for (const f of sources) h.update(`${f}\0`).update(sourceBytes(f, await readFile(join(root, f)))).update('\0')
const sourceSha256 = h.digest('hex')

if (process.argv.includes('--check')) {
  const manifest = JSON.parse(await readFile(manifestFile, 'utf8')) as { sourceSha256: string; wasmSha256: string }
  if (manifest.sourceSha256 !== sourceSha256 || manifest.wasmSha256 !== sha256(await readFile(wasmFile))) {
    console.error('HE_LOGIC_STALE: run node tools/build-he-logic.ts')
    process.exit(1)
  }
  console.log('logic.wasm is up to date')
} else {
  const apart = anyFolder(root), targets = join(process.env.CARGO_TARGET_DIR ?? join(root, crate, 'target'), apart.target)
  // No path of this machine in the module
  const flags = `${FLAGS} --remap-path-prefix=${root}=/chronolog --remap-path-prefix=${process.env.CARGO_HOME ?? join(process.env.HOME ?? '', '.cargo')}=/cargo`
  const result = spawnSync(process.execPath, [
    'tools/protocol-cargo.ts', 'rustc', '--lib', '--locked', '--release', '--crate-type', 'cdylib', '--manifest-path', `${crate}/Cargo.toml`, '--target', 'wasm32-unknown-unknown', '--features', 'module',
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, ...apart.env, CARGO_TARGET_DIR: targets, RUSTFLAGS: flags } })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('HE_LOGIC_BUILD_FAILED')
  const bytes = await readFile(join(targets, 'wasm32-unknown-unknown/release/chronolog_he_logic.wasm')), module = new WebAssembly.Module(bytes)
  const imports = WebAssembly.Module.imports(module)
  if (imports.length > 0) throw new Error(`HE_LOGIC_IMPORTS: ${imports.map(i => `${i.module}.${i.name}`).join(', ')}`)
  const exported = WebAssembly.Module.exports(module).map(e => e.name).filter(name => !LAYOUT.includes(name))
  if (exported.toSorted().join() !== EXPORTS.toSorted().join()) throw new Error(`HE_LOGIC_EXPORTS: ${exported.join(', ')}`)
  await writeFile(wasmFile, bytes)
  await writeFile(manifestFile, `${JSON.stringify({ sourceSha256, wasmSha256: sha256(bytes) }, null, 2)}\n`)
  console.log('logic.wasm', bytes.length, sha256(bytes))
  if (!builtHere) console.warn(NOT_TO_COMMIT)
}
