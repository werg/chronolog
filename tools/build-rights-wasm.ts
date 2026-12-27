#!/usr/bin/env node
// Builds rust/core/rights/rights.wasm, the module that says who may do what in a log, with the pinned toolchain. It is part of what a log is, so it has the same bytes
// wherever it is built. `--check` builds it again and compares; `--check-sources` only fails when the sources are no longer those of the manifest.
import { createHash } from 'node:crypto'
import { readFile, readdir, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { lockedFor } from './lib/crate-lock.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..'), core = join(root, 'rust/core'), crate = join(core, 'rights')
const FLAGS = '-C link-arg=--max-memory=1073741824 -C link-arg=-zstack-size=65536'
const WORDS = ['answer', 'drop', 'get', 'list', 'set', 'topic']
const target = process.env.CARGO_TARGET_DIR ?? join(core, 'target/rights')
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

const sources = ['Cargo.toml', 'rights/Cargo.toml', ...(await readdir(join(crate, 'src'))).filter(f => f.endsWith('.rs') && f !== 'tests.rs').map(f => `rights/src/${f}`)].sort()
const h = createHash('sha256').update(FLAGS)
for (const f of sources) h.update(`${f}\0`).update(await readFile(join(core, f))).update('\0')
// Of the lock only what this crate is built from: another crate in the workspace changes nothing here
h.update(lockedFor(await readFile(join(core, 'Cargo.lock'), 'utf8'), ['chronolog-rights']))
const sourceSha256 = h.update(await readFile(join(root, 'rust-toolchain.toml'))).digest('hex')
const wasmPath = join(crate, 'rights.wasm'), manifestPath = join(crate, 'rights.manifest.json')

function build(): Promise<Buffer> {
  // No path of this machine in the module
  const flags = `${FLAGS} --remap-path-prefix=${root}=/chronolog --remap-path-prefix=${process.env.CARGO_HOME ?? join(process.env.HOME ?? '', '.cargo')}=/cargo`
  const made = spawnSync(process.execPath, ['tools/protocol-cargo.ts', 'build', '--locked', '--release', '--manifest-path', 'rust/core/Cargo.toml', '-p', 'chronolog-rights', '--target', 'wasm32-unknown-unknown'],
    { cwd: root, stdio: 'inherit', env: { ...process.env, CARGO_TARGET_DIR: target, RUSTFLAGS: flags } })
  if (made.error) throw made.error
  if (made.status !== 0) throw new Error('RIGHTS_WASM_BUILD_FAILED')
  return readFile(join(target, 'wasm32-unknown-unknown/release/chronolog_rights.wasm'))
}

if (process.argv.includes('--check') || process.argv.includes('--check-sources')) {
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as { readonly sourceSha256: string; readonly wasmSha256: string }, bytes = await readFile(wasmPath)
  const stale = manifest.sourceSha256 !== sourceSha256 || manifest.wasmSha256 !== sha256(bytes) || (process.argv.includes('--check') && !bytes.equals(await build()))
  if (stale) {
    console.error('RIGHTS_WASM_STALE: rights.wasm is not what its sources give. Run: node tools/build-rights-wasm.ts')
    process.exit(1)
  }
  console.log('rights.wasm is what its sources give')
} else {
  const bytes = await build(), module = new WebAssembly.Module(new Uint8Array(bytes))
  const asks = WebAssembly.Module.imports(module).map(i => `${i.module}.${i.name}`).sort()
  if (asks.join() !== WORDS.map(w => `state.${w}`).join()) throw new Error(`RIGHTS_WASM_IMPORTS: ${asks.join(', ')}`)
  await writeFile(wasmPath, bytes)
  await writeFile(manifestPath, `${JSON.stringify({ format: 'chronolog-rights-wasm/v1', flags: FLAGS, sources: sources.map(f => `rust/core/${f}`), sourceSha256, wasmSha256: sha256(bytes) }, null, 2)}\n`)
  console.log('rights.wasm', bytes.length, sha256(bytes))
}
