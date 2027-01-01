#!/usr/bin/env node
// Builds the program of the `he` domain (rust/he/program, docs/HOMOMORPHIC.md §12) with the pinned toolchain into rust/he/program/program.wasm, with a manifest of the hashes of
// sources and module. `--check` rebuilds nothing: it fails when they no longer match.
import { createHash } from 'node:crypto'
import { readdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { sourceBytes } from './lib/workspace-source.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const crate = 'rust/he/program'
// All that the module is made of: itself, the library below it, and the reader of CBOR heads
const sources = ['rust-toolchain.toml', `${crate}/Cargo.lock`, `${crate}/Cargo.toml`, 'rust/he/Cargo.toml', 'rust/core/Cargo.toml', 'rust/core/tree/Cargo.toml']
for (const folder of [`${crate}/src`, 'rust/he/src', 'rust/core/tree/src']) for (const f of await readdir(join(root, folder), { recursive: true })) if (f.endsWith('.rs')) sources.push(`${folder}/${f}`)
sources.sort()
// More than any log allows: the host lowers it. ML-KEM works in arrays on the stack
const FLAGS = '-C link-arg=--max-memory=1073741824 -C link-arg=-zstack-size=262144'
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

const h = createHash('sha256').update(FLAGS)
for (const f of sources) h.update(`${f}\0`).update(sourceBytes(f, await readFile(join(root, f)))).update('\0')
const sourceSha256 = h.digest('hex')

if (process.argv.includes('--check')) {
  const manifest = JSON.parse(await readFile(join(root, crate, 'manifest.json'), 'utf8')) as { sourceSha256: string; wasmSha256: string }
  if (manifest.sourceSha256 !== sourceSha256 || manifest.wasmSha256 !== sha256(await readFile(join(root, crate, 'program.wasm')))) {
    console.error('HE_PROGRAM_STALE: run node tools/build-he-program.ts')
    process.exit(1)
  }
  console.log('The program of the he domain is up to date')
} else {
  // No path of this machine in the module
  const flags = `${FLAGS} --remap-path-prefix=${root}=/chronolog --remap-path-prefix=${process.env.CARGO_HOME ?? join(process.env.HOME ?? '', '.cargo')}=/cargo`
  const result = spawnSync(process.execPath, [
    'tools/protocol-cargo.ts', 'rustc', '--lib', '--locked', '--release', '--crate-type', 'cdylib', '--manifest-path', `${crate}/Cargo.toml`, '--target', 'wasm32-unknown-unknown',
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, RUSTFLAGS: flags } })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('HE_PROGRAM_BUILD_FAILED')
  const bytes = await readFile(join(process.env.CARGO_TARGET_DIR ?? join(root, crate, 'target'), 'wasm32-unknown-unknown/release/chronolog_he_program.wasm'))
  await writeFile(join(root, crate, 'program.wasm'), bytes)
  await writeFile(join(root, crate, 'manifest.json'), `${JSON.stringify({ sourceSha256, wasmSha256: sha256(bytes) }, null, 2)}\n`)
  console.log('program.wasm', bytes.length)
}
