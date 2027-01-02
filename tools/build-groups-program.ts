#!/usr/bin/env node
// Builds the program `groups` (rust/private/groups-program, docs/PRIVATE_COMPUTE_PHASE2-4.md §6.6) with the pinned toolchain into packages/derivations/wasm/groups.wasm, the same bytes in any folder, with a manifest of the hashes of
// sources and module. `--check` rebuilds nothing: it fails when they no longer match.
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
const workspace = 'rust/private', crate = `${workspace}/groups-program`
const wasmFile = join(root, 'packages/derivations/wasm/groups.wasm'), manifestFile = join(root, 'packages/derivations/wasm/groups.manifest.json')
// All that the module is made of: itself, three files of the program `tasks`, who can read under which `runs`, the draw, and the state tree. The workspace's files change with its other crates too, and then it has to be built anew
const sources = ['rust-toolchain.toml', `${workspace}/Cargo.lock`, `${workspace}/Cargo.toml`, `${crate}/Cargo.toml`, `${workspace}/runs/Cargo.toml`, `${workspace}/draw/Cargo.toml`, 'rust/core/Cargo.toml', 'rust/core/tree/Cargo.toml',
  ...['cbor', 'state', 'module'].map(name => `${workspace}/tasks-program/src/${name}.rs`)]
for (const folder of [`${crate}/src`, `${workspace}/runs/src`, `${workspace}/draw/src`, 'rust/core/tree/src']) for (const f of await readdir(join(root, folder), { recursive: true })) if (f.endsWith('.rs')) sources.push(`${folder}/${f}`)
sources.sort()
// More than any log allows: the host lowers it
const FLAGS = '-C link-arg=--max-memory=1073741824 -C link-arg=-zstack-size=131072'
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

const h = createHash('sha256').update(FLAGS)
for (const f of sources) h.update(`${f}\0`).update(sourceBytes(f, await readFile(join(root, f)))).update('\0')
const sourceSha256 = h.digest('hex')

if (process.argv.includes('--check')) {
  const manifest = JSON.parse(await readFile(manifestFile, 'utf8')) as { sourceSha256: string; wasmSha256: string }
  if (manifest.sourceSha256 !== sourceSha256 || manifest.wasmSha256 !== sha256(await readFile(wasmFile))) {
    console.error('GROUPS_PROGRAM_STALE: run node tools/build-groups-program.ts')
    process.exit(1)
  }
  console.log('The program groups is up to date')
} else {
  // No path of this machine in the module
  const flags = `${FLAGS} --remap-path-prefix=${root}=/chronolog --remap-path-prefix=${process.env.CARGO_HOME ?? join(process.env.HOME ?? '', '.cargo')}=/cargo`
  const apart = anyFolder(root), targets = join(process.env.CARGO_TARGET_DIR ?? join(root, workspace, 'target'), apart.target)
  const result = spawnSync(process.execPath, [
    'tools/protocol-cargo.ts', 'rustc', '--lib', '--locked', '--release', '--crate-type', 'cdylib', '--manifest-path', `${crate}/Cargo.toml`, '--target', 'wasm32-unknown-unknown',
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, ...apart.env, CARGO_TARGET_DIR: targets, RUSTFLAGS: flags } })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('GROUPS_PROGRAM_BUILD_FAILED')
  const bytes = await readFile(join(targets, 'wasm32-unknown-unknown/release/chronolog_groups_program.wasm'))
  // The host gives it the state, and nothing else
  const other = WebAssembly.Module.imports(new WebAssembly.Module(bytes)).filter(i => i.module !== 'state')
  if (other.length > 0) throw new Error(`GROUPS_PROGRAM_IMPORTS: ${other.map(i => `${i.module}.${i.name}`).join(', ')}`)
  await writeFile(wasmFile, bytes)
  await writeFile(manifestFile, `${JSON.stringify({ sourceSha256, wasmSha256: sha256(bytes) }, null, 2)}\n`)
  console.log('groups.wasm', bytes.length, sha256(bytes))
  if (!builtHere) console.warn(NOT_TO_COMMIT)
}
