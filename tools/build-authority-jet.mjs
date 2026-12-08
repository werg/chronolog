#!/usr/bin/env node
// Builds packages/datalog/wasm/authority-jet.wasm from rust/authority-jet with the pinned toolchain
// (rust-toolchain.toml via tools/protocol-cargo.mjs) and records the source and artifact hashes in
// packages/datalog/wasm/authority-jet.manifest.json. `--check` rebuilds nothing: it fails when the
// committed wasm or the Rust sources no longer match the manifest (a stale or hand-edited artifact).
import { createHash } from 'node:crypto'
import { readFile, readdir, writeFile } from 'node:fs/promises'
import { dirname, join, relative, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const crate = join(root, 'rust/authority-jet')
const wasmOut = join(root, 'packages/datalog/wasm/authority-jet.wasm')
const manifestPath = join(root, 'packages/datalog/wasm/authority-jet.manifest.json')
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

async function sourceDigest() {
  const files = ['Cargo.toml', 'Cargo.lock', ...(await readdir(join(crate, 'src'))).filter(f => f.endsWith('.rs')).map(f => `src/${f}`)].sort()
  const h = createHash('sha256')
  for (const f of files) {
    h.update(`${f}\0`)
    h.update(await readFile(join(crate, f)))
    h.update('\0')
  }
  h.update(await readFile(join(root, 'rust-toolchain.toml')))
  return { files, sha256: h.digest('hex') }
}

if (process.argv.includes('--check')) {
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'))
  const src = await sourceDigest()
  const wasm = sha256(await readFile(wasmOut))
  const problems = []
  if (manifest.sourceSha256 !== src.sha256) problems.push('rust/authority-jet sources changed since the wasm was built')
  if (manifest.wasmSha256 !== wasm) problems.push('authority-jet.wasm does not match its manifest')
  if (problems.length > 0) {
    console.error(`AUTHORITY_JET_STALE: ${problems.join('; ')}. Run: node tools/build-authority-jet.mjs`)
    process.exit(1)
  }
  console.log('authority-jet.wasm is up to date', wasm)
} else {
  const flags = `${process.env.RUSTFLAGS ?? ''} --remap-path-prefix=${root}=/chronolog`.trim()
  const result = spawnSync(process.execPath, [
    'tools/protocol-cargo.mjs', 'build', '--locked', '--release',
    '--manifest-path', 'rust/authority-jet/Cargo.toml', '--target', 'wasm32-unknown-unknown',
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, RUSTFLAGS: flags } })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('AUTHORITY_JET_BUILD_FAILED')
  const bytes = await readFile(join(crate, 'target/wasm32-unknown-unknown/release/chronolog_authority_jet.wasm'))
  const imports = globalThis.WebAssembly.Module.imports(new globalThis.WebAssembly.Module(bytes))
  if (imports.length > 0) throw new Error(`AUTHORITY_JET_IMPORTS: authority-jet.wasm must be zero-import, found ${imports.length}`)
  await writeFile(wasmOut, bytes)
  const src = await sourceDigest()
  const toolchain = /^channel\s*=\s*"([^"]+)"/m.exec(await readFile(join(root, 'rust-toolchain.toml'), 'utf8'))?.[1]
  const manifest = {
    format: 'chronolog-authority-jet/v1',
    toolchain,
    target: 'wasm32-unknown-unknown',
    sources: src.files.map(f => relative(root, join(crate, f))),
    sourceSha256: src.sha256,
    wasmSha256: sha256(bytes),
  }
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`)
  console.log('authority-jet.wasm', bytes.length, manifest.wasmSha256)
}
