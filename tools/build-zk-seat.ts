#!/usr/bin/env node
// Builds packages/zk-seat/assets/zk-seat.wasm from rust/zk-seat with the pinned toolchain
// (rust-toolchain.toml via tools/protocol-cargo.ts) and writes its manifest
// (packages/zk-seat/assets/zk-seat.manifest.json). `--check` rebuilds nothing: it fails when
// rust/zk-seat (or rust/core/tree) sources or the committed wasm no longer match the manifest.
import { createHash } from 'node:crypto'
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { anyFolder, builtHere, NOT_TO_COMMIT } from './lib/built-on.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const crate = join(root, 'rust/zk-seat')
const wasmOut = join(root, 'packages/zk-seat/assets/zk-seat.wasm')
const manifestPath = join(root, 'packages/zk-seat/assets/zk-seat.manifest.json')
const TARGET = 'wasm32-wasip1'
const FLAGS = '-C target-feature=+simd128'
/** All that the module offers: nothing for trials or measuring (the feature `trial`) ships. */
const EXPORTS = ['memory', 'shown_room', 'shown_at', 'shown_prove', 'shown_check'] as const
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

async function listRustSources(dir: string, prefix: string): Promise<string[]> {
  const entries = await readdir(dir, { recursive: true })
  return entries
    .filter(f => f.endsWith('.rs'))
    .map(f => `${prefix}/${f.replaceAll('\\', '/')}`)
}

async function sourceDigest(): Promise<{ readonly files: string[]; readonly sha256: string }> {
  const files = [
    'rust/zk-seat/Cargo.toml',
    'rust/zk-seat/Cargo.lock',
    'rust/core/tree/Cargo.toml',
    ...(await listRustSources(join(crate, 'src'), 'rust/zk-seat/src')),
    ...(await listRustSources(join(root, 'rust/core/tree/src'), 'rust/core/tree/src')),
  ].sort()
  const h = createHash('sha256').update(`${TARGET}\0${FLAGS}\0`)
  for (const f of files) {
    h.update(`${f}\0`).update((await readFile(join(root, f), 'utf8')).replaceAll('\r\n', '\n')).update('\0')
  }
  h.update((await readFile(join(root, 'rust-toolchain.toml'), 'utf8')).replaceAll('\r\n', '\n'))
  return { files, sha256: h.digest('hex') }
}

/** Where the module's hash stands in the code that loads or names it. */
const PINS = [
  { file: 'packages/zk-seat/src/index.ts', pin: /(ZK_SHOWN_WASM_SHA256 = ')([0-9a-f]{64})/u },
  { file: 'packages/peer-session/src/program-registry.ts', pin: /(ZK_SHOWN_VERIFIER_REF = 'cas:sha256-)([0-9a-f]{64})/u },
]

if (process.argv.includes('--check')) {
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as { sourceSha256: string; wasmSha256: string }
  const src = await sourceDigest()
  const bytes = await readFile(wasmOut)
  const problems: string[] = []
  if (manifest.sourceSha256 !== src.sha256) problems.push('rust/zk-seat or rust/core/tree sources changed since zk-seat.wasm was built')
  if (manifest.wasmSha256 !== sha256(bytes)) problems.push('zk-seat.wasm does not match its manifest')
  for (const { file, pin } of PINS) if (pin.exec(await readFile(join(root, file), 'utf8'))?.[2] !== manifest.wasmSha256) problems.push(`${file} pins another zk-seat.wasm`)
  if (problems.length > 0) {
    console.error(`ZK_SEAT_WASM_STALE: ${problems.join('; ')}. Run: node tools/build-zk-seat.ts`)
    process.exit(1)
  }
  console.log('zk-seat.wasm is up to date', manifest.wasmSha256)
} else {
  const apart = anyFolder(root), targets = join(process.env.CARGO_TARGET_DIR ?? join(crate, 'target'), apart.target)
  const flags = `${FLAGS} --remap-path-prefix=${root}=/chronolog --remap-path-prefix=${process.env.CARGO_HOME ?? join(process.env.HOME ?? '', '.cargo')}=/cargo`
  const result = spawnSync(process.execPath, [
    'tools/protocol-cargo.ts', 'build', '--locked', '--release', '--lib',
    '--manifest-path', 'rust/zk-seat/Cargo.toml',
    '--target', TARGET, '--features', 'wasm-simd',
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, ...apart.env, CARGO_TARGET_DIR: targets, RUSTFLAGS: flags } })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('ZK_SEAT_WASM_BUILD_FAILED')
  const builtPath = join(targets, `${TARGET}/release/chronolog_zk_seat.wasm`)
  const bytes = await readFile(builtPath)
  const module = new globalThis.WebAssembly.Module(bytes)
  const exported = globalThis.WebAssembly.Module.exports(module).map(e => e.name)
  if (exported.toSorted().join() !== EXPORTS.toSorted().join()) throw new Error(`ZK_SEAT_WASM_EXPORTS: zk-seat.wasm has ${exported.join(', ')} and not ${EXPORTS.join(', ')}`)
  await mkdir(dirname(wasmOut), { recursive: true })
  await writeFile(wasmOut, bytes)
  const src = await sourceDigest()
  const toolchain = /^channel\s*=\s*"([^"]+)"/m.exec(await readFile(join(root, 'rust-toolchain.toml'), 'utf8'))?.[1]
  const manifest = {
    format: 'chronolog-zk-seat-wasm/v1',
    toolchain,
    target: TARGET,
    flags: FLAGS,
    features: ['wasm-simd'],
    sources: src.files,
    sourceSha256: src.sha256,
    wasmSha256: sha256(bytes),
  }
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`)
  for (const { file, pin } of PINS) await writeFile(join(root, file), (await readFile(join(root, file), 'utf8')).replace(pin, `$1${manifest.wasmSha256}`))
  console.log('zk-seat.wasm', bytes.length, manifest.wasmSha256)
  if (!builtHere) console.warn(NOT_TO_COMMIT)
}
