#!/usr/bin/env node
// Builds the batch program of the tests (rust/batch-fixture) with the pinned toolchain into packages/materializer/src/fixtures/batch-program,
// with a manifest of the hashes of sources and module. `--check` rebuilds nothing: it fails when they no longer match.
import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const crate = join(root, 'rust/batch-fixture')
const out = join(root, 'packages/materializer/src/fixtures/batch-program')
const SOURCES = ['Cargo.lock', 'Cargo.toml', 'src/below.rs', 'src/cbor.rs', 'src/lib.rs', 'src/room.rs', 'src/words.rs'] as const
// More than any test allows: the host lowers it. A small stack, since each call begins with a copy of all the memory
const FLAGS = '-C link-arg=--max-memory=1073741824 -C link-arg=-zstack-size=32768'
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

const h = createHash('sha256').update(FLAGS)
for (const f of SOURCES) h.update(`${f}\0`).update(await readFile(join(crate, f))).update('\0')
const sourceSha256 = h.update(await readFile(join(root, 'rust-toolchain.toml'))).digest('hex')

if (process.argv.includes('--check')) {
  const manifest = JSON.parse(await readFile(join(out, 'manifest.json'), 'utf8')) as { sourceSha256: string; wasmSha256: string }
  if (manifest.sourceSha256 !== sourceSha256 || manifest.wasmSha256 !== sha256(await readFile(join(out, 'program.wasm')))) {
    console.error('BATCH_FIXTURE_STALE: run node tools/build-batch-fixture.ts')
    process.exit(1)
  }
  console.log('The batch program of the tests is up to date')
} else {
  // No path of this machine in the module
  const flags = `${FLAGS} --remap-path-prefix=${root}=/chronolog --remap-path-prefix=${process.env.CARGO_HOME ?? join(process.env.HOME ?? '', '.cargo')}=/cargo`
  const result = spawnSync(process.execPath, [
    'tools/protocol-cargo.ts', 'build', '--locked', '--release', '--manifest-path', 'rust/batch-fixture/Cargo.toml', '--target', 'wasm32-unknown-unknown',
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, RUSTFLAGS: flags } })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('BATCH_FIXTURE_BUILD_FAILED')
  const bytes = await readFile(join(process.env.CARGO_TARGET_DIR ?? join(crate, 'target'), 'wasm32-unknown-unknown/release/chronolog_batch_fixture.wasm'))
  await mkdir(out, { recursive: true })
  await writeFile(join(out, 'program.wasm'), bytes)
  await writeFile(join(out, 'manifest.json'), `${JSON.stringify({ sources: SOURCES.map(f => `rust/batch-fixture/${f}`), sourceSha256, wasmSha256: sha256(bytes) }, null, 2)}\n`)
  console.log('program.wasm', bytes.length)
}
