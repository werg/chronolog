#!/usr/bin/env node
// Builds the two WASI programs of docs/HOMOMORPHIC.md with the pinned toolchain, the same bytes in any folder, each beside its crate with a manifest: he-seal (§9.1), whose
// runs are proved, and then he-eval (§10.2), which has the bytes of he-seal in it, so that it takes proofs about that module alone.
//
//   node tools/build-he-wasi.ts            build both
//   node tools/build-he-wasi.ts --check    rebuild nothing: fails when a module is not what its sources gave
//   node tools/build-he-wasi.ts --try <out.wasm> [cargo arguments]
//                                          he-seal built in another way, to be measured with `tools/measure-he-seal.ts --module <out.wasm>`. RUSTFLAGS and CARGO_PROFILE_* count here
//                                          alone: RUSTFLAGS='-C target-feature=+simd128' … --try /tmp/simd.wasm --features simd
import { createHash } from 'node:crypto'
import { readdir, readFile, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { anyFolder, builtHere, NOT_TO_COMMIT } from './lib/built-on.ts'
import { sourceBytes } from './lib/workspace-source.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const cargoHome = process.env.CARGO_HOME ?? join(homedir(), '.cargo')
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

interface Wasi {
  readonly name: string
  readonly target: string
  readonly flags: readonly string[]
  /** Folders of Rust sources, and single files. */
  readonly from: readonly string[]
  readonly imports: (module: string, name: string) => boolean
}
const LIBRARY = ['rust/he/Cargo.toml', 'rust/he/src', 'rust/core/Cargo.toml', 'rust/core/tree/Cargo.toml', 'rust/core/tree/src']
const WASI = 'wasi_snapshot_preview1'
/** What the runtime gives he-eval. */
const CALLS = ['cas_get', 'cas_put', 'sha256', 'zk_verify_module']
const SEAL: Wasi = {
  // It makes its four calls of WASI itself, so it has no libc
  name: 'seal', target: 'wasm32-unknown-unknown', flags: ['-Clink-arg=--export=_start', '-Clink-arg=-zstack-size=262144'],
  from: [...LIBRARY, 'rust/core/sealed-guest/Cargo.toml', 'rust/core/sealed-guest/src'], imports: module => module === WASI,
}
const EVAL: Wasi = {
  name: 'eval', target: 'wasm32-wasip1', flags: ['-Clink-arg=-zstack-size=1048576'],
  from: [...LIBRARY, 'proofs/system/Cargo.toml', 'proofs/system/run-statement/Cargo.toml', 'proofs/system/run-statement/src', 'rust/he/seal/he-seal.wasm'],
  imports: (module, name) => module === WASI || (module === 'chronolog_proc' && CALLS.includes(name)),
}
const crateOf = ({ name }: Wasi): string => `rust/he/${name}`, wasmOf = (of: Wasi): string => join(root, crateOf(of), `he-${of.name}.wasm`)

/** A proof is made of a module of at most 1,000,000 bytes (`WASM_NATIVE_MAX_MODULE_BYTES`), and a device's checker makes the root of one of some 640 KB itself. */
const MOST_BYTES = 1_000_000, ROOT_BYTES = 640_000

async function sourceSha256(of: Wasi): Promise<string> {
  const crate = crateOf(of), files = ['rust-toolchain.toml', `${crate}/Cargo.toml`, `${crate}/Cargo.lock`]
  for (const from of [`${crate}/src`, ...of.from]) {
    if (/\.(?:toml|wasm)$/u.test(from)) files.push(from)
    else for (const f of await readdir(join(root, from), { recursive: true })) if (f.endsWith('.rs')) files.push(`${from}/${f.replaceAll('\\', '/')}`)
  }
  const h = createHash('sha256').update(`${of.target}\0${of.flags.join(' ')}\0`)
  for (const f of files.sort()) h.update(`${f}\0`).update(sourceBytes(f, await readFile(join(root, f)))).update('\0')
  return h.digest('hex')
}

async function build(of: Wasi, tried?: readonly string[]): Promise<Uint8Array> {
  const apart = anyFolder(root), crate = crateOf(of), env: NodeJS.ProcessEnv = { ...process.env }
  // What of the caller's own settings would change the module
  for (const key of Object.keys(env)) if (/^(?:RUSTC|RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_|CARGO_PROFILE_|CARGO_TARGET_WASM32_)/u.test(key) && (tried === undefined || !key.startsWith('CARGO_PROFILE_'))) delete env[key]
  const own = tried === undefined ? [] : (process.env.RUSTFLAGS ?? '').split(/\s+/u).filter(f => f !== '')
  const targets = join(process.env.CARGO_TARGET_DIR ?? join(root, crate, 'target'), tried === undefined ? apart.target : 'try')
  const flags = [...of.flags, `--remap-path-prefix=${root}=/chronolog`, `--remap-path-prefix=${cargoHome}=/cargo`, ...own]
  const result = spawnSync(process.execPath, ['tools/protocol-cargo.ts', 'build', '--locked', '--release', '--bin', `he-${of.name}`, '--manifest-path', `${crate}/Cargo.toml`, '--target', of.target, ...tried ?? []], {
    cwd: root, stdio: 'inherit', env: { ...env, ...apart.env, CARGO_INCREMENTAL: '0', CARGO_TARGET_DIR: targets, CARGO_ENCODED_RUSTFLAGS: flags.join('\x1f') },
  })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`HE_WASI_BUILD_FAILED: he-${of.name}`)
  const bytes = await readFile(join(targets, of.target, 'release', `he-${of.name}.wasm`)), module = new WebAssembly.Module(bytes)
  const other = WebAssembly.Module.imports(module).filter(i => !of.imports(i.module, i.name))
  if (other.length > 0) throw new Error(`HE_WASI_IMPORTS: he-${of.name}: ${other.map(i => `${i.module}.${i.name}`).join(', ')}`)
  if (!WebAssembly.Module.exports(module).some(e => e.name === '_start')) throw new Error(`HE_WASI_EXPORTS: he-${of.name} has no _start`)
  if (of === SEAL && bytes.length > MOST_BYTES) throw new Error(`HE_WASI_TOO_LARGE: he-seal has ${bytes.length} bytes, and no run of a module of more than ${MOST_BYTES} has a proof`)
  if (of === SEAL && bytes.length > ROOT_BYTES) console.warn(`he-seal has ${bytes.length} bytes. Of more than about ${ROOT_BYTES} an ordinary checker can't make the root itself, and needs it from a list (docs/WASM_NATIVE_PROOFS.md)`)
  return bytes
}

const [mode, out, ...given] = process.argv.slice(2)
if (mode === '--try') {
  if (out === undefined) throw new Error('usage: node tools/build-he-wasi.ts --try <out.wasm> [cargo arguments]')
  const bytes = await build(SEAL, given)
  await writeFile(out, bytes)
  console.log(out, bytes.length, sha256(bytes))
} else if (mode === '--check') {
  const stale: string[] = []
  for (const wasi of [SEAL, EVAL]) {
    const manifest = await readFile(join(root, crateOf(wasi), 'manifest.json'), 'utf8').catch(() => '{}'), wasm = await readFile(wasmOf(wasi)).catch(() => new Uint8Array())
    const { sourceSha256: source, wasmSha256 } = JSON.parse(manifest) as { sourceSha256?: string; wasmSha256?: string }
    // Without the module of he-seal there are no sources of he-eval
    if (wasmSha256 !== sha256(wasm) || source !== await sourceSha256(wasi).catch(() => '')) stale.push(`he-${wasi.name}`)
  }
  if (stale.length > 0) {
    console.error(`HE_WASI_STALE: ${stale.join(', ')}: run node tools/build-he-wasi.ts`)
    process.exit(1)
  }
  console.log('he-seal.wasm and he-eval.wasm are up to date')
} else if (mode === undefined) {
  for (const wasi of [SEAL, EVAL]) {
    const bytes = await build(wasi), manifest = { sourceSha256: await sourceSha256(wasi), wasmSha256: sha256(bytes), bytes: bytes.length }
    await writeFile(wasmOf(wasi), bytes)
    await writeFile(join(root, crateOf(wasi), 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`)
    console.log(`he-${wasi.name}.wasm`, bytes.length, manifest.wasmSha256)
  }
  if (!builtHere) console.warn(NOT_TO_COMMIT)
} else throw new Error('usage: node tools/build-he-wasi.ts [--check | --try <out.wasm> [cargo arguments]]')
