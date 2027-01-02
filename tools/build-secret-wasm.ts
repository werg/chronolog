#!/usr/bin/env node
// Builds two modules of rust/secret (docs/SECRET_PROGRAMS.md) with the pinned toolchain into packages/derivations/wasm, the same bytes in any folder, with one manifest of the hashes of sources and modules:
//   secret-compiler.wasm    a WASI program that makes a circuit of a program over hidden values. Who runs on split data runs it, and so do the seats, to see that the circuit is that of the program
//   secret-programs.wasm    the programs of rust/secret/programs, for it to compile
//
//   node tools/build-secret-wasm.ts            build both
//   node tools/build-secret-wasm.ts --check    rebuild nothing: fails when they aren't what their sources gave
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
const workspace = 'rust/secret', out = 'packages/derivations/wasm', manifestFile = join(root, out, 'secret.manifest.json')
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')

interface Made {
  readonly file: string
  readonly of: readonly string[]
  readonly target: string
  readonly built: string
  /** The one module that it may import from, and what it has to export. */
  readonly imports: string | null
  readonly exports: readonly string[]
}
const MODULES: readonly Made[] = [
  { file: 'secret-compiler.wasm', of: ['-p', 'chronolog-secret-compiler', '--bin', 'secret-compiler'], target: 'wasm32-wasip1', built: 'secret-compiler.wasm', imports: 'wasi_snapshot_preview1', exports: ['_start', 'memory'] },
  { file: 'secret-programs.wasm', of: ['-p', 'chronolog-secret-programs'], target: 'wasm32-unknown-unknown', built: 'secret_programs.wasm', imports: null, exports: ['memory', 'second_price'] },
]

/** One for both: they have a workspace and a lockfile in common. */
async function sourceSha256(): Promise<string> {
  const files = ['rust-toolchain.toml', `${workspace}/Cargo.toml`, `${workspace}/Cargo.lock`, 'proofs/system/Cargo.toml']
  for (const crate of [...['wires', 'compiler', 'source', 'programs'].map(name => `${workspace}/${name}`), ...['core', 'compiler', 'run-statement'].map(name => `proofs/system/${name}`)]) {
    files.push(`${crate}/Cargo.toml`)
    for (const f of await readdir(join(root, crate, 'src'), { recursive: true })) if (f.endsWith('.rs')) files.push(`${crate}/src/${f.replaceAll('\\', '/')}`)
  }
  const h = createHash('sha256').update(JSON.stringify(MODULES))
  for (const f of files.sort()) h.update(`${f}\0`).update(sourceBytes(f, await readFile(join(root, f)))).update('\0')
  return h.digest('hex')
}

async function build({ file, of, target, built, imports, exports }: Made): Promise<Uint8Array> {
  const apart = anyFolder(root), env: NodeJS.ProcessEnv = { ...process.env }
  // What of the caller's own settings would change the module
  for (const key of Object.keys(env)) if (/^(?:RUSTC|RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_|CARGO_PROFILE_|CARGO_TARGET_WASM32_)/u.test(key)) delete env[key]
  const targets = join(process.env.CARGO_TARGET_DIR ?? join(root, workspace, 'target'), apart.target)
  const result = spawnSync(process.execPath, ['tools/protocol-cargo.ts', 'build', '--locked', '--release', ...of, '--manifest-path', `${workspace}/Cargo.toml`, '--target', target], {
    cwd: root, stdio: 'inherit', env: { ...env, ...apart.env, CARGO_INCREMENTAL: '0', CARGO_TARGET_DIR: targets, CARGO_ENCODED_RUSTFLAGS: [`--remap-path-prefix=${root}=/chronolog`, `--remap-path-prefix=${cargoHome}=/cargo`].join('\x1f') },
  })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`SECRET_WASM_BUILD_FAILED: ${file}`)
  const bytes = await readFile(join(targets, target, 'release', built)), module = new WebAssembly.Module(bytes)
  const other = WebAssembly.Module.imports(module).filter(i => i.module !== imports), has = WebAssembly.Module.exports(module).map(e => e.name), lacks = exports.filter(name => !has.includes(name))
  if (other.length > 0) throw new Error(`SECRET_WASM_IMPORTS: ${file}: ${other.map(i => `${i.module}.${i.name}`).join(', ')}`)
  if (lacks.length > 0) throw new Error(`SECRET_WASM_EXPORTS: ${file} lacks ${lacks.join(', ')}`)
  for (const path of [root, cargoHome, `${homedir()}/.`]) if (bytes.includes(path)) throw new Error(`SECRET_WASM_PATHS: ${file} has a path of this machine in it: ${path}`)
  return bytes
}

if (process.argv.includes('--check')) {
  const manifest = JSON.parse(await readFile(manifestFile, 'utf8').catch(() => '{}')) as { sourceSha256?: string; wasmSha256?: Readonly<Record<string, string>> }, source = await sourceSha256()
  const stale: string[] = []
  for (const { file } of MODULES) if (manifest.sourceSha256 !== source || manifest.wasmSha256?.[file] !== sha256(await readFile(join(root, out, file)).catch(() => new Uint8Array()))) stale.push(file)
  if (stale.length > 0) {
    console.error(`SECRET_WASM_STALE: ${stale.join(', ')}: run node tools/build-secret-wasm.ts`)
    process.exit(1)
  }
  console.log('secret-compiler.wasm and secret-programs.wasm are up to date')
} else {
  const made: [string, Uint8Array][] = []
  for (const module of MODULES) made.push([module.file, await build(module)])
  for (const [file, bytes] of made) {
    await writeFile(join(root, out, file), bytes)
    console.log(file, bytes.length, sha256(bytes))
  }
  await writeFile(manifestFile, `${JSON.stringify({ sourceSha256: await sourceSha256(), wasmSha256: Object.fromEntries(made.map(([file, bytes]) => [file, sha256(bytes)])) }, null, 2)}\n`)
  if (!builtHere) console.warn(NOT_TO_COMMIT)
}
