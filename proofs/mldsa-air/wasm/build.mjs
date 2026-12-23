#!/usr/bin/env node
// Builds the zero-import wasm verifier for chronolog-mldsa-air proofs with the pinned toolchain
// (rust-toolchain.toml via tools/protocol-cargo.mjs) and writes its build record,
// proofs/mldsa-air/wasm/build-record.json (`chronolog-mldsa-air-build/v1`).
//
// The record binds the verifier to what it decides: the canonical program it is a proving form
// of (packages/protocol/wasm/mldsa65.wasm, by SHA-256), the accepted parameter sets, the pinned
// verifying keys (src/vk.rs), the sources and the toolchain. Anyone holding the sources rebuilds
// the verifier and gets the same `verifier` hash; `--check` rebuilds and fails on any difference.
//
//   node proofs/mldsa-air/wasm/build.mjs [--check] [--out <file.wasm>]
import { createHash } from 'node:crypto'
import { copyFile, readFile, readdir, writeFile } from 'node:fs/promises'
import { dirname, join, relative, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { spawnSync } from 'node:child_process'
import { homedir } from 'node:os'
import { fileURLToPath } from 'node:url'

const wasmDir = dirname(fileURLToPath(import.meta.url))
const crate = resolve(wasmDir, '..')
const root = resolve(crate, '../..')
const recordPath = join(wasmDir, 'build-record.json')
const manifestPath = join(wasmDir, 'jet-manifest.json')
const targetDir = process.env.CARGO_TARGET_DIR ?? join(crate, 'target/wasm')
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const EXPORTS = ['memory', 'alloc', 'dealloc', 'verify', 'verified_count', 'verified_shape']

async function rustFiles(dir) {
  const out = []
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) out.push(...await rustFiles(p))
    else if (e.name.endsWith('.rs')) out.push(p)
  }
  return out
}

async function sourceDigest() {
  const files = [
    join(crate, 'Cargo.toml'), join(crate, 'Cargo.lock'), join(wasmDir, 'Cargo.toml'), join(wasmDir, 'Cargo.lock'),
    join(root, 'rust-toolchain.toml'), ...await rustFiles(join(crate, 'src')), ...await rustFiles(join(wasmDir, 'src')),
  ].map(f => relative(root, f)).sort()
  const h = createHash('sha256')
  for (const f of files) {
    h.update(`${f}\0`)
    h.update(await readFile(join(root, f)))
    h.update('\0')
  }
  return { files, sha256: h.digest('hex') }
}

/** The first group of `pattern`: a source it no longer fits must stop the build, not end up as a hole in the record. */
function read(/** @type {string} */ what, /** @type {RegExp} */ pattern, /** @type {string} */ text) {
  const value = pattern.exec(text)?.[1]
  if (value === undefined) throw new Error(`MLDSA_AIR_UNREADABLE: ${what}`)
  return value
}
function whole(/** @type {string} */ what, /** @type {string | undefined} */ text) {
  if (text === undefined || !/^\d+$/u.test(text)) throw new Error(`MLDSA_AIR_UNREADABLE: ${what} is ${text}`)
  return Number(text)
}

/** The accepted parameter sets and pinned keys, read from the sources the verifier is built from. */
async function pinned() {
  const prover = await readFile(join(crate, 'src/prover.rs'), 'utf8')
  const vk = await readFile(join(crate, 'src/vk.rs'), 'utf8')
  // Each `pub const X: Params = Params { field: value, .., ..Params::BASE }`, with bases resolved.
  const defs = new Map([...prover.matchAll(/pub const (\w+): Params =\s*Params \{([^}]*)\}/gu)].map(([, name, body]) => {
    const fields = Object.fromEntries([...body.matchAll(/(\w+): ([^,]+?)\s*(?:,|$)/gu)].map(m => [m[1], m[2].trim()]))
    return [name, { fields, base: /\.\.Params::(\w+)/u.exec(body)?.[1] }]
  }))
  const field = (/** @type {string} */ name, /** @type {string} */ key) => {
    const d = /** @type {{ fields: Record<string, string>, base?: string }} */ (defs.get(name))
    return d.fields[key] ?? (d.base === undefined ? undefined : field(d.base, key))
  }
  const all = read('the accepted sets in prover.rs', /pub const ALL: &'static \[Params\] =\s*&\[([^\]]*)\]/u, prover).split(',').map(s => s.trim().replace('Params::', '')).filter(Boolean)
  const params = all.map(c => {
    if (!defs.has(c)) throw new Error(`MLDSA_AIR_UNREADABLE: the set ${c}`)
    return {
      id: whole(`${c}.id`, field(c, 'id')), name: JSON.parse(field(c, 'name')), zk: field(c, 'zk') === 'true',
      logBlowup: whole(`${c}.log_blowup`, field(c, 'log_blowup')), queries: whole(`${c}.num_queries`, field(c, 'num_queries')),
    }
  })
  // Set, shape kind, batch size, commitment
  const keys = [...vk.matchAll(/^ *\((\d+), (\d+), (\d+), "([0-9a-f]+)"\),$/gmu)].map(m => m.slice(1).join(':'))
  if (keys.length === 0 || keys.length !== vk.match(/^ *\(/gmu)?.length) throw new Error('MLDSA_AIR_UNREADABLE: the keys in vk.rs (written by cargo run --release --example vk)')
  return {
    params,
    maxN: whole('MAX_N', read('MAX_N in vk.rs', /pub const MAX_N: usize = (\d+);/u, vk)),
    keys: `sha256:${sha256(keys.join('\n'))}`,
  }
}

function build() {
  const home = homedir()
  const flags = [process.env.RUSTFLAGS ?? '', `--remap-path-prefix=${root}=/chronolog`,
    `--remap-path-prefix=${home}/.cargo/registry/src=/cargo`, `--remap-path-prefix=${home}/.rustup=/rustup`].join(' ').trim()
  const result = spawnSync(process.execPath, [
    join(root, 'tools/protocol-cargo.mjs'), 'build', '--locked', '--release',
    '--manifest-path', join(wasmDir, 'Cargo.toml'), '--target', 'wasm32-unknown-unknown',
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, RUSTFLAGS: flags, CARGO_TARGET_DIR: targetDir } })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('MLDSA_AIR_WASM_BUILD_FAILED')
  return join(targetDir, 'wasm32-unknown-unknown/release/chronolog_mldsa_air_wasm.wasm')
}

const wasmPath = build()
const bytes = await readFile(wasmPath)
const module = new globalThis.WebAssembly.Module(bytes)
const imports = globalThis.WebAssembly.Module.imports(module)
if (imports.length > 0) throw new Error(`MLDSA_AIR_WASM_IMPORTS: the verifier must be zero-import, found ${imports.map(i => `${i.module}.${i.name}`).join(', ')}`)
const exported = new Set(globalThis.WebAssembly.Module.exports(module).map(e => e.name))
for (const name of EXPORTS) if (!exported.has(name)) throw new Error(`MLDSA_AIR_WASM_EXPORT_MISSING: ${name}`)
const canonical = /** @type {RegExpExecArray} */ (/MLDSA65_WASM_SHA256 = '([0-9a-f]{64})'/u.exec(await readFile(join(root, 'packages/protocol/src/mldsa65-wasm.ts'), 'utf8')))[1]
const toolchain = /^channel\s*=\s*"([^"]+)"/mu.exec(await readFile(join(root, 'rust-toolchain.toml'), 'utf8'))?.[1]
const src = await sourceDigest()
const record = {
  format: 'chronolog-mldsa-air-build/v1',
  /** The canonical program this verifier is a proving form of: ML-DSA-65 verify (external µ). */
  targetProgram: canonical,
  statement: 'chronolog/mldsa65-batch/v1',
  ...await pinned(),
  toolchain,
  target: 'wasm32-unknown-unknown',
  sources: src.files,
  sourceSha256: src.sha256,
  verifier: `cas:sha256-${sha256(bytes)}`,
  verifierBytes: bytes.length,
}
// The proving form as a JetRegistry manifest: same target program and profile as the canonical
// verify, the verifier as artifact. It never executes the program, so usage parity is bounded by
// the oracle (the canonical verify the differential and the audit run), not exact.
const manifest = {
  format: 'chronolog-jet-manifest/v1',
  jetId: 'chronolog/mldsa65-batch-stark',
  version: `v1+${record.keys.slice(7, 19)}`,
  targetProgram: canonical,
  profile: 'wasm-pure',
  abi: 'stark-verifier-wasm-v1',
  artifact: record.verifier,
  usageParity: 'bounded-oracle',
  buildAttestation: { builder: 'proofs/mldsa-air/wasm/build.mjs (chronolog-mldsa-air-build/v1)', sourceCommit: `tree-sha256:${record.sourceSha256}`, reproducible: true },
}
const outAt = process.argv.indexOf('--out')
if (outAt >= 0) await copyFile(wasmPath, process.argv[outAt + 1])
if (process.argv.includes('--check')) {
  const committed = JSON.parse(await readFile(recordPath, 'utf8'))
  const differs = Object.keys({ ...committed, ...record }).filter(k => JSON.stringify(committed[k]) !== JSON.stringify(record[k]))
  if (await readFile(manifestPath, 'utf8') !== `${JSON.stringify(manifest, null, 2)}\n`) differs.push('jet-manifest.json')
  if (differs.length > 0) {
    console.error(`MLDSA_AIR_BUILD_MISMATCH: ${differs.join(', ')} differ from build-record.json`)
    process.exit(1)
  }
  console.log('verifier reproduced', record.verifier)
} else {
  await writeFile(recordPath, `${JSON.stringify(record, null, 2)}\n`)
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`)
  console.log('verifier', record.verifierBytes, record.verifier)
}
