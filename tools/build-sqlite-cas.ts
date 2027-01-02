#!/usr/bin/env node
// Builds packages/sqlite-cas/wasm/sqlite-cas.{wasm,mjs} from source with the pinned Emscripten
// toolchain (tools/lib/emscripten-toolchain.ts) and records the toolchain, every source's hash,
// the flags and the outputs' hashes in packages/sqlite-cas/wasm/manifest.json. The build is
// reproducible: it copies the sources into a fresh temporary directory, compiles them by relative
// path with that directory (and the toolchain's) mapped to fixed prefixes, in a scrubbed
// environment with SOURCE_DATE_EPOCH, LC_ALL and TZ fixed, so the bytes do not depend on where the
// checkout or the cache sits.
//
//   node tools/build-sqlite-cas.ts           build, write the outputs and manifest, update the pins
//                                            (SQLITE_CAS_BUILTIN_ID, DEFAULT_RUNTIME_MANIFEST)
//   node tools/build-sqlite-cas.ts --verify  rebuild from source and fail unless the bytes match
//                                            the committed wasm, glue and manifest (CI)
//   node tools/build-sqlite-cas.ts --check   build nothing: fail when the sources, flags or
//                                            toolchain changed since the manifest, the committed
//                                            wasm or glue do not match it, a pin is stale, or
//                                            the wasm imports anything off ALLOWED_IMPORTS
import { Buffer } from 'node:buffer'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.ts'
import { join, resolve } from 'node:path'
import console from 'node:console'
import process from 'node:process'
import { EMSCRIPTEN_TOOLCHAIN, installEmscripten, writeEmscriptenConfig } from './lib/emscripten-toolchain.ts'
import type { computeBlobDagHash } from '../packages/records/src/cas-objects.js'
import type { SQLITE_BRIDGE_ID, sqliteBuiltinBody } from '../packages/materializer/src/sqlite-builtin.js'
import { SQLITE_MODULE_SHIM } from '../packages/materializer/src/sqlite-shim.ts'
import { sourceConstants } from './lib/pinned-source.ts'

interface SourceHashEntry {
  readonly path: string
  readonly sha256: string
}

interface SqliteCasManifest {
  readonly format: number
  readonly builtinId: string
  readonly wasmSha256: string
  readonly wasmBytes: number
  readonly mjsSha256: string
  readonly imports: readonly string[]
  readonly toolchain: typeof EMSCRIPTEN_TOOLCHAIN
  readonly sources: readonly SourceHashEntry[]
  readonly upstream: typeof UPSTREAM
  readonly sourceSha256: string
}

const workspace = resolve(import.meta.dirname, '..')
const pkgDir = join(workspace, 'packages/sqlite-cas')
const distDir = join(pkgDir, 'wasm')
const manifestPath = join(distDir, 'manifest.json')
const driverPath = join(pkgDir, 'src/driver.ts')
const protocolPath = join(workspace, 'packages/protocol/src/reducers.ts')
const artifactPath = join(workspace, 'packages/materializer/src/sqlite-builtin-artifact.ts')
const {
  computeBlobDagHash: blobDagHash,
  sqliteBuiltinBody: buildBuiltinBody,
  SQLITE_BRIDGE_ID: sqliteBridgeId,
} = await sourceConstants<{
  readonly computeBlobDagHash: typeof computeBlobDagHash
  readonly sqliteBuiltinBody: typeof sqliteBuiltinBody
  readonly SQLITE_BRIDGE_ID: typeof SQLITE_BRIDGE_ID
}>(
  "export { computeBlobDagHash } from './packages/records/src/cas-objects.ts'\n"
  + "export { SQLITE_BRIDGE_ID, sqliteBuiltinBody } from './packages/materializer/src/sqlite-builtin.ts'\n",
)
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')
const builtinRefFor = (wasm: Uint8Array): string => `cas:sha256-${blobDagHash(buildBuiltinBody(wasm, SQLITE_MODULE_SHIM, sqliteBridgeId))}`

// Vendored upstream sources, pinned by hash: the build refuses any other bytes. Changing one is a
// deliberate edit of this table (and a new builtin id), never a silent drift.
//  - sqlite3.c (FTS5, JSON1 and R*Tree included): the SQLite 3.54.1 amalgamation (Fossil check-in
//    555e07ef33f69a0957d24d8e555b702464a1) regenerated with the UPDATE/DELETE ... LIMIT parser
//    (`SQLITE_UDL_CAPABLE_PARSER`). It differs from the release amalgamation (`upstream`) only in
//    that define and inside parse.c; sqlite3.h and sqlite3ext.h are the release's.
//  - sqlite-vec.c: sqlite-vec v0.1.9 (e9f598abfa0c06b328d8fe5da9c3760cce74be10) with local patches
//    (INTEGER PRIMARY KEY shadow rowids, innocuous vtab, untyped int8/bit BLOB inserts);
//    sqlite-vec.h is the release's.
const VENDOR: Readonly<Record<string, string>> = Object.freeze({
  'vendor/sqlite3.c': '75a4760a7b9727a4c4c877aec92eacf39e52a8f2921ce00bd33be6d3a8e8e254',
  'vendor/sqlite3.h': 'd6c84557261893439b341d2e6c35187ae3ea24fbfd843ad94616f72d89242b8c',
  'vendor/sqlite3ext.h': '48963abfefb41ac329ef9d706acb5eadba952a99a748285c9ded6b5e0942721b',
  'vendor/sqlite-vec.c': '2ce3cbab643f407cdb6ad03f61dce793e59d3240ca4be374203e7d5eef1ea1d3',
  'vendor/sqlite-vec.h': '8e4d7bfcd779c89bd19a6b2959fce24ee391b2eaf79a85a979377a36627cb060',
})
const UPSTREAM = Object.freeze({
  sqlite: {
    version: '3.54.1',
    archive: 'https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip',
    archiveSha256: '0a9c8e34352dad46006aa82836d5383bff9dc6bc9ce5a60553c05aa30e6ad1f9',
  },
  'sqlite-vec': {
    version: 'v0.1.9',
    archive: 'https://github.com/asg017/sqlite-vec/releases/download/v0.1.9/sqlite-vec-0.1.9-amalgamation.tar.gz',
    archiveSha256: '3acd67cb4aff080c7050926fd3cf8227905fe5b7ee3829d8ee5024ab1283cf61',
  },
})
const OWN_SOURCES = ['c/chronolog_sqlite_cas.c'] as const
// Compiled in this order (the link order is the order of this list)
const COMPILE_UNITS = ['vendor/sqlite3.c', 'vendor/sqlite-vec.c', 'c/chronolog_sqlite_cas.c'] as const

const exportedFunctions = [
  '_malloc', '_free',
  '_chronolog_init', '_chronolog_set_context', '_chronolog_set_tx_meta', '_chronolog_set_mode',
  '_chronolog_open', '_chronolog_close', '_chronolog_errmsg',
  '_chronolog_changes', '_chronolog_last_insert_rowid', '_chronolog_reset_rowid',
  '_chronolog_prepare', '_chronolog_step', '_chronolog_finalize',
  '_chronolog_bind_null', '_chronolog_bind_int64', '_chronolog_bind_double',
  '_chronolog_bind_text', '_chronolog_bind_blob',
  '_chronolog_column_count', '_chronolog_column_name', '_chronolog_column_type',
  '_chronolog_column_double', '_chronolog_column_text', '_chronolog_column_bytes', '_chronolog_column_blob',
  '_chronolog_validate_expr',
] as const

// Every flag but the path maps, which name the temporary build and toolchain directories. The C is compiled for size: a page
// downloads this module before it shows anything, and `-Os` makes it a fifth smaller compressed for a few percent of query
// time. It is linked at `-O2`, since a link for size renames the imports and ALLOWED_IMPORTS could not be checked.
const COMPILE_FLAGS: readonly string[] = Object.freeze([
  '-Os',
  '-I', 'vendor',
  '-DSQLITE_CORE',
  '-DSQLITE_ENABLE_FTS5',
  '-DSQLITE_ENABLE_JSON1',
  '-DSQLITE_ENABLE_RTREE',
  '-DSQLITE_OMIT_LOAD_EXTENSION',
  '-DSQLITE_OMIT_DEPRECATED',
  '-DSQLITE_OMIT_SHARED_CACHE',
  '-DSQLITE_DQS=0',
  '-DSQLITE_DEFAULT_MEMSTATUS=0',
  '-DSQLITE_DEFAULT_PAGE_SIZE=4096',
  '-DSQLITE_THREADSAFE=0',
  '-DSQLITE_TEMP_STORE=3',
  // No built-in VFS (os_unix.c: syscalls, the host clock, getenv): the CAS VFS is the only one
  '-DSQLITE_OS_OTHER=1',
  '-DSQLITE_MAX_EXPR_DEPTH=256',
  '-Wno-unused-function',
  '-Wno-deprecated-non-prototype',
])
const LINK_FLAGS: readonly string[] = Object.freeze([
  '-O2',
  '-sMODULARIZE=1',
  '-sEXPORT_ES6=1',
  '-sEXPORT_NAME=createSqliteCasWasm',
  // Web and worker only: a Node branch imports node:module with createRequire(import.meta.url),
  // which throws in workerd (nodejs_compat reports Node; a bundled Worker has no import.meta.url).
  // The driver reads the wasm itself where it sits on disk.
  '-sENVIRONMENT=web,worker',
  '-sALLOW_MEMORY_GROWTH=1',
  '-sINITIAL_MEMORY=16777216',
  '-sMAXIMUM_MEMORY=134217728',
  '-sSTACK_SIZE=2097152',
  '-sNO_EXIT_RUNTIME=1',
  // No JavaScript file system (and so no stdio or syscall imports)
  '-sFILESYSTEM=0',
  `-sEXPORTED_FUNCTIONS=${JSON.stringify(exportedFunctions)}`,
  '-sEXPORTED_RUNTIME_METHODS=["UTF8ToString","stringToUTF8","lengthBytesUTF8","HEAPU8","HEAPU32","getValue","setValue"]',
])

// Every import the module may have: the Chronolog host functions c/chronolog_sqlite_cas.c declares
// (EM_JS js_*), and Emscripten's heap growth, which only grows the module's own memory. No clock,
// randomness, environment, file system or syscall: SQLITE_OS_OTHER drops os_unix.c, -sFILESYSTEM=0
// the JavaScript file system, and the C file computes gmtime/localtime and traps failed asserts.
// The build, --check and --verify fail on any other import.
const ALLOWED_IMPORTS: readonly string[] = Object.freeze([
  'env.js_cas_filesize', 'env.js_cas_read', 'env.js_cas_truncate', 'env.js_cas_write',
  'env.js_chronolog_author_last_op', 'env.js_chronolog_can', 'env.js_chronolog_in_circle',
  'env.js_chronolog_topic_json', 'env.js_chronolog_topic_last_op', 'env.js_chronolog_topic_query',
  'env.js_chronolog_topics_col', 'env.js_chronolog_topics_count', 'env.js_chronolog_via_head', 'env.js_ddl_authorize', 'env.js_progress',
  'env.emscripten_resize_heap',
])

/** The import section of a wasm binary, parsed from its bytes: `module.name` and kind of each import. */
function wasmImports(bytes: Buffer): { readonly name: string; readonly kind: string }[] {
  if (bytes.readUInt32LE(0) !== 0x6d736100 || bytes.readUInt32LE(4) !== 1) throw new Error('SQLITE_CAS_NOT_WASM')
  let at = 8
  const leb = (): number => {
    let result = 0, shift = 0, byte: number
    do { byte = bytes[at++]!; result += (byte & 0x7f) * 2 ** shift; shift += 7 } while (byte & 0x80)
    return result
  }
  const name = (): string => { const n = leb(); const s = bytes.subarray(at, at + n).toString('utf8'); at += n; return s }
  const limits = (): void => { const flags = bytes[at++]!; leb(); if (flags & 1) leb() }
  const kinds = ['function', 'table', 'memory', 'global', 'tag'] as const
  while (at < bytes.length) {
    const id = bytes[at++]!
    const size = leb()
    const end = at + size
    if (id !== 2) { at = end; continue }
    const imports: { readonly name: string; readonly kind: string }[] = []
    for (let count = leb(); count > 0; count--) {
      const mod = name(), field = name(), kind = bytes[at++]!
      if (kind === 0) leb()
      else if (kind === 1) { at++; limits() }
      else if (kind === 2) limits()
      else if (kind === 3) at += 2
      else if (kind === 4) { at++; leb() }
      else throw new Error(`SQLITE_CAS_IMPORT_KIND_UNKNOWN: ${kind}`)
      imports.push({ name: `${mod}.${field}`, kind: kinds[kind] })
    }
    if (at !== end) throw new Error('SQLITE_CAS_IMPORT_SECTION_MALFORMED')
    return imports
  }
  return []
}

/** The problems with a wasm's imports: anything not an allowed function import. */
function importProblems(bytes: Buffer): string[] {
  return wasmImports(bytes)
    .filter(i => i.kind !== 'function' || !ALLOWED_IMPORTS.includes(i.name))
    .map(i => `sqlite-cas.wasm imports ${i.kind} ${i.name}, which is not on the allowlist (ALLOWED_IMPORTS in tools/build-sqlite-cas.ts)`)
}

const BUILD_ENV = Object.freeze({ SOURCE_DATE_EPOCH: '0', LC_ALL: 'C', TZ: 'UTC', PYTHONHASHSEED: '0' })
const PREFIX_BUILD = '/chronolog/packages/sqlite-cas'
const PREFIX_TOOLCHAIN = '/emsdk'

function sourceFiles(): SourceHashEntry[] {
  const files = [...Object.keys(VENDOR), ...OWN_SOURCES].sort()
  return files.map(path => ({ path, sha256: sha256(readFileSync(join(pkgDir, path))) }))
}

/** One digest over the toolchain pin, the flags, the environment and every source. */
function sourceDigest(sources: readonly SourceHashEntry[]): string {
  const h = createHash('sha256')
  h.update(JSON.stringify({ toolchain: EMSCRIPTEN_TOOLCHAIN, compile: COMPILE_FLAGS, link: LINK_FLAGS, units: COMPILE_UNITS, env: BUILD_ENV, prefixes: [PREFIX_BUILD, PREFIX_TOOLCHAIN] }))
  for (const s of sources) h.update(`\0${s.path}\0${s.sha256}`)
  return h.digest('hex')
}

function checkVendor(sources: readonly SourceHashEntry[]): void {
  const drift = sources.filter(s => Object.hasOwn(VENDOR, s.path) && VENDOR[s.path] !== s.sha256)
  if (drift.length > 0) {
    throw new Error(`SQLITE_CAS_VENDOR_UNPINNED: ${drift.map(s => `${s.path} is ${s.sha256}`).join('; ')}. Vendored sources change only with their pin in tools/build-sqlite-cas.ts`)
  }
}

/** Compile in a fresh temporary directory; returns the wasm and glue bytes. */
async function build(): Promise<{ readonly sources: SourceHashEntry[]; readonly wasm: Buffer; readonly mjs: Buffer }> {
  const sources = sourceFiles()
  checkVendor(sources)
  const toolchain = await installEmscripten()
  const dir = ownedTempDir('chronolog-sqlite-cas-')
  try {
    for (const { path } of sources) {
      mkdirSync(join(dir, path, '..'), { recursive: true })
      copyFileSync(join(pkgDir, path), join(dir, path))
    }
    mkdirSync(join(dir, 'out'))
    const config = writeEmscriptenConfig(toolchain, join(dir, 'emscripten-config.py'))
    // Nothing from the caller's environment that emcc or clang reads: no EMCC_CFLAGS, EM_*, CC...
    const env: NodeJS.ProcessEnv = { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: dir, ...BUILD_ENV, EM_CONFIG: config }
    const maps = [`-ffile-prefix-map=${dir}=${PREFIX_BUILD}`, `-ffile-prefix-map=${toolchain.install}=${PREFIX_TOOLCHAIN}`]
    const emcc = (...args: readonly string[]): void => {
      const res = spawnSync(toolchain.emcc, [...maps, ...args], { stdio: 'inherit', cwd: dir, env })
      if (res.error) throw res.error
      if (res.status !== 0) throw new Error(`SQLITE_CAS_BUILD_FAILED: emcc exited ${res.status}`)
    }
    console.log(`Compiling sqlite-cas.wasm with Emscripten ${EMSCRIPTEN_TOOLCHAIN.emscripten} in ${dir}...`)
    const objects = COMPILE_UNITS.map(unit => {
      const object = `out/${unit.slice(unit.indexOf('/') + 1, -2)}.o`
      emcc(...COMPILE_FLAGS, '-c', unit, '-o', object)
      return object
    })
    emcc(...LINK_FLAGS, ...objects, '-o', 'out/sqlite-cas.mjs')
    const wasm = readFileSync(join(dir, 'out/sqlite-cas.wasm'))
    const mjs = readFileSync(join(dir, 'out/sqlite-cas.mjs'))
    if (wasm.includes(Buffer.from(dir)) || mjs.includes(Buffer.from(dir))) throw new Error('SQLITE_CAS_BUILD_PATH_EMBEDDED')
    const imports = importProblems(wasm)
    if (imports.length > 0) throw new Error(`SQLITE_CAS_IMPORT_NOT_ALLOWED: ${imports.join('; ')}`)
    return { sources, wasm, mjs }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function manifestFor({ sources, wasm, mjs }: { readonly sources: readonly SourceHashEntry[]; readonly wasm: Buffer; readonly mjs: Buffer }): SqliteCasManifest {
  const wasmSha256 = sha256(wasm)
  return {
    format: 3,
    builtinId: builtinRefFor(wasm),
    wasmSha256,
    wasmBytes: wasm.byteLength,
    mjsSha256: sha256(mjs),
    imports: wasmImports(wasm).map(i => i.name),
    toolchain: EMSCRIPTEN_TOOLCHAIN,
    sources,
    upstream: UPSTREAM,
    sourceSha256: sourceDigest(sources),
  }
}

const driverPin = /export const SQLITE_CAS_BUILTIN_ID = '([^']+)'/
const protocolPin = /'chronolog:sqlite': '(cas:sha256-[0-9a-f]{64})'/
const artifactPin = /export const SQLITE_BUILTIN_REF = '(cas:sha256-[0-9a-f]{64})'/

function stalePins(builtinId: string): string[] {
  const problems: string[] = []
  if (driverPin.exec(readFileSync(driverPath, 'utf8'))?.[1] !== builtinId) problems.push('SQLITE_CAS_BUILTIN_ID in packages/sqlite-cas/src/driver.ts')
  if (protocolPin.exec(readFileSync(protocolPath, 'utf8'))?.[1] !== builtinId) problems.push("DEFAULT_RUNTIME_MANIFEST 'chronolog:sqlite' in packages/protocol/src/reducers.ts")
  if (artifactPin.exec(readFileSync(artifactPath, 'utf8'))?.[1] !== builtinId) problems.push('SQLITE_BUILTIN_REF in packages/materializer/src/sqlite-builtin-artifact.ts')
  return problems
}

const mode = process.argv.includes('--check') ? 'check' : process.argv.includes('--verify') ? 'verify' : 'build'
const committed = (): SqliteCasManifest => JSON.parse(readFileSync(manifestPath, 'utf8')) as SqliteCasManifest

if (mode === 'check') {
  const manifest = committed()
  const sources = sourceFiles()
  const problems: string[] = []
  try { checkVendor(sources) } catch (err) { problems.push(err instanceof Error ? err.message : String(err)) }
  if (manifest.sourceSha256 !== sourceDigest(sources)) problems.push('the sources, flags or toolchain changed since sqlite-cas.wasm was built')
  const wasm = readFileSync(join(distDir, 'sqlite-cas.wasm'))
  if (manifest.wasmSha256 !== sha256(wasm)) problems.push('sqlite-cas.wasm does not match its manifest')
  problems.push(...importProblems(wasm))
  if (manifest.mjsSha256 !== sha256(readFileSync(join(distDir, 'sqlite-cas.mjs')))) problems.push('sqlite-cas.mjs does not match its manifest')
  if (manifest.builtinId !== builtinRefFor(wasm)) problems.push('the manifest builtinId does not name its sqlite builtin body (wasm + shim)')
  problems.push(...stalePins(manifest.builtinId).map(p => `${p} is not ${manifest.builtinId}`))
  if (problems.length > 0) {
    console.error(`SQLITE_CAS_STALE: ${problems.join('; ')}. Run: pnpm build:sqlite-cas`)
    process.exit(1)
  }
  console.log('sqlite-cas.wasm is up to date', manifest.wasmSha256)
} else if (mode === 'verify') {
  const built = manifestFor(await build())
  const manifest = committed()
  const keys = ['sourceSha256', 'wasmSha256', 'wasmBytes', 'mjsSha256', 'builtinId'] as const
  const differs = keys.filter(k => built[k] !== manifest[k])
  if (differs.length > 0) {
    console.error(`SQLITE_CAS_NOT_REPRODUCED: a rebuild from source differs in ${differs.join(', ')}`)
    for (const k of differs) console.error(`  ${k}: committed ${String(manifest[k])}, rebuilt ${String(built[k])}`)
    process.exit(1)
  }
  const stale = stalePins(built.builtinId)
  if (stale.length > 0) {
    console.error(`SQLITE_CAS_PIN_STALE: ${stale.join('; ')} is not ${built.builtinId}`)
    process.exit(1)
  }
  console.log('sqlite-cas.wasm reproduced from source:', built.wasmSha256)
} else {
  const out = await build()
  const manifest = manifestFor(out)
  mkdirSync(distDir, { recursive: true })
  writeFileSync(join(distDir, 'sqlite-cas.wasm'), out.wasm)
  writeFileSync(join(distDir, 'sqlite-cas.mjs'), out.mjs)
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n')
  const driver = readFileSync(driverPath, 'utf8')
  if (!driverPin.test(driver)) throw new Error('SQLITE_BUILTIN_ID_DECLARATION_MISSING')
  writeFileSync(driverPath, driver.replace(driverPin, `export const SQLITE_CAS_BUILTIN_ID = '${manifest.builtinId}'`))
  const protocol = readFileSync(protocolPath, 'utf8')
  if (!protocolPin.test(protocol)) throw new Error('SQLITE_DEFAULT_RUNTIME_PIN_MISSING')
  writeFileSync(protocolPath, protocol.replace(protocolPin, `'chronolog:sqlite': '${manifest.builtinId}'`))
  const artifact = readFileSync(artifactPath, 'utf8')
  if (!artifactPin.test(artifact)) throw new Error('SQLITE_ARTIFACT_PIN_MISSING')
  writeFileSync(artifactPath, artifact.replace(artifactPin, `export const SQLITE_BUILTIN_REF = '${manifest.builtinId}'`))
  console.log('Built sqlite-cas.wasm:', { builtinId: manifest.builtinId, wasmBytes: manifest.wasmBytes, mjsSha256: manifest.mjsSha256 })
}
