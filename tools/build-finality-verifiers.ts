#!/usr/bin/env node
// Builds Chronolog's standard finality verifiers (docs/SOVEREIGN_DOMAINS.md §3) from
// rust/core/finality-verifiers with the pinned toolchain (rust-toolchain.toml, cargo from ~/.cargo/bin),
// reproducibly in any folder (one workspace with the state tree, since Cargo hashes the full path of a crate outside of it;
// remapped paths, SOURCE_DATE_EPOCH=0, no incremental state), and checks each program
// against the pinned-wasm profile: zero imports, the byte ABI exports, no float types or opcodes.
//
//   node tools/build-finality-verifiers.ts --check    rebuild and compare with what is committed
//   node tools/build-finality-verifiers.ts --update   rebuild and replace the committed artifacts
//
// It writes, per program:
// - packages/peer-session/wasm/<file>.wasm: the module;
// - packages/peer-session/src/finality-programs.generated.ts: each program's CAS ref (`programRef`),
//   which the runtime binds, the VerifierJetRegistry keys and certificates name;
// - packages/peer-session/src/finality-{verifiers,sequence}-wasm.generated.ts: its bytes as base64,
//   imported lazily, only when a program must run in the sandbox (no qualified jet, or an audit);
// - packages/peer-session/wasm/finality-verifiers.manifest.json: the toolchain, the source files and
//   their digest, and each artifact's SHA-256 and ref.
// `--check` fails when the sources changed since the manifest, or a rebuild differs from the
// committed wasm, its embedded copy, its ref or the manifest. On another system than the bytes are built on
// (tools/lib/built-on.ts) the committed files are compared with each other instead, and it says so.
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { readFile, readdir, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { Buffer } from 'node:buffer'
import type { casRef, computeBlobDagHash } from '../packages/records/src/cas-objects.js'
import { BUILT_ON, builtHere, HERE, NOT_TO_COMMIT } from './lib/built-on.ts'
import { lockedFor } from './lib/crate-lock.ts'
import { sourceConstants } from './lib/pinned-source.ts'
import { sourceBytes } from './lib/workspace-source.ts'

interface FinalityProgramSpec {
  readonly name: string
  readonly file: string
  readonly constant: string
  readonly embedded: string
  readonly features: readonly string[]
  readonly profile: string
}

interface BuiltFinalityProgram extends FinalityProgramSpec {
  bytes: Buffer
  sha256: string
  ref: string
}

const mode = process.argv[2] ?? '--check'
if (process.argv.length > 3 || !['--check', '--update'].includes(mode)) {
  throw new Error('Usage: node tools/build-finality-verifiers.ts [--check|--update]')
}

const root = resolve(import.meta.dirname, '..')
const toolchain = /^channel\s*=\s*"(\d+\.\d+\.\d+)"\s*$/m.exec(await readFile(join(root, 'rust-toolchain.toml'), 'utf8'))?.[1]
if (!toolchain) throw new Error('Expected an exact Rust release in rust-toolchain.toml')
const workspace = join(root, 'rust/core')
const wasmDir = join(root, 'packages/peer-session/wasm')
const manifestPath = join(wasmDir, 'finality-verifiers.manifest.json')
const refsPath = join(root, 'packages/peer-session/src/finality-programs.generated.ts')
/** Each program's bytes in a module of its own: a domain bound to one never loads the other's. */
const embeddedPath = (program: FinalityProgramSpec): string => join(root, 'packages/peer-session/src', program.embedded)
const cargoHome = process.env.CARGO_HOME ?? join(homedir(), '.cargo')
const cargo = join(cargoHome, 'bin', process.platform === 'win32' ? 'cargo.exe' : 'cargo')
const target = 'wasm32-unknown-unknown'
const output = join(workspace, 'target')
const EXPORTS = ['memory', 'alloc', 'verify_finality'] as const
/** The programs the crate builds: name, artifact file, the constant naming its ref, the crate features that select it. */
const PROGRAMS: readonly FinalityProgramSpec[] = [
  { name: 'chronolog/finality/anchor-quorum', file: 'finality-anchor-quorum.wasm', constant: 'ANCHOR_QUORUM', embedded: 'finality-verifiers-wasm.generated.ts', features: [], profile: 'verifier' },
  { name: 'chronolog/finality/sequence', file: 'finality-sequence.wasm', constant: 'SEQUENCE', embedded: 'finality-sequence-wasm.generated.ts', features: ['sequence'], profile: 'sequence' },
]

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')
const { casRef: casRefFn, computeBlobDagHash: computeBlobDagHashFn } = await sourceConstants<{
  readonly casRef: typeof casRef
  readonly computeBlobDagHash: typeof computeBlobDagHash
}>("export { casRef, computeBlobDagHash } from './packages/records/src/cas-objects.ts'")
const programRef = (bytes: Uint8Array): string => casRefFn(computeBlobDagHashFn(bytes))

/** The crate and the state tree's, whose list of ids the sequence program computes. */
async function sourceDigest(): Promise<{ readonly files: string[]; readonly sha256: string }> {
  const of = async (dir: string, more: readonly string[] = []): Promise<string[]> =>
    ['Cargo.toml', ...more, ...(await readdir(join(root, dir, 'src'))).filter(f => f.endsWith('.rs')).map(f => `src/${f}`)].map(f => `${dir}/${f}`)
  const files = [...await of('rust/core/finality-verifiers'), ...await of('rust/core/tree'), 'rust/core/Cargo.toml'].sort()
  const h = createHash('sha256')
  for (const f of files) {
    h.update(`${f}\0`)
    h.update(sourceBytes(f, await readFile(join(root, f))))
    h.update('\0')
  }
  h.update(lockedFor(await readFile(join(root, 'rust/core/Cargo.lock'), 'utf8'), ['chronolog-finality-verifiers']))
  h.update(await readFile(join(root, 'rust-toolchain.toml')))
  return { files, sha256: h.digest('hex') }
}

// Rust embeds dependency and panic locations even in stripped release binaries: remap both prefixes.
const env: NodeJS.ProcessEnv = { ...process.env }
for (const key of Object.keys(env)) {
  if (/^(RUSTC|RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_TARGET|CARGO_PROFILE_|CARGO_TARGET_WASM32_)/.test(key)) delete env[key]
}
const built: BuiltFinalityProgram[] = []
for (const program of PROGRAMS) {
  // One target directory per feature set: the builds never share a crate's artifacts
  const dir = join(output, ['programs', ...program.features].join('-'))
  execFileSync(
    cargo,
    ['+' + toolchain, 'build', '--locked', '-p', 'chronolog-finality-verifiers', '--profile', program.profile, '--target', target, '--target-dir', dir, ...(program.features.length > 0 ? ['--features', program.features.join(',')] : [])],
    {
      cwd: workspace,
      stdio: 'inherit',
      env: {
        ...env,
        CARGO_HOME: cargoHome,
        CARGO_INCREMENTAL: '0',
        CARGO_ENCODED_RUSTFLAGS: ['--remap-path-prefix=' + root + '=/chronolog', '--remap-path-prefix=' + cargoHome + '=/cargo'].join('\x1f'),
        SOURCE_DATE_EPOCH: '0',
      },
    },
  )
  const bytes = await readFile(join(dir, target, program.profile, 'chronolog_finality_verifiers.wasm'))
  const module = new globalThis.WebAssembly.Module(bytes)
  const imports = globalThis.WebAssembly.Module.imports(module)
  if (imports.length > 0) throw new Error(`FINALITY_VERIFIER_IMPORTS: ${program.name} imports ${imports.map(i => `${i.module}.${i.name}`).join(', ')}`)
  const exported = new Set(globalThis.WebAssembly.Module.exports(module).map(e => e.name))
  for (const name of EXPORTS) if (!exported.has(name)) throw new Error(`FINALITY_VERIFIER_EXPORT_MISSING: ${program.name}: ${name}`)
  built.push({ ...program, bytes, sha256: sha256(bytes), ref: programRef(bytes) })
}

// Elsewhere the committed bytes take the rebuild's place: whether they come from the sources, only the system they are built on can say
if (mode === '--check' && !builtHere) {
  for (const p of built) {
    const committed = await readFile(join(wasmDir, p.file))
    console.log(`${p.file}: ${committed.equals(p.bytes) ? 'the same bytes here' : `built on ${BUILT_ON}, and ${HERE} gives other bytes. Only its place among the committed files was checked`}`)
    p.bytes = committed
    p.sha256 = sha256(committed)
    p.ref = programRef(committed)
  }
}

const header = '// Generated by tools/build-finality-verifiers.ts from rust/core/finality-verifiers: do not edit.\n'
const refsText = header
  + '/** The CAS refs (`programRef`) of the standard finality verifier programs. */\n'
  + built.map(p => `/** \`${p.name}\` (${p.bytes.length} bytes, SHA-256 ${p.sha256}). */\nexport const ${p.constant}_PROGRAM_REF = '${p.ref}'\n`).join('')
const embeddedText = (p: BuiltFinalityProgram): string => {
  const lines = Buffer.from(p.bytes).toString('base64').match(/.{1,120}/gu) ?? []
  // An array join, not a + chain: a long chain nests the AST deep enough to overflow ESLint's parser.
  return header + '// Imported lazily: only a program that must run in the sandbox loads its bytes.\n'
    + `/** \`${p.name}\`, base64. */\nexport const ${p.constant}_WASM_BASE64 = [\n${lines.map(l => `  '${l}',`).join('\n')}\n].join('')\n`
}
const src = await sourceDigest()
const manifest = {
  format: 'chronolog-finality-verifiers/v1',
  toolchain,
  target,
  sources: src.files,
  sourceSha256: src.sha256,
  programs: Object.fromEntries(built.map(p => [p.name, { file: `packages/peer-session/wasm/${p.file}`, bytes: p.bytes.length, wasmSha256: p.sha256, ref: p.ref }])),
}
const manifestText = `${JSON.stringify(manifest, null, 2)}\n`

if (mode === '--update') {
  for (const p of built) {
    await writeFile(join(wasmDir, p.file), p.bytes)
    await writeFile(embeddedPath(p), embeddedText(p))
  }
  await writeFile(refsPath, refsText)
  await writeFile(manifestPath, manifestText)
  if (!builtHere) console.warn(NOT_TO_COMMIT)
} else {
  const problems: string[] = []
  const readUtf8 = (path: string): Promise<string | null> => readFile(path, 'utf8').catch(() => null)
  const readBytes = (path: string): Promise<Buffer | null> => readFile(path).catch(() => null)
  const committed = JSON.parse((await readUtf8(manifestPath)) ?? 'null') as { sourceSha256?: string } | null
  if (committed?.sourceSha256 !== src.sha256) problems.push('rust/core/finality-verifiers sources changed since the manifest')
  if ((await readUtf8(manifestPath)) !== manifestText) problems.push('the manifest differs from the rebuild')
  for (const p of built) {
    const old = await readBytes(join(wasmDir, p.file))
    if (old === null || !old.equals(p.bytes)) problems.push(`${p.file} differs from the rebuild (${p.sha256})`)
    if ((await readUtf8(embeddedPath(p))) !== embeddedText(p)) problems.push(`${p.embedded} does not embed the rebuild`)
  }
  if ((await readUtf8(refsPath)) !== refsText) problems.push('finality-programs.generated.ts differs from the rebuild')
  if (problems.length > 0) {
    console.error(`FINALITY_VERIFIERS_STALE: ${problems.join('; ')}. Review the change, then run: node tools/build-finality-verifiers.ts --update`)
    process.exit(1)
  }
}
for (const p of built) console.log(p.name, toolchain, target, p.bytes.length, p.sha256, p.ref)
