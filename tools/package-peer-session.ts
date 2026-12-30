// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { bundledNpmNotices } from './lib/bundled-notices.ts'
import { execNpmSync } from './lib/npm-cli.ts'
import { bundlePortableEntries, entriesLoadedTooEarly, BESIDE_BROWSER, portableEntries, pureExternals } from './lib/session-entries.ts'
import { WASM_ARTIFACTS, wasmArtifactInputs, wasmCargoNotices, wasmExportMap } from './lib/wasm-artifacts.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { builtinModules } from 'node:module'
import { dirname, join, relative, resolve } from 'node:path'
import process from 'node:process'
import { URL } from 'node:url'
import { parseArgs } from 'node:util'

import { build, transform, type BuildResult, type Metafile, type Plugin } from 'esbuild'
import ts from 'typescript'

const root = resolve(import.meta.dirname, '..')
const nodeBuiltinSet = new Set(builtinModules.flatMap(name => (name.startsWith('node:') ? [name, name.slice(5)] : [name, `node:${name}`])))
const { values } = parseArgs({
  options: {
    output: { type: 'string', default: 'artifacts/peer-session' },
    release: { type: 'boolean', default: false },
    'allow-dirty': { type: 'boolean', default: false },
    'no-native-rtc': { type: 'boolean', default: false },
  },
})
const output = resolve(values.output), packageRoot = join(output, 'package')
const nativeRtc = !values['no-native-rtc']
if (values.release && (!nativeRtc || values['allow-dirty'])) throw new Error('Release archives require the clean universal profile')
const source = git(['rev-parse', 'HEAD']).trim(), sourceTree = git(['rev-parse', 'HEAD^{tree}']).trim()

const sessionDir = join(root, 'packages/peer-session')
const manifest = JSON.parse(await readFile(join(sessionDir, 'package.json'), 'utf8')) as { readonly version: string }
// Keep the public name and its actual implementation together, including renamed log modules.
const portable = portableEntries(root)

const entries: Record<string, string> = {
  ...portable,
  ...(nativeRtc ? { 'webrtc-native': join(root, 'packages/peer-session/src/webrtc-native.ts') } : {}),
}

const { bundled, browserBundled } = await bundlePortableEntries(root, packageRoot)

let nativeRtcBundled: BuildResult<{ write: false; metafile: true }> | null = null
if (nativeRtc) {
  const normalizeNodeBuiltins: Plugin = {
    name: 'normalize-node-builtins',
    setup(b) {
      b.onResolve({ filter: /^\.\/webrtc\.js$/ }, args => {
        if (args.importer.endsWith('webrtc-native.ts')) return { path: './webrtc.mjs', external: true }
        return undefined
      })
      b.onResolve({ filter: /^[^./][^:]*$/ }, args => {
        if (nodeBuiltinSet.has(args.path)) {
          return { path: args.path === 'module' ? 'module' : `node:${args.path}`, external: true }
        }
        return undefined
      })
    },
  }
  nativeRtcBundled = await build({
    entryPoints: { 'webrtc-native': entries['webrtc-native']! },
    outdir: packageRoot,
    write: false,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node24',
    metafile: true,
    absWorkingDir: root,
    external: [...pureExternals, './webrtc.mjs'],
    plugins: [normalizeNodeBuiltins],
    banner: { js: "import { createRequire as __chronologCreateRequire } from 'node:module'; const require = __chronologCreateRequire(import.meta.url);" },
    outExtension: { '.js': '.mjs' },
  })
}

const allOutputs: Metafile['outputs'] = {
  ...bundled.metafile.outputs,
  ...browserBundled.metafile.outputs,
  ...(nativeRtcBundled ? nativeRtcBundled.metafile.outputs : {}),
}
const allOutputFiles = [
  ...bundled.outputFiles,
  ...browserBundled.outputFiles,
  ...(nativeRtcBundled ? nativeRtcBundled.outputFiles : []),
]
const runtimeInputs = [...new Set([
  ...Object.keys(bundled.metafile.inputs),
  ...Object.keys(browserBundled.metafile.inputs),
  ...(nativeRtcBundled ? Object.keys(nativeRtcBundled.metafile.inputs) : []),
])].sort()
assert(
  Object.values(allOutputs).flatMap(value => value.imports).every(value =>
    !value.external
    || value.path.startsWith('node:')
    || value.path === 'module'
    || value.path === './webrtc.mjs'
    || BESIDE_BROWSER.includes(value.path)
    || value.path === 'quickjs-emscripten-core'
    || (value.path === 'binaryen' && value.kind === 'dynamic-import')),
  'The session artifact may import only declared zero-node-gyp runtime dependencies',
)

// Verify browser/worker entrypoints never statically pull Node APIs or werift.
for (const entry of Object.keys(portable)) {
  if (entry === 'native' || entry === 'workerd-plugin') continue
  const entryOut = Object.entries(allOutputs).find(([, value]) =>
    value.entryPoint === relative(root, entries[entry]!).replaceAll('\\', '/'))
  assert(entryOut, `Missing bundled entry: ${entry}`)
  const visited = new Set<string>()
  const inspect = (path: string): void => {
    if (visited.has(path)) return
    visited.add(path)
    const metadata = allOutputs[path]
    assert(metadata, `Missing bundled dependency: ${path}`)
    for (const [sourcePath, input] of Object.entries(metadata.inputs)) {
      if (input.bytesInOutput > 0) {
        assert(!/(?:^|\/)werift(?:\/|$)|transport-webrtc\/src\/native\.ts$|\.node$/u.test(sourcePath),
          `Worker-compatible entry ${entry} bundles native runtime: ${sourcePath}`)
      }
    }
    for (const dependency of metadata.imports) {
      if (dependency.kind === 'dynamic-import') continue
      assert(!dependency.external || (!dependency.path.startsWith('node:') && dependency.path !== 'werift'),
        `Worker-compatible entry ${entry} statically imports Node/native runtime: ${dependency.path}`)
      if (!dependency.external) inspect(dependency.path)
    }
  }
  inspect(entryOut[0])
}

const outputName = (path: string): string => relative(packageRoot, resolve(root, path)).replaceAll('\\', '/')
const runtimeModules = Object.fromEntries(Object.entries(allOutputs).map(([path, value]) => [outputName(path), {
  inputs: Object.entries(value.inputs).filter(([, input]) => input.bytesInOutput > 0).map(([src]) => src).sort(),
  imports: value.imports.map(input => ({ path: input.external ? input.path : outputName(input.path), kind: input.kind, external: input.external === true })),
}]))

// What an entry needs later comes with a dynamic import, on first use
assert.deepEqual(entriesLoadedTooEarly(root, [bundled.metafile, browserBundled.metafile]), [])

// The tab's entry is one file, so a page's bundler drops only single statements from it. What is left when
// a page uses nothing of it is what runs by itself, and every tab pays for that.
{
  const whole = browserBundled.outputFiles.find(file => file.path.endsWith('browser.mjs'))?.text
  assert(whole, 'The browser entry was not bundled')
  const left = await build({
    stdin: { contents: whole.replace(/^export \{[^}]*\};?$/mu, ''), resolveDir: root },
    bundle: true,
    minify: true,
    format: 'esm',
    write: false,
    external: [...pureExternals, ...BESIDE_BROWSER],
  })
  const bytes = left.outputFiles[0]!.contents.length
  assert(bytes <= 40 * 1024, `The browser entry keeps ${Math.round(bytes / 1024)} KB in every page (at most 40): something runs at the top of a module`)
}

// One ML-DSA-65 module for every entry (shared chunks): a copy per entry would mean a page and its
// Worker hold several wasm instances and verification memos, and a workerd host installs only one.
// The approval window has its own: it is a page by itself, on another origin, that loads no other entry
const mldsaCopies = Object.entries(runtimeModules)
  .filter(([path, mod]) => path !== 'approval-window.mjs' && mod.inputs.includes('packages/protocol/src/mldsa65-wasm.ts')).map(([path]) => path)
const rightsCopies = Object.entries(runtimeModules).filter(([path, mod]) => path !== 'approval-window.mjs' && mod.inputs.includes('packages/authority/src/rights-wasm.ts')).map(([path]) => path)
assert(rightsCopies.length === 1, `The session artifact must embed the rights module once, found ${rightsCopies.length}: ${rightsCopies.join(', ')}`)
assert(mldsaCopies.length === 1, `The session artifact must embed ML-DSA-65 once, found ${mldsaCopies.length}: ${mldsaCopies.join(', ')}`)

// Include compiled sqlite-cas.wasm + manifest for zero-node-gyp deterministic SQLite-CAS in Node, Browser & Cloudflare Workers!
const sqliteWasmPath = join(root, 'packages/sqlite-cas/wasm/sqlite-cas.wasm')
const sqliteManifestPath = join(root, 'packages/sqlite-cas/wasm/manifest.json')
const sqliteWasmBytes = await readFile(sqliteWasmPath)
const sqliteManifestBytes = await readFile(sqliteManifestPath)
const sqliteManifest = JSON.parse(sqliteManifestBytes.toString('utf8')) as { readonly wasmSha256: string; readonly [key: string]: unknown }
assert.equal(hash(sqliteWasmBytes), sqliteManifest.wasmSha256, 'sqlite-cas.wasm digest mismatch against manifest.json')

const exampleNames = ['local-log', 'seat-log', 'reducer', 'admission-trace', 'interpretation', 'logs', 'people-from-home', 'row-from-another-log'] as const
const exampleSourceFiles = exampleNames.map(name => `examples/${name}.ts`)
const declaration = declarations(Object.values(entries))
const inputs = [...new Set([
  ...runtimeInputs, ...declaration.inputs, ...exampleSourceFiles,
  'LICENSE', 'package.json', 'pnpm-lock.yaml', 'tsconfig.base.json',
  'packages/peer-session/package.json', 'packages/peer-session/README.md',
  ...wasmArtifactInputs(),
  'packages/materializer/reducer-env.d.ts',
  'tools/package-peer-session.ts', 'tools/lib/session-entries.ts', 'tools/lib/npm-cli.ts', 'tools/lib/bundled-notices.ts', 'tools/lib/cargo-notices.ts',
  'packages/materializer/quickjs/LICENSE', 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-MIT', 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-APACHE',
])].sort()

const changed = git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim()
if (changed && !values['allow-dirty']) throw new Error('PEER_SESSION_PACKAGE_REQUIRES_CLEAN_INPUTS')
const dirty = Boolean(changed)
const baseVersion = manifest.version
const suffix = `${source.slice(0, 8)}${dirty ? '-dirty' : ''}${nativeRtc ? '' : '-relay'}`
const version = values.release ? baseVersion : `${baseVersion}${baseVersion.includes('-') ? '.' : '-'}g${suffix}`

await rm(packageRoot, { force: true, recursive: true })
await mkdir(packageRoot, { recursive: true })
const files = new Map<string, string | Uint8Array>()
// Ship runnable plain-ESM `.mjs` examples in the published tarball (Node >=24.5 consumers).
for (const name of exampleNames) {
  const tsCode = await readFile(join(root, `examples/${name}.ts`), 'utf8')
  const { code } = await transform(tsCode, { loader: 'ts', format: 'esm', target: 'node24' })
  files.set(`examples/${name}.mjs`, code.replace(/(from\s+['"]\.\/[^'"]+)\.ts(['"])/gu, '$1.mjs$2'))
}
for (const file of allOutputFiles) files.set(relative(packageRoot, file.path).replaceAll('\\', '/'), file.contents)
for (const [path, content] of declaration.files) files.set(path, content)
for (const [name, sourceFile] of Object.entries(entries)) {
  const declarationPath = relative(root, sourceFile).replaceAll('\\', '/').replace(/\.ts$/u, '.js')
  files.set(`${name}.d.ts`, `export * from './types/${declarationPath}';\n`)
}
files.set('reducer-env.d.ts', await readFile(join(root, 'packages/materializer/reducer-env.d.ts')))
files.set('wasm-module.d.ts', 'declare const wasmModule: WebAssembly.Module;\nexport default wasmModule;\n')
for (const artifact of WASM_ARTIFACTS) {
  files.set(artifact.tarballPath, await readFile(join(root, artifact.workspacePath)))
}
files.set('LICENSE', await readFile(join(root, 'LICENSE')))
const readme = await readFile(join(root, 'packages/peer-session/README.md'), 'utf8')
const readmeBase = `https://github.com/werg/chronolog/blob/${source}/packages/peer-session/`
files.set('README.md', readme.replace(/\]\(((?:\.\.\/|src\/)[^)]*)\)/gu,
  (_link, path: string) => `](${new URL(path, readmeBase).href})`))

const exportsMap = {
  ...Object.fromEntries(Object.keys(entries).map(name => [
    name === 'index' ? '.' : `./${name}`,
    { types: `./${name}.d.ts`, import: `./${name}.mjs` },
  ])),
  ...wasmExportMap(),
  './reducer-env': { types: './reducer-env.d.ts' },
}

const weriftDir = nativeRtc ? join(root, 'packages/transport-webrtc/node_modules/werift') : null
const weriftVersion = weriftDir !== null
  ? (JSON.parse(await readFile(join(weriftDir, 'package.json'), 'utf8')) as { readonly version: string }).version
  : null
const bundledNativeRtc = nativeRtc ? `werift@${weriftVersion}` : null
files.set('THIRD_PARTY_NOTICES.txt', await bundledNpmNotices(root, runtimeInputs)
  + '\nQuickJS: quickjs-ng and quickjs-emscripten (MIT)\n'
  + await readFile(join(root, 'packages/materializer/quickjs/LICENSE'), 'utf8')
  + '\nsqlite-vec v0.1.9 (MIT OR Apache-2.0)\n'
  + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-MIT'), 'utf8')
  + await readFile(join(root, 'packages/sqlite-cas/vendor/sqlite-vec.LICENSE-APACHE'), 'utf8')
  + '\n' + await wasmCargoNotices(root))

files.set('package.json', JSON.stringify({
  name: '@chronolog/peer-session',
  version,
  license: 'MIT',
  repository: { type: 'git', url: 'git+https://github.com/werg/chronolog.git', directory: 'packages/peer-session' },
  keywords: ['crdt', 'local-first', 'sqlite', 'replication'],
  publishConfig: { access: 'public' },
  type: 'module',
  sideEffects: false,
  description: 'Chronolog Merkle-DAG CRDT peer sessions with hash-pinned QuickJS-NG reducers, deterministic SQLite-CAS WASM, bundled pure-JS WebRTC, and zero native builds',
  exports: exportsMap,
  files: ['examples', 'LICENSE', '*.mjs', '*.d.ts', 'chunks', 'types', 'wasm', 'README.md', 'THIRD_PARTY_NOTICES.txt', 'provenance.json'],
  dependencies: {
    'quickjs-emscripten-core': '0.32.0',
    binaryen: '123.0.0',
  },
  engines: { node: '>=24.5' },
}, null, 2) + '\n')

for (const [path, content] of files) {
  await mkdir(dirname(join(packageRoot, path)), { recursive: true })
  await writeFile(join(packageRoot, path), content)
}
assert.equal(git(['rev-parse', 'HEAD']).trim(), source, 'Source commit changed during packaging')
assert.equal(git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim(), changed, 'Package inputs changed during packaging')
const sha256 = Object.fromEntries([...files].map(([path, content]) => [path, hash(content)]))
await writeFile(join(packageRoot, 'provenance.json'), JSON.stringify({
  format: 'chronolog-peer-session-package/v3',
  repository: 'werg/chronolog',
  source,
  sourceTree,
  dirty,
  profile: 'chronolog-interpretation-v1',
  zeroNativeBuild: true,
  inputs,
  runtimeInputs,
  runtimeModules,
  nativeRtc,
  bundledNativeRtc,
  sqliteCas: sqliteManifest,
  sha256,
}, null, 2) + '\n')

const packedList = JSON.parse(execNpmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', output], {
  cwd: packageRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
})) as readonly { readonly filename: string }[]
const packed = packedList[0]
assert(packed, 'npm pack produced no output')
const artifact = join(output, `chronolog-peer-session-${suffix}.tgz`)
await rename(join(output, packed.filename), artifact)
process.stdout.write(JSON.stringify({ artifact, version, source, sourceTree, dirty, sha256: hash(await readFile(artifact)) }) + '\n')

function declarations(entryPoints: readonly string[]): { readonly files: Map<string, string>; readonly inputs: string[] } {
  const configuration = ts.readConfigFile(join(root, 'tsconfig.base.json'), p => ts.sys.readFile(p))
  if (configuration.error) throw new Error(ts.flattenDiagnosticMessageText(configuration.error.messageText, '\n'))
  const parsed = ts.parseJsonConfigFileContent(configuration.config, ts.sys, root)
  const out = join(packageRoot, 'types')
  const options: ts.CompilerOptions = {
    ...parsed.options,
    rootDir: root,
    outDir: out,
    types: ['node'],
    noEmit: false,
    declaration: true,
    declarationMap: false,
    sourceMap: false,
    emitDeclarationOnly: true,
    noEmitOnError: true,
  }
  const compiler = ts.createProgram([...entryPoints], options)
  const diagnostics = [...parsed.errors, ...ts.getPreEmitDiagnostics(compiler)]
  if (diagnostics.length) {
    throw new Error(ts.formatDiagnosticsWithColorAndContext(diagnostics, {
      getCurrentDirectory: () => root, getCanonicalFileName: name => name, getNewLine: () => '\n',
    }))
  }
  const files = new Map<string, string>(), inputs = new Set<string>()
  const result = compiler.emit(undefined, (path, content, _bom, _error, sourceFiles) => {
    if (!path.endsWith('.d.ts')) return
    for (const file of sourceFiles ?? []) inputs.add(relative(root, file.fileName).replaceAll('\\', '/'))
    const rewritten = content.replace(/(['"])(@chronolog\/[^'"]+|chronolog-db)\1/gu, (_match, quote: string, name: string) => {
      const sourcePath = parsed.options.paths?.[name]?.[0]
      assert(sourcePath, `Missing declaration alias: ${name}`)
      const destination = join(out, sourcePath.replace(/\.ts$/u, '.js'))
      let local = relative(dirname(path), destination).replaceAll('\\', '/')
      if (!local.startsWith('.')) local = `./${local}`
      return `${quote}${local}${quote}`
    })
    const imports = ts.preProcessFile(rewritten, true).importedFiles.map(value => value.fileName)
    assert(imports.every(name => name.startsWith('.') || name === 'quickjs-emscripten-core'),
      `Declarations must be self-contained: ${relative(root, path)} -> ${imports.join(', ')}`)
    files.set(relative(packageRoot, path).replaceAll('\\', '/'), rewritten)
  })
  if (result.emitSkipped || result.diagnostics.length) {
    throw new Error(ts.formatDiagnosticsWithColorAndContext(result.diagnostics, {
      getCurrentDirectory: () => root, getCanonicalFileName: name => name, getNewLine: () => '\n',
    }) || 'Peer session declaration emit failed')
  }
  return { files, inputs: [...inputs] }
}

function git(args: readonly string[]): string { return execFileSync('git', [...args], { cwd: root, encoding: 'utf8' }) }
function hash(bytes: string | Uint8Array): string { return createHash('sha256').update(bytes).digest('hex') }
