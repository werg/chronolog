// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { bundledNpmNotices } from './lib/bundled-notices.ts'
import { execNpmSync } from './lib/npm-cli.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { ownedTempDir } from './lib/owned-temp.ts'
import { dirname, join, relative, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

import { build } from 'esbuild'
import ts from 'typescript'

const root = resolve(import.meta.dirname, '..')
const { values } = parseArgs({
  options: {
    output: { type: 'string', default: 'artifacts/pack' },
    release: { type: 'boolean', default: false },
    'allow-dirty': { type: 'boolean', default: false },
  },
})
if (values.release && values['allow-dirty']) throw new Error('Release archives require a clean tree')
const output = resolve(values.output), packageRoot = join(output, 'package')
const source = git(['rev-parse', 'HEAD']).trim(), sourceTree = git(['rev-parse', 'HEAD^{tree}']).trim()
const entry = join(root, 'packages/pack/src/index.ts')
const reducerTypesEntry = join(root, 'packages/pack/src/reducer-types.ts')
const cliEntry = join(root, 'packages/pack/src/bin.ts')
// The pinned bundler is a runtime dependency at the exact version its hashes were taken from.
const packManifest = JSON.parse(await readFile(join(root, 'packages/pack/package.json'), 'utf8')) as {
  readonly version: string
  readonly dependencies: Readonly<Record<string, string>>
}
const esbuildWasm = packManifest.dependencies['esbuild-wasm']
assert(esbuildWasm !== undefined)
assert.match(esbuildWasm, /^\d+\.\d+\.\d+$/u, 'esbuild-wasm must be pinned to an exact version')

const bundled = await build({
  entryPoints: { index: entry, 'reducer-types': reducerTypesEntry },
  outdir: packageRoot,
  write: false,
  bundle: true,
  splitting: true,
  platform: 'node',
  format: 'esm',
  target: 'node24',
  metafile: true,
  absWorkingDir: root,
  external: ['node:*', 'esbuild-wasm', 'esbuild-wasm/*', '@chronolog/peer-session', '@chronolog/peer-session/*'],
  outExtension: { '.js': '.mjs' },
  chunkNames: 'chunks/[name]-[hash]',
})

const cliBundled = await build({
  entryPoints: { cli: cliEntry },
  outdir: packageRoot,
  write: false,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node24',
  metafile: true,
  absWorkingDir: root,
  external: ['node:*', 'esbuild-wasm', 'esbuild-wasm/*', '@chronolog/peer-session', '@chronolog/peer-session/*'],
  banner: { js: '#!/usr/bin/env node' },
  outExtension: { '.js': '.mjs' },
})

const runtimeInputs = [...new Set([...Object.keys(bundled.metafile.inputs), ...Object.keys(cliBundled.metafile.inputs)])].sort()
const leakedMaterializer = runtimeInputs.filter(
  input => input.startsWith('packages/materializer/') && input !== 'packages/materializer/src/reducer-types.ts',
)
assert.deepEqual(leakedMaterializer, [], `PACK_BUNDLED_MATERIALIZER:${leakedMaterializer.join(',')}`)
const declaration = declarations([entry, reducerTypesEntry])
const inputs = [...new Set([
  ...runtimeInputs, ...declaration.inputs,
  'LICENSE', 'package.json', 'pnpm-lock.yaml', 'tsconfig.base.json',
  'packages/pack/package.json', 'packages/pack/README.md',
  'packages/materializer/reducer-env.d.ts',
  'tools/package-pack.ts', 'tools/lib/npm-cli.ts', 'tools/lib/bundled-notices.ts',
])].sort()

const changed = git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim()
if (changed && !values['allow-dirty']) throw new Error('PACK_PACKAGE_REQUIRES_CLEAN_INPUTS')
const dirty = Boolean(changed)
const baseVersion = packManifest.version
const suffix = `${source.slice(0, 8)}${dirty ? '-dirty' : ''}`
const version = values.release ? baseVersion : `${baseVersion}-g${suffix}`

await rm(packageRoot, { force: true, recursive: true })
await mkdir(packageRoot, { recursive: true })
const files = new Map<string, string | Uint8Array>()
for (const file of [...bundled.outputFiles, ...cliBundled.outputFiles]) files.set(relative(packageRoot, file.path).replaceAll('\\', '/'), file.contents)
for (const [path, content] of declaration.files) files.set(path, content)
files.set('index.d.ts', `export * from './types/packages/pack/src/index.js';\n`)
files.set('reducer-types.d.ts', `export * from './types/packages/pack/src/reducer-types.js';\n`)
files.set('reducer-env.d.ts', await readFile(join(root, 'packages/materializer/reducer-env.d.ts')))
files.set('THIRD_PARTY_NOTICES.txt', await bundledNpmNotices(root, runtimeInputs))
files.set('LICENSE', await readFile(join(root, 'LICENSE')))
files.set('README.md', await readFile(join(root, 'packages/pack/README.md')))

files.set('package.json', JSON.stringify({
  name: '@chronolog/pack',
  version,
  license: 'MIT',
  type: 'module',
  description: 'Deterministic Chronolog reducer packer, CLI, ambient reducer TypeScript types, determinism linter, npm/JSR tarball ingester, and lockfile tool',
  repository: { type: 'git', url: 'git+https://github.com/werg/chronolog.git', directory: 'packages/pack' },
  publishConfig: { access: 'public' },
  keywords: ['chronolog', 'esbuild', 'reducers', 'deterministic', 'cli'],
  bin: {
    chronolog: './cli.mjs',
  },
  exports: {
    '.': { types: './index.d.ts', import: './index.mjs' },
    './reducer-types': { types: './reducer-types.d.ts', import: './reducer-types.mjs' },
    './reducer-env': { types: './reducer-env.d.ts' },
  },
  files: ['LICENSE', 'THIRD_PARTY_NOTICES.txt', '*.mjs', '*.d.ts', 'chunks', 'types', 'README.md', 'provenance.json'],
  dependencies: {
    'esbuild-wasm': esbuildWasm,
  },
  peerDependencies: {
    '@chronolog/peer-session': '*',
  },
  peerDependenciesMeta: {
    '@chronolog/peer-session': { optional: true },
  },
  engines: { node: '>=24.5' },
}, null, 2) + '\n')

for (const [path, content] of files) {
  await mkdir(dirname(join(packageRoot, path)), { recursive: true })
  await writeFile(join(packageRoot, path), content)
}
assert.equal(git(['rev-parse', 'HEAD']).trim(), source, 'Source commit changed during packaging')
const sha256 = Object.fromEntries([...files].map(([path, content]) => [path, hash(content)]))
await writeFile(join(packageRoot, 'provenance.json'), JSON.stringify({
  format: 'chronolog-pack-package/v1',
  repository: 'werg/chronolog',
  source,
  sourceTree,
  dirty,
  inputs,
  runtimeInputs,
  sha256,
}, null, 2) + '\n')

const packedList = JSON.parse(execNpmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', output], {
  cwd: packageRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
})) as readonly { readonly filename: string }[]
const packed = packedList[0]
assert(packed, 'npm pack produced no output')
const artifact = join(output, `chronolog-pack-${suffix}.tgz`)
await rename(join(output, packed.filename), artifact)
await smokeTest(artifact)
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
      // Preserve class identity across packages for consumers passing a session to RegistryClient.
      if (name === '@chronolog/peer-session' || name.startsWith('@chronolog/peer-session/')) return _match
      const sourcePath = parsed.options.paths?.[name]?.[0]
      assert(sourcePath, `Missing declaration alias: ${name}`)
      const destination = join(out, sourcePath.replace(/\.ts$/u, '.js'))
      let local = relative(dirname(path), destination).replaceAll('\\', '/')
      if (!local.startsWith('.')) local = `./${local}`
      return `${quote}${local}${quote}`
    })
    files.set(relative(packageRoot, path).replaceAll('\\', '/'), rewritten)
  })
  if (result.emitSkipped || result.diagnostics.length) {
    throw new Error('Pack declaration emit failed')
  }
  return { files, inputs: [...inputs] }
}

/** Install the tarball alone in an empty directory and pack a reducer with it once. */
async function smokeTest(tarball: string): Promise<void> {
  const dir = ownedTempDir('chronolog-pack-smoke-')
  try {
    await writeFile(join(dir, 'package.json'), JSON.stringify({ name: 'pack-smoke', private: true, type: 'module' }))
    execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline', '--legacy-peer-deps', tarball], {
      cwd: dir, stdio: ['ignore', 'pipe', 'pipe'],
    })
    await mkdir(join(dir, 'src'), { recursive: true })
    await writeFile(join(dir, 'src', 'reducer.js'), 'export function apply(state, input) { return { ok: true, state: { n: (state?.n ?? 0) + 1 } } }\n')
    await writeFile(join(dir, 'smoke.mjs'), [
      "import { packReducers } from '@chronolog/pack'",
      "const packed = await packReducers({ cwd: process.cwd(), entries: { app: { path: 'src/reducer.js', name: 'app', version: '1.0.0' } } })",
      'const entry = packed.entries.app',
      "if (!entry || !/^cas:sha256-[0-9a-f]{64}$/u.test(entry.pkgRef) || !entry.drvRef) throw new Error('PACK_SMOKE_FAILED')",
      'process.stdout.write(entry.pkgRef)',
    ].join('\n'))
    const pkgRef = execFileSync(process.execPath, ['smoke.mjs'], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    assert.match(pkgRef, /^cas:sha256-[0-9a-f]{64}$/u, 'Pack smoke test produced no package')
    const cliHelp = execFileSync(process.execPath, ['node_modules/@chronolog/pack/cli.mjs', '--help'], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    assert.match(cliHelp, /chronolog init/u, 'Pack CLI --help smoke test failed')
    const cliCheck = execFileSync(process.execPath, ['node_modules/@chronolog/pack/cli.mjs', 'check', 'app/r=src/reducer.js', '--no-verify', '--json'], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    const parsedCheck = JSON.parse(cliCheck) as { readonly imports: Readonly<Record<string, string>> }
    assert.match(parsedCheck.imports['app/r'] ?? '', /^cas:sha256-[0-9a-f]{64}$/u, 'Pack CLI check smoke test failed')
  } finally {
    await rm(dir, { force: true, recursive: true })
  }
}

function git(args: readonly string[]): string { return execFileSync('git', [...args], { cwd: root, encoding: 'utf8' }) }
function hash(value: string | Uint8Array): string { return createHash('sha256').update(value).digest('hex') }
