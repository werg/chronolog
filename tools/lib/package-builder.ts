import { bundledNpmNotices } from './bundled-notices.ts'
import { execNpmSync } from './npm-cli.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { ownedTempDir } from './owned-temp.ts'
import { dirname, join, relative, resolve } from 'node:path'

import { build, type Metafile, type OutputFile, type Platform } from 'esbuild'
import ts from 'typescript'

export const REPO_ROOT = resolve(import.meta.dirname, '../..')

export interface StandaloneAsset {
  readonly src: string
  readonly dest: string
}

export interface StandalonePackageSpec {
  readonly name: string
  readonly slug: string
  readonly description: string
  readonly repositoryDirectory: string
  readonly workspacePackageJson: string
  readonly readmePath: string
  readonly entries: Readonly<Record<string, string>>
  /** Of `entries`: files that the package loads by itself. They have no export. */
  readonly innerEntries?: readonly string[]
  readonly binEntries?: Readonly<Record<string, string>>
  readonly bin?: Readonly<Record<string, string>>
  readonly portableEntries?: readonly string[]
  readonly platform?: Platform
  /** `name/*` for a package of which paths are imported too. What is external is so in the types as well if `allowedTypeImports` has it. */
  readonly externals?: readonly string[]
  readonly dynamicExternals?: readonly string[]
  readonly allowedTypeImports?: readonly string[]
  readonly dependencies?: Readonly<Record<string, string>>
  readonly peerDependencies?: Readonly<Record<string, string>>
  readonly peerDependenciesMeta?: Readonly<Record<string, Readonly<Record<string, unknown>>>>
  readonly assets?: readonly StandaloneAsset[]
  readonly extraExports?: Readonly<Record<string, unknown>>
  readonly extraInputs?: readonly string[]
  readonly extraNotices?: (root: string) => Promise<string>
  readonly keywords?: readonly string[]
  readonly smokeTest?: (dir: string, tarball: string) => Promise<void>
}

export interface BuildStandaloneOptions {
  readonly output?: string
  readonly allowDirty?: boolean
  readonly release?: boolean
  readonly smoke?: boolean
}

export interface BuildStandaloneResult {
  readonly name: string
  readonly slug: string
  readonly artifact: string
  readonly version: string
  readonly source: string
  readonly sourceTree: string
  readonly dirty: boolean
  readonly sha256: string
}

function git(args: readonly string[]): string {
  return execFileSync('git', [...args], { cwd: REPO_ROOT, encoding: 'utf8' })
}

export function sha256Hex(bytes: string | Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex')
}

/**
 * Build a standalone, self-contained, provenance-attested npm tarball for any Chronolog package.
 *
 * Output layout puts all compiled ESM bundles and shared chunks flat inside `dist/` so
 * relative asset paths such as `../wasm/<file>.wasm` resolve identically in both workspace
 * source (`src/ -> ../wasm/`) and packaged tarballs (`dist/ -> ../wasm/`).
 */
export async function buildStandalonePackage(
  spec: StandalonePackageSpec,
  cliOptions: BuildStandaloneOptions = {},
): Promise<BuildStandaloneResult> {
  const output = resolve(cliOptions.output ?? join(REPO_ROOT, 'artifacts', spec.slug))
  const packageRoot = join(output, 'package')
  const allowDirty = cliOptions.allowDirty === true
  const release = cliOptions.release === true
  if (release && allowDirty) throw new Error(`RELEASE_REQUIRES_CLEAN_TREE:${spec.name}`)

  const source = git(['rev-parse', 'HEAD']).trim()
  const sourceTree = git(['rev-parse', 'HEAD^{tree}']).trim()

  const externalList = [
    'node:*',
    ...(spec.externals ?? []),
    ...(spec.dynamicExternals ?? []),
  ]
  const allowedExternalSet = new Set([...(spec.externals ?? []), ...(spec.dynamicExternals ?? [])])
  // Loaded only on demand (a large compiler, say): a static import would make every user of an entry load it.
  const dynamicExternalSet = new Set(spec.dynamicExternals ?? [])
  const entryMap: Record<string, string> = Object.fromEntries(
    Object.entries(spec.entries).map(([name, relPath]) => [name, join(REPO_ROOT, relPath)]),
  )

  const bundled = await build({
    entryPoints: entryMap,
    outdir: join(packageRoot, 'dist'),
    write: false,
    bundle: true,
    splitting: Object.keys(entryMap).length > 1,
    platform: spec.platform ?? 'neutral',
    conditions: ['import', 'default'],
    mainFields: ['module', 'main'],
    format: 'esm',
    target: 'es2022',
    metafile: true,
    absWorkingDir: REPO_ROOT,
    external: externalList,
    outExtension: { '.js': '.mjs' },
    jsx: 'automatic',
    loader: { '.css': 'text' },
    chunkNames: 'chunk-[name]-[hash]',
  })

  // Optional CLI bin builds (Node target with shebang)
  const binOutputs: OutputFile[] = []
  const binMetafileOutputs: Metafile['outputs'] = {}
  const binMetafileInputs: string[] = []
  if (spec.binEntries) {
    for (const [binName, relPath] of Object.entries(spec.binEntries)) {
      const binBuild = await build({
        entryPoints: { [binName]: join(REPO_ROOT, relPath) },
        outdir: join(packageRoot, 'dist'),
        write: false,
        bundle: true,
        platform: 'node',
        format: 'esm',
        target: 'node24',
        metafile: true,
        absWorkingDir: REPO_ROOT,
        external: externalList,
        banner: { js: '#!/usr/bin/env node' },
        outExtension: { '.js': '.mjs' },
      })
      binOutputs.push(...binBuild.outputFiles)
      Object.assign(binMetafileOutputs, binBuild.metafile.outputs)
      binMetafileInputs.push(...Object.keys(binBuild.metafile.inputs))
    }
  }

  const allOutputs: Metafile['outputs'] = { ...bundled.metafile.outputs, ...binMetafileOutputs }
  const allOutputFiles = [...bundled.outputFiles, ...binOutputs]
  const runtimeInputs = [...new Set([...Object.keys(bundled.metafile.inputs), ...binMetafileInputs])].sort()

  // Enforce strict external dependency boundary
  for (const mod of Object.values(allOutputs)) {
    for (const imp of mod.imports) {
      if (!imp.external) continue
      const isNode = imp.path.startsWith('node:')
      const isAllowed = allowedExternalSet.has(imp.path)
        || [...allowedExternalSet].some(p => p.endsWith('/*') && imp.path.startsWith(p.slice(0, -1)))
      assert(
        isNode || isAllowed,
        `${spec.name}: unexpected external import "${imp.path}"`,
      )
      const dependency = imp.path.split('/').slice(0, imp.path.startsWith('@') ? 2 : 1).join('/')
      assert(
        isNode || dependency in (spec.dependencies ?? {}) || dependency in (spec.peerDependencies ?? {}),
        `${spec.name}: external import "${imp.path}" is not a declared dependency`,
      )
      assert(
        !dynamicExternalSet.has(imp.path) || imp.kind === 'dynamic-import',
        `${spec.name}: "${imp.path}" may be loaded only by a dynamic import, but "${imp.kind}" loads it`,
      )
    }
  }

  // Enforce portable (no static node:*) check on declared portable entries
  for (const entry of spec.portableEntries ?? []) {
    const entryPath = entryMap[entry]
    assert(entryPath, `${spec.name}: unknown portable entry "${entry}"`)
    const entryOut = Object.entries(bundled.metafile.outputs).find(([, value]) =>
      value.entryPoint === relative(REPO_ROOT, entryPath).replaceAll('\\', '/'))
    assert(entryOut, `${spec.name}: missing bundled portable entry "${entry}"`)
    const visited = new Set<string>()
    const walk = (outPath: string): void => {
      if (visited.has(outPath)) return
      visited.add(outPath)
      const meta = bundled.metafile.outputs[outPath]
      assert(meta, `${spec.name}: missing output chunk "${outPath}"`)
      for (const dep of meta.imports) {
        if (dep.kind === 'dynamic-import') continue
        assert(
          !dep.external || !dep.path.startsWith('node:'),
          `${spec.name}: portable entry "${entry}" statically imports Node builtin "${dep.path}"`,
        )
        if (!dep.external) walk(dep.path)
      }
    }
    walk(entryOut[0])
  }

  // Emit self-contained TypeScript declarations
  const declaration = emitSelfContainedDeclarations(
    Object.values(entryMap),
    packageRoot,
    spec.allowedTypeImports ?? [],
  )

  // Collect extra static assets (WASM binaries, ambient .d.ts files, manifests, etc.)
  const assetEntries = spec.assets ?? []
  const assetInputs = assetEntries.map(a => a.src)
  const extraInputs = [
    'LICENSE',
    'package.json',
    'pnpm-lock.yaml',
    'tsconfig.base.json',
    spec.readmePath,
    spec.workspacePackageJson,
    'tools/lib/package-builder.ts',
    'tools/lib/npm-cli.ts',
    'tools/lib/bundled-notices.ts',
    ...assetInputs,
    ...(spec.extraInputs ?? []),
  ]
  const inputs = [...new Set([...runtimeInputs, ...declaration.inputs, ...extraInputs])].sort()

  const changed = git(['status', '--porcelain', '--untracked-files=all', '--', ...inputs]).trim()
  if (changed && !allowDirty) {
    throw new Error(`PACKAGE_REQUIRES_CLEAN_INPUTS:${spec.name}\n${changed}`)
  }
  const dirty = Boolean(changed)
  const wsManifest = JSON.parse(await readFile(join(REPO_ROOT, spec.workspacePackageJson), 'utf8')) as { version: string }
  const baseVersion = wsManifest.version
  const suffix = `${source.slice(0, 8)}${dirty ? '-dirty' : ''}`
  const version = release ? baseVersion : `${baseVersion}${baseVersion.includes('-') ? '.' : '-'}g${suffix}`

  await rm(packageRoot, { force: true, recursive: true })
  await mkdir(packageRoot, { recursive: true })

  const files = new Map<string, string | Uint8Array>()
  for (const file of allOutputFiles) {
    files.set(relative(packageRoot, file.path).replaceAll('\\', '/'), file.contents)
  }
  for (const [relPath, content] of declaration.files) {
    files.set(relPath, content)
  }
  for (const [name, relSource] of Object.entries(spec.entries)) {
    if (spec.innerEntries?.includes(name)) continue
    const typeTarget = relSource.replace(/\.ts$/u, '.js')
    files.set(`dist/${name}.d.ts`, `export * from '${'../'.repeat(name.split('/').length)}types/${typeTarget}';\n`)
  }
  for (const asset of assetEntries) {
    files.set(asset.dest, await readFile(join(REPO_ROOT, asset.src)))
  }

  let notices = await bundledNpmNotices(REPO_ROOT, runtimeInputs)
  if (spec.extraNotices) {
    notices += await spec.extraNotices(REPO_ROOT)
  }
  files.set('THIRD_PARTY_NOTICES.txt', notices)
  files.set('LICENSE', await readFile(join(REPO_ROOT, 'LICENSE')))
  files.set('README.md', await readFile(join(REPO_ROOT, spec.readmePath)))

  const exportsMap = {
    ...Object.fromEntries(Object.keys(spec.entries).filter(name => !spec.innerEntries?.includes(name)).map(name => [
      name === 'index' ? '.' : `./${name.replace(/\/index$/u, '')}`,
      { types: `./dist/${name}.d.ts`, import: `./dist/${name}.mjs` },
    ])),
    ...(spec.extraExports ?? {}),
  }

  const pkgJson = {
    name: spec.name,
    version,
    license: 'MIT',
    type: 'module',
    description: spec.description,
    repository: {
      type: 'git',
      url: 'git+https://github.com/werg/chronolog.git',
      directory: spec.repositoryDirectory,
    },
    keywords: spec.keywords ?? ['chronolog', 'local-first', 'deterministic', 'merkle-dag'],
    publishConfig: { access: 'public' },
    ...(spec.bin ? { bin: spec.bin } : {}),
    exports: exportsMap,
    files: [
      'LICENSE',
      'THIRD_PARTY_NOTICES.txt',
      'README.md',
      ...new Set(['dist', 'types', ...assetEntries.map(a => a.dest.split('/')[0]!)]),
      'provenance.json',
    ],
    dependencies: spec.dependencies ?? {},
    ...(spec.peerDependencies ? { peerDependencies: spec.peerDependencies } : {}),
    ...(spec.peerDependenciesMeta ? { peerDependenciesMeta: spec.peerDependenciesMeta } : {}),
    engines: { node: '>=24.5' },
  }
  files.set('package.json', `${JSON.stringify(pkgJson, null, 2)}\n`)

  for (const [relPath, content] of files) {
    const dest = join(packageRoot, relPath)
    await mkdir(dirname(dest), { recursive: true })
    await writeFile(dest, content)
  }

  assert.equal(git(['rev-parse', 'HEAD']).trim(), source, `${spec.name}: source commit changed during packaging`)
  const sha256 = Object.fromEntries([...files].map(([relPath, content]) => [relPath, sha256Hex(content)]))
  await writeFile(
    join(packageRoot, 'provenance.json'),
    `${JSON.stringify({
      format: 'chronolog-standalone-package/v1',
      package: spec.name,
      repository: 'werg/chronolog',
      source,
      sourceTree,
      dirty,
      inputs,
      runtimeInputs,
      sha256,
    }, null, 2)}\n`,
  )

  const packedList = JSON.parse(execNpmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', output], {
    cwd: packageRoot,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })) as readonly { readonly filename: string }[]
  const packed = packedList[0]
  assert(packed, `${spec.name}: npm pack returned no archive metadata`)
  const artifact = join(output, `${spec.slug}-${suffix}.tgz`)
  await rename(join(output, packed.filename), artifact)

  if (cliOptions.smoke !== false && typeof spec.smokeTest === 'function') {
    await runConsumerSmokeTest(artifact, spec)
  }

  return {
    name: spec.name,
    slug: spec.slug,
    artifact,
    version,
    source,
    sourceTree,
    dirty,
    sha256: sha256Hex(await readFile(artifact)),
  }
}

async function runConsumerSmokeTest(tarball: string, spec: StandalonePackageSpec): Promise<void> {
  const dir = ownedTempDir(`chronolog-smoke-${spec.slug}-`)
  try {
    await writeFile(join(dir, 'package.json'), JSON.stringify({ name: `smoke-${spec.slug}`, private: true, type: 'module' }))
    execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline', '--legacy-peer-deps', tarball], {
      cwd: dir,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    await spec.smokeTest?.(dir, tarball)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

function emitSelfContainedDeclarations(
  entryPoints: readonly string[],
  packageRoot: string,
  allowedExternalTypes: readonly string[],
): { readonly files: Map<string, string>; readonly inputs: string[] } {
  const configuration = ts.readConfigFile(join(REPO_ROOT, 'tsconfig.base.json'), p => ts.sys.readFile(p))
  if (configuration.error) throw new Error(ts.flattenDiagnosticMessageText(configuration.error.messageText, '\n'))
  const parsed = ts.parseJsonConfigFileContent(configuration.config, ts.sys, REPO_ROOT)
  const out = join(packageRoot, 'types')
  const options: ts.CompilerOptions = {
    ...parsed.options,
    rootDir: REPO_ROOT,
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
      getCurrentDirectory: () => REPO_ROOT,
      getCanonicalFileName: name => name,
      getNewLine: () => '\n',
    }))
  }
  const allowedTypeSet = new Set(allowedExternalTypes)
  const files = new Map<string, string>()
  const inputs = new Set<string>()
  const write: ts.WriteFileCallback = (path, content, _bom, _error, sourceFiles) => {
    if (!path.endsWith('.d.ts')) return
    for (const file of sourceFiles ?? []) {
      inputs.add(relative(REPO_ROOT, file.fileName).replaceAll('\\', '/'))
    }
    const rewritten = content.replace(/(['"])(@chronolog\/[^'"]+|chronolog-db)\1/gu, (match, quote: string, name: string) => {
      if (allowedTypeSet.has(name)) return match
      const sourcePath = parsed.options.paths?.[name]?.[0]
      assert(sourcePath, `Missing declaration alias for "${name}"`)
      const destination = join(out, sourcePath.replace(/\.ts$/u, '.js'))
      let local = relative(dirname(path), destination).replaceAll('\\', '/')
      if (!local.startsWith('.')) local = `./${local}`
      return `${quote}${local}${quote}`
    })
    files.set(relative(packageRoot, path).replaceAll('\\', '/'), rewritten)
  }
  // An imported JSON file has no declarations, and TypeScript calls that a failure of the whole
  const results = compiler.getSourceFiles().filter(file => !file.isDeclarationFile && !file.fileName.endsWith('.json')).map(file => compiler.emit(file, write))
  const failures = results.flatMap(result => result.diagnostics)
  if (failures.length || results.some(result => result.emitSkipped)) {
    throw new Error(ts.formatDiagnosticsWithColorAndContext(failures, {
      getCurrentDirectory: () => REPO_ROOT,
      getCanonicalFileName: name => name,
      getNewLine: () => '\n',
    }) || 'Declaration emit failed')
  }
  // What an allowed import brought along is that package's own
  const foreign: string[] = [], reached = new Set<string>(), reach = (file: string): void => {
    const content = files.get(file)
    if (content === undefined || reached.has(file)) return
    reached.add(file)
    const imports = ts.preProcessFile(content, true).importedFiles.map(value => value.fileName)
    foreign.push(...imports.filter(name => !name.startsWith('.') && !allowedTypeSet.has(name)).map(name => `${file} -> ${name}`))
    for (const fileName of imports) if (fileName.startsWith('.')) reach(join(dirname(file), fileName).replaceAll('\\', '/').replace(/\.jsx?$/u, '.d.ts'))
  }
  for (const entry of entryPoints) reach(join('types', relative(REPO_ROOT, entry)).replaceAll('\\', '/').replace(/\.tsx?$/u, '.d.ts'))
  assert(!foreign.length, `Declarations must be self-contained:\n${foreign.join('\n')}`)
  return { files: new Map([...files].filter(([file]) => reached.has(file))), inputs: [...inputs] }
}
