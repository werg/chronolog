import { realpathSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import type * as EsbuildWasm from 'esbuild-wasm'
import type { Plugin } from 'esbuild-wasm'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  computeCasHash,
  decodeTreeNode,
  normalizePosixPath,
  parseCasRef,
  putPackageDag,
  readBlobDag,
  type CasPartition,
  type ChronologBuiltinName,
  type ChronologDerivationNode,
  type ContentAddressedStore,
} from '@chronolog/records'
import type { DerivationRunner } from '@chronolog/materializer'
import { detectRequiredBuiltins } from './linter.js'

/**
 * The pinned packer build: `esbuild-wasm` at an exact version, identified by the SHA-256 of its
 * WebAssembly binary and JS glue. A build is a pure function of
 *   - `src`: a `chronolog-tree/v1` of every file the bundler reads, by normalized relative path
 *     (workspace files relative to the pack root; npm files by their path under `node_modules/`);
 *   - `lock`: the resolution lock (`chronolog-pack-lock/v1`): the entry and, for every import
 *     the bundler saw, the file it resolved to, or `null` for an external;
 *   - `dep:<name>`: the package's Chronolog dependencies (pinned refs, kept external);
 *   - `params`: name, version, builtins and every bundler option.
 * The build runs over a virtual file system that serves only those inputs, so it reads no host
 * path, environment or clock, and every machine derives byte-identical output.
 */
export const ESBUILD_WASM_VERSION = '0.28.2'
const PINNED_FILES: Readonly<Record<string, string>> = Object.freeze({
  'esbuild.wasm': 'b1831a5c0f6cf688034fb94d0419812f165ea316a3380d3fc00a151e562d2eaf',
  'lib/main.js': '81bf0c392dff41ea8e43c113731c1ebfa31b020d310407e8e3f0c0b65cc2d408',
  'wasm_exec.js': '0c949f4996f9a89698e4b5c586de32249c3b69b7baadb64d220073cc04acba14',
  'wasm_exec_node.js': '86b8ce546ecaa462544f3736adc4c19264eedd257c2ec427c9abc6debc1ee184',
})
/** The builder descriptor: the drv `fn` of every packer build. */
export const ESBUILD_BUILDER_DESCRIPTOR = utf8(canonicalJson({
  format: 'chronolog-builder/v1',
  tool: 'esbuild-wasm',
  version: ESBUILD_WASM_VERSION,
  files: PINNED_FILES as unknown as JsonValue,
  protocol: 'chronolog-pack/v1',
}))
export const ESBUILD_BUILDER_REF = casRef(computeCasHash(ESBUILD_BUILDER_DESCRIPTOR, []))

export const PACK_LOCK_FORMAT = 'chronolog-pack-lock/v1'
export interface PackBuildLock {
  readonly format: typeof PACK_LOCK_FORMAT
  /** Virtual path of the entry file. */
  readonly entry: string
  /** `importer\0specifier` -> resolved virtual path, or null for an external import. */
  readonly resolutions: Readonly<Record<string, string | null>>
}

/** Every bundler option, recorded verbatim as the derivation's params. */
export interface PackBuildParams {
  readonly alias: string
  readonly name: string
  readonly version: string
  readonly bundle: boolean
  /** Explicit builtins; null means detected from the output. */
  readonly builtins: readonly ChronologBuiltinName[] | null
  readonly target: 'es2022'
  readonly format: 'esm'
  readonly platform: 'neutral'
  readonly minifySyntax: boolean
  readonly treeShaking: boolean
  readonly define: Readonly<Record<string, string>>
}

type Esbuild = typeof EsbuildWasm
let loaded: Promise<Esbuild> | null = null

/** The installed esbuild-wasm, after checking every pinned file's hash. */
export function loadPinnedEsbuild(): Promise<Esbuild> {
  if (loaded === null) {
    const attempt = (async () => {
      const require = createRequire(import.meta.url)
      const root = dirname(require.resolve('esbuild-wasm/package.json'))
      for (const [file, expected] of Object.entries(PINNED_FILES)) {
        const actual = bytesToHex(sha256Sync(new Uint8Array(await readFile(join(root, file)))))
        if (actual !== expected) throw new Error(`PACK_BUILDER_MISMATCH:${file}`)
      }
      const esbuild = require('esbuild-wasm') as Esbuild
      if (esbuild.version !== ESBUILD_WASM_VERSION) throw new Error(`PACK_BUILDER_MISMATCH:version:${esbuild.version}`)
      return esbuild
    })()
    loaded = attempt
    attempt.catch(() => {
      if (loaded === attempt) loaded = null
    })
  }
  return loaded
}

const loaderOf = (path: string): 'ts' | 'tsx' | 'js' | 'jsx' | 'json' =>
  path.endsWith('.tsx') ? 'tsx' : path.endsWith('.ts') || path.endsWith('.mts') || path.endsWith('.cts') ? 'ts'
    : path.endsWith('.jsx') ? 'jsx' : path.endsWith('.json') ? 'json' : 'js'

const resolutionKey = (importer: string, specifier: string): string => `${importer}\0${specifier}`

function externalMatch(patterns: readonly string[], specifier: string): boolean {
  return patterns.some(p => p.endsWith('*') ? specifier.startsWith(p.slice(0, -1)) : specifier === p)
}

function commonOptions(params: PackBuildParams) {
  return {
    write: false as const,
    platform: params.platform,
    format: params.format,
    target: params.target,
    treeShaking: params.treeShaking,
    minifySyntax: params.minifySyntax,
    sourcemap: false as const,
    legalComments: 'none' as const,
    charset: 'utf8' as const,
    define: { ...params.define },
    absWorkingDir: resolve('/'),
  }
}

/**
 * The pinned build itself: bundle (or transpile file by file) from the virtual inputs only.
 * Returns the compiled files and the package `exports` map.
 */
export async function runPinnedBuild(
  files: ReadonlyMap<string, string>, lock: PackBuildLock, params: PackBuildParams,
): Promise<{ readonly compiledFiles: Record<string, string>; readonly exportsMap: Record<string, string> }> {
  const esbuild = await loadPinnedEsbuild()
  if (!params.bundle) {
    const compiledFiles: Record<string, string> = {}
    let main: string | undefined
    for (const path of [...files.keys()].sort()) {
      const out = path.replace(/\.(?:tsx?|mts|cts|jsx)$/u, '.js')
      const res = await esbuild.transform(files.get(path)!, { loader: loaderOf(path), sourcefile: path, format: params.format, target: params.target, charset: 'utf8', legalComments: 'none' })
      compiledFiles[out] = res.code
      if (main === undefined || out === 'index.js') main = out
    }
    return { compiledFiles, exportsMap: main === undefined ? {} : { '.': main } }
  }
  const plugin: Plugin = {
    name: 'chronolog-pinned-vfs',
    setup(build) {
      build.onResolve({ filter: /.*/ }, args => {
        if (args.kind === 'entry-point') return { path: lock.entry, namespace: 'vfs' }
        const key = resolutionKey(args.importer, args.path)
        if (!Object.hasOwn(lock.resolutions, key)) return { errors: [{ text: `PACK_RESOLUTION_MISSING:${args.importer}:${args.path}` }] }
        const target = lock.resolutions[key]!
        return target === null ? { path: args.path, external: true } : { path: target, namespace: 'vfs' }
      })
      build.onLoad({ filter: /.*/, namespace: 'vfs' }, args => {
        const contents = files.get(args.path)
        if (contents === undefined) return { errors: [{ text: `PACK_INPUT_MISSING:${args.path}` }] }
        return { contents, loader: loaderOf(args.path) }
      })
    },
  }
  const res = await esbuild.build({ ...commonOptions(params), entryPoints: ['entry'], bundle: true, plugins: [plugin] })
  return { compiledFiles: { 'index.js': res.outputFiles[0]!.text }, exportsMap: { '.': 'index.js' } }
}

/** Build the package node from the build result (also what a verifier recomputes). */
export async function putPinnedPackage(
  cas: ContentAddressedStore, built: Awaited<ReturnType<typeof runPinnedBuild>>, params: PackBuildParams,
  dependencies: Readonly<Record<string, string>>, partition: CasPartition,
) {
  return putPackageDag(cas, {
    name: params.name,
    version: params.version,
    runtime: 'esm-quickjs',
    files: built.compiledFiles,
    exports: built.exportsMap,
    ...(Object.keys(dependencies).length === 0 ? {} : { dependencies }),
    builtins: params.builtins ?? detectRequiredBuiltins(Object.values(built.compiledFiles)),
  }, partition)
}

/**
 * Phase one (not part of the derivation): record what the bundler reads and how it resolves,
 * using the host file system. The result is the derivation's `src` files and `lock`.
 */
export async function collectBuildInputs(options: {
  readonly cwd: string
  readonly external: readonly string[]
  readonly params: PackBuildParams
  /** In-memory files (relative POSIX path -> source) and the entry among them. */
  readonly virtualFiles?: ReadonlyMap<string, string>
  readonly entryPath: string
  readonly mainFields?: readonly string[]
  readonly conditions?: readonly string[]
}): Promise<{ readonly files: Map<string, string>; readonly lock: PackBuildLock }> {
  const esbuild = await loadPinnedEsbuild()
  const canonical = (p: string): string => {
    const abs = resolve(p)
    try { return realpathSync(abs) } catch { return abs }
  }
  const cwd = canonical(options.cwd)
  const files = new Map<string, string>()
  const resolutions: Record<string, string | null> = {}
  const virtual = options.virtualFiles ?? new Map<string, string>()
  const toVirtual = (abs: string): string => {
    const normalized = canonical(abs)
    const rel = relative(cwd, normalized)
    if (!rel.startsWith('..') && !isAbsolute(rel)) return normalizePosixPath(rel.split(sep).join('/'))
    const at = normalized.split(sep).join('/').indexOf('/node_modules/')
    if (at >= 0) return normalizePosixPath(normalized.split(sep).join('/').slice(at + 1))
    throw new Error(`PACK_INPUT_OUTSIDE_ROOT:${abs}`)
  }
  const fromVirtual = new Map<string, string>()
  const entry = virtual.size > 0 ? normalizePosixPath(options.entryPath) : toVirtual(isAbsolute(options.entryPath) ? options.entryPath : resolve(cwd, options.entryPath))
  if (virtual.size === 0) fromVirtual.set(entry, isAbsolute(options.entryPath) ? options.entryPath : resolve(cwd, options.entryPath))
  const plugin: Plugin = {
    name: 'chronolog-pack-collect',
    setup(build) {
      build.onResolve({ filter: /.*/ }, async args => {
        // Our own build.resolve() call below: let esbuild's resolver answer it.
        if ((args.pluginData as { collect?: boolean } | undefined)?.collect === true) return undefined
        if (args.kind === 'entry-point') return { path: entry, namespace: 'vfs' }
        const key = resolutionKey(args.importer, args.path)
        if (externalMatch(options.external, args.path)) {
          resolutions[key] = null
          return { path: args.path, external: true }
        }
        if (virtual.has(args.importer) && /^\.\.?\//u.test(args.path)) {
          const base = dirname(args.importer)
          const joined = (base === '.' ? args.path : `${base}/${args.path}`).replace(/^\.\//u, '')
          for (const cand of [joined, `${joined}.ts`, `${joined}.tsx`, `${joined}.js`, `${joined}.mjs`, `${joined}/index.ts`, `${joined}/index.js`]) {
            let norm: string
            try { norm = normalizePosixPath(cand) } catch { continue }
            if (virtual.has(norm)) { resolutions[key] = norm; return { path: norm, namespace: 'vfs' } }
          }
        }
        const importerAbs = fromVirtual.get(args.importer)
        const resolveDir = importerAbs === undefined ? cwd : dirname(importerAbs)
        const found = await build.resolve(args.path, { kind: args.kind, resolveDir, namespace: 'file', pluginData: { collect: true } })
        if (found.errors.length > 0) return { errors: found.errors }
        if (found.external) { resolutions[key] = null; return { path: args.path, external: true } }
        const target = toVirtual(found.path)
        fromVirtual.set(target, found.path)
        resolutions[key] = target
        return { path: target, namespace: 'vfs' }
      })
      build.onLoad({ filter: /.*/, namespace: 'vfs' }, async args => {
        const contents = virtual.get(args.path) ?? await readFile(fromVirtual.get(args.path)!, 'utf8')
        files.set(args.path, contents)
        return { contents, loader: loaderOf(args.path) }
      })
    },
  }
  await esbuild.build({
    ...commonOptions(options.params), entryPoints: ['entry'], bundle: true, plugins: [plugin],
    mainFields: [...(options.mainFields ?? ['module', 'main'])], conditions: [...(options.conditions ?? ['import', 'default'])],
  })
  const sorted = Object.fromEntries(Object.entries(resolutions).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
  return { files, lock: { format: PACK_LOCK_FORMAT, entry, resolutions: sorted } }
}

/**
 * The verifier side: a derivation runner for `fn = ESBUILD_BUILDER_REF` (register it as
 * `evaluateDerivation({ runners: { 'wasi-cas-v1': { [ESBUILD_BUILDER_REF]: runner } } })`). It re-runs the
 * pinned build from the CAS inputs alone and returns the package ref.
 */
export function createPinnedBuildRunner(): DerivationRunner {
  return async (drv: ChronologDerivationNode, inputs: Readonly<Record<string, string>>, cas: ContentAddressedStore, partition: CasPartition): Promise<string> => {
    if (drv.fn !== ESBUILD_BUILDER_REF) throw new Error(`PACK_BUILDER_UNSUPPORTED:${drv.fn}`)
    const read = async (ref: string): Promise<Uint8Array> => {
      const bytes = await readBlobDag(cas, parseCasRef(ref), partition === 'private' ? 'any' : partition)
      if (bytes === null) throw new Error(`PACK_INPUT_MISSING:${ref}`)
      return bytes
    }
    const srcRef = inputs.src, lockRef = inputs.lock
    if (srcRef === undefined || lockRef === undefined) throw new Error('PACK_DERIVATION_INPUTS_INVALID')
    const treeNode = await cas.get(parseCasRef(srcRef), partition === 'private' ? 'any' : partition)
    if (treeNode === null) throw new Error(`PACK_INPUT_MISSING:${srcRef}`)
    const decoder = new TextDecoder('utf-8', { fatal: true })
    const files = new Map<string, string>()
    for (const [path, ref] of Object.entries(decodeTreeNode(treeNode.bytes).entries)) files.set(path, decoder.decode(await read(ref)))
    const lock = JSON.parse(decoder.decode(await read(lockRef))) as PackBuildLock
    if (lock.format !== PACK_LOCK_FORMAT) throw new Error('PACK_LOCK_INVALID')
    const params = drv.params as unknown as PackBuildParams
    const dependencies = Object.fromEntries(Object.entries(inputs).filter(([name]) => name.startsWith('dep:')).map(([name, ref]) => [name.slice(4), ref]))
    const built = await runPinnedBuild(files, lock, params)
    return (await putPinnedPackage(cas, built, params, dependencies, partition)).ref
  }
}
