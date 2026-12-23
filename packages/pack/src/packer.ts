import { readFile } from 'node:fs/promises'
import { isAbsolute, resolve } from 'node:path'
import { assertKnownOptions, optionKeys, utf8, compareEntryKeys, setOwn } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  ContentAddressedStore,
  MemoryBytesStore,
  normalizePosixPath,
  putBlobDag,
  putDerivationNode,
  putTreeDag,
  type CasPartition,
  type ChronologBuiltinName,
  type ChronologPackageNode,
  type VerifyResultNode,
} from '@chronolog/records'
import type { verifyReducerPackage } from '@chronolog/materializer'
import { lintDeterminism, type DeterminismDiagnostic } from './linter.js'
import { createLockfile, type ChronologLockEntry, type ChronologLockfile } from './lockfile.js'
import { parseCanonicalTarball } from './tarball.js'
import {
  collectBuildInputs, ESBUILD_BUILDER_DESCRIPTOR, ESBUILD_BUILDER_REF, PACK_LOCK_FORMAT, putPinnedPackage, runPinnedBuild,
  type PackBuildLock, type PackBuildParams,
} from './pinned-build.js'

export interface PackedCasNode {
  readonly hash: string
  readonly partition: CasPartition
  readonly bytes: Uint8Array
}

export interface PackEntryInput {
  /** Absolute or cwd-relative path to an entry .ts/.js file on disk. */
  readonly path?: string
  /** In-memory entry source (when packing virtual TS/JS reducers without temp files). */
  readonly source?: string
  /** Optional multi-file virtual files map (relative POSIX path -> TS/JS source). */
  readonly files?: Readonly<Record<string, string>>
  readonly name?: string
  readonly version?: string
  /** Bundle into 1 clean tree-shaken ESM file per package export (default: true). */
  readonly bundle?: boolean
  /** Explicit package-scoped dependencies (bare specifier -> cas:sha256-...). */
  readonly dependencies?: Readonly<Record<string, string>>
  /** Explicit capability allowlist (defaults to auto-detected minimal chronolog:* imports). */
  readonly builtins?: readonly ChronologBuiltinName[]
  /** Optional custom property-suite `chronolog-pkg/v1` ref to run under `chronolog-prop-qjs`. */
  readonly verifySuiteRef?: string
  /** Export name to verify when `verify` is enabled (defaults to `'default'`). */
  readonly verifyExportName?: string
  readonly partition?: CasPartition
}

export interface PackVerifyOptions {
  readonly seeds?: readonly number[]
  readonly runsPerSeed?: number
  readonly maxSteps?: number
  readonly maxFuel?: number
  /** Throw `PACK_VERIFY_REFUTED` if deterministic property checks refute a reducer (default: true). */
  readonly failOnRefuted?: boolean
}

export interface PackReducersOptions {
  readonly entries: Readonly<Record<string, string | PackEntryInput>>
  readonly cwd?: string
  readonly cas?: ContentAddressedStore
  /** Determinism lint policy: 'error' (default), 'warn', or 'off'. */
  readonly lint?: 'error' | 'warn' | 'off'
  /** Record chronolog-drv/v2 provenance (lockfile drvRef) & canonical source trees (default: true). */
  readonly includeDerivation?: boolean
  /**
   * Run Tier 0 deterministic `quickjs-inline` reducer verification (`chronolog-prop-qjs`)
   * and record unsigned `verifyDrvRef` + `verifyResultRef` in the bundle and lockfile.
   */
  readonly verify?: boolean | PackVerifyOptions
  /** Additional bare specifiers to keep external (always keeps chronolog:* and chronolog/* external). */
  readonly external?: readonly string[]
}

export interface PackedEntryResult {
  readonly alias: string
  readonly pkgHash: string
  readonly pkgRef: string
  readonly drvHash?: string
  readonly drvRef?: string
  readonly verifyDrvRef?: string
  readonly verifyResultRef?: string
  readonly verifyResult?: VerifyResultNode
  readonly manifest: ChronologPackageNode
  readonly diagnostics: readonly DeterminismDiagnostic[]
}

export interface PackedBundleResult {
  readonly imports: Readonly<Record<string, string>>
  readonly casNodes: readonly PackedCasNode[]
  readonly entries: Readonly<Record<string, PackedEntryResult>>
  readonly lockfile: ChronologLockfile
  readonly diagnostics: readonly DeterminismDiagnostic[]
}

const STANDARD_EXTERNALS = [
  'chronolog:crypto',
  'chronolog:cas',
  'chronolog:sqlite',
  'chronolog:wasm',
  'chronolog/*',
  'node:*',
]

const BUILD_DEFINE: Readonly<Record<string, string>> = Object.freeze({ 'process.env.NODE_ENV': '"production"' })

function buildParams(alias: string, entry: PackEntryInput): PackBuildParams {
  return {
    alias, name: entry.name ?? alias, version: entry.version ?? '0.0.0', bundle: entry.bundle !== false,
    builtins: entry.builtins === undefined ? null : [...entry.builtins],
    target: 'es2022', format: 'esm', platform: 'neutral', minifySyntax: true, treeShaking: true, define: BUILD_DEFINE,
  }
}

/** The derivation inputs of one entry: every file the build reads, and the resolution lock. */
async function gatherInputs(
  entry: PackEntryInput, cwd: string, external: readonly string[], params: PackBuildParams,
): Promise<{ readonly files: Map<string, string>; readonly lock: PackBuildLock }> {
  const virtual = new Map<string, string>()
  for (const [rawPath, src] of Object.entries(entry.files ?? {}).sort(compareEntryKeys)) virtual.set(normalizePosixPath(rawPath), src)
  let entryName = entry.path !== undefined ? normalizePosixPath(entry.path) : 'index.ts'
  if (entry.source !== undefined) virtual.set(entryName, entry.source)
  if (!params.bundle) {
    if (virtual.size === 0) {
      if (entry.path === undefined) throw new Error('PACK_ENTRY_PATH_OR_SOURCE_REQUIRED')
      virtual.set(entryName, await readFile(isAbsolute(entry.path) ? entry.path : resolve(cwd, entry.path), 'utf8'))
    }
    return { files: virtual, lock: { format: PACK_LOCK_FORMAT, entry: entryName, resolutions: {} } }
  }
  if (virtual.size > 0) {
    if (!virtual.has(entryName)) entryName = virtual.keys().next().value!
    return collectBuildInputs({ cwd, external, params, virtualFiles: virtual, entryPath: entryName })
  }
  if (entry.path === undefined) throw new Error('PACK_ENTRY_PATH_OR_SOURCE_REQUIRED')
  return collectBuildInputs({ cwd, external, params, entryPath: entry.path })
}

/**
 * Deterministically compile, lint, and pack TypeScript/JS reducers (including real npm dependencies)
 * into capability-attenuated `chronolog-pkg/v1` + `chronolog-drv/v2` CAS Merkle-DAGs and a lockfile.
 */
const PACK_REDUCERS_OPTIONS = optionKeys<PackReducersOptions>()(['entries', 'cwd', 'cas', 'lint', 'includeDerivation', 'verify', 'external'])
const PACK_ENTRY_OPTIONS = optionKeys<PackEntryInput>()([
  'path', 'source', 'files', 'name', 'version', 'bundle', 'dependencies', 'builtins', 'verifySuiteRef', 'verifyExportName', 'partition',
])
const PACK_VERIFY_OPTIONS = optionKeys<PackVerifyOptions>()(['seeds', 'runsPerSeed', 'maxSteps', 'maxFuel', 'failOnRefuted'])

/** Refuse `packReducers` options with a key they do not know (`OPTION_UNKNOWN:<key>`): the bag, each entry and `verify`. */
function assertPackReducersOptions(options: PackReducersOptions): void {
  assertKnownOptions(options, PACK_REDUCERS_OPTIONS, 'packReducers')
  for (const [alias, entry] of Object.entries(options.entries ?? {})) assertKnownOptions(entry, PACK_ENTRY_OPTIONS, `packReducers entry ${alias}`)
  assertKnownOptions(options.verify, PACK_VERIFY_OPTIONS, 'packReducers verify')
}

export async function packReducers(options: PackReducersOptions): Promise<PackedBundleResult> {
  assertPackReducersOptions(options)
  const cwd = options.cwd ?? process.cwd()
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  const lintMode = options.lint ?? 'error'
  const includeDerivation = options.includeDerivation ?? true
  const extraExternal = options.external ?? []

  const imports: Record<string, string> = {}
  const entriesOut: Record<string, PackedEntryResult> = {}
  const lockEntries: Record<string, ChronologLockEntry> = {}
  const allDiagnostics: DeterminismDiagnostic[] = []
  const collectedNodes = new Map<string, PackedCasNode>()

  for (const [alias, rawEntry] of Object.entries(options.entries).sort(compareEntryKeys)) {
    const entry: PackEntryInput = typeof rawEntry === 'string' ? { path: rawEntry } : rawEntry
    const partition: CasPartition = entry.partition ?? 'public'
    const params = buildParams(alias, entry)
    const external = [...STANDARD_EXTERNALS, ...Object.keys(entry.dependencies ?? {}), ...extraExternal]
    const { files, lock } = await gatherInputs(entry, cwd, external, params)
    // The package is the pinned build's output, so it is exactly what any verifier re-derives.
    const built = await runPinnedBuild(files, lock, params)
    const compiledFiles = built.compiledFiles

    const entryDiagnostics: DeterminismDiagnostic[] = []
    if (lintMode !== 'off') {
      for (const [file, code] of Object.entries(compiledFiles)) {
        entryDiagnostics.push(...lintDeterminism(code, `${alias}:${file}`))
      }
      allDiagnostics.push(...entryDiagnostics)
      if (lintMode === 'error' && entryDiagnostics.length > 0) {
        const first = entryDiagnostics[0]!
        throw new Error(`DETERMINISM_LINT_FAILED: ${first.file}:${first.line}:${first.column} [${first.code}] ${first.message} (${first.suggestion})`)
      }
    }

    let drvHash: string | undefined
    let drvRef: string | undefined
    if (includeDerivation) {
      const srcTree = await putTreeDag(cas, Object.fromEntries(files), partition)
      const lockBlob = await putBlobDag(cas, utf8(canonicalJson(lock as unknown as JsonValue)), partition)
      await cas.put(ESBUILD_BUILDER_DESCRIPTOR, [], partition)
      const drv = await putDerivationNode(cas, {
        format: 'chronolog-drv/v2',
        profile: 'wasi-cas-v1',
        fn: ESBUILD_BUILDER_REF,
        inputs: [
          { name: 'src', ref: srcTree.ref },
          { name: 'lock', ref: casRef(lockBlob.hash) },
          ...Object.entries(entry.dependencies ?? {}).map(([name, ref]) => ({ name: `dep:${name}`, ref })),
        ],
        params: params as unknown as Record<string, unknown>,
        limits: { maxMemoryBytes: 256 * 1024 * 1024, maxFuel: 1 },
        verifiable: true,
      }, partition)
      drvHash = drv.hash
      drvRef = drv.ref
    }

    const pkg = await putPinnedPackage(cas, built, params, entry.dependencies ?? {}, partition)

    let verifyDrvRef: string | undefined
    let verifyResultRef: string | undefined
    let verifyResult: VerifyResultNode | undefined
    // Tier 0 automatic verification: when `verify` is omitted (not explicitly `false`),
    // automatically verify any entry that defines a reducer (`reduce(` or `reduce:`).
    const looksLikeReducer = Object.values(compiledFiles).some(code => /\breduce\s*\(|\breduce\s*:|\bdefineReducer\s*\(/u.test(code))
    // Default-on Tier 0 verification for reducer modules (unless explicitly disabled with `verify: false`).
    // Skips auto-verify for SQLite-backed reducers when `verify` is omitted (no SQLite driver in pure prop-qjs)
    // or when `@chronolog/peer-session/kernel` is not installed in standalone pack-only mode.
    const usesSqlite = pkg.manifest.builtins.includes('chronolog:sqlite')
    const shouldVerify = options.verify === false
      ? false
      : (options.verify !== undefined || (looksLikeReducer && !usesSqlite))
    if (shouldVerify) {
      let verifyReducerPackageFn: typeof verifyReducerPackage | null = null
      try {
        const kernelMod = await import('@chronolog/peer-session/kernel')
        verifyReducerPackageFn = kernelMod.verifyReducerPackage
      } catch (err) {
        if (options.verify !== undefined) {
          throw new Error(`PACK_VERIFY_REQUIRES_PEER_SESSION_KERNEL:${err instanceof Error ? err.message : String(err)}`, { cause: err })
        }
      }
      if (verifyReducerPackageFn !== null) {
        const vOpts = options.verify !== undefined && typeof options.verify === 'object' ? options.verify : {}
        const verified = await verifyReducerPackageFn({
          cas,
          targetRef: pkg.ref,
          ...(entry.verifySuiteRef === undefined ? {} : { suiteRef: entry.verifySuiteRef }),
          exportName: entry.verifyExportName ?? 'default',
          ...(vOpts.seeds === undefined ? {} : { seeds: vOpts.seeds }),
          ...(vOpts.runsPerSeed === undefined ? {} : { runsPerSeed: vOpts.runsPerSeed }),
          ...(vOpts.maxSteps === undefined ? {} : { maxSteps: vOpts.maxSteps }),
          ...(vOpts.maxFuel === undefined ? {} : { maxFuel: vOpts.maxFuel }),
          partition,
        })
        verifyDrvRef = verified.drvRef
        verifyResultRef = verified.outputRef
        verifyResult = verified.result
        if (vOpts.failOnRefuted !== false && options.verify !== undefined && verified.result.verdict === 'refuted') {
          throw new Error(`PACK_VERIFY_REFUTED:${alias}:${verified.result.reason ?? 'failed'}`)
        }
        const vSub = await cas.collectSubgraph([verified.drvHash, verified.outputHash], { allowedPartition: partition, maxNodes: 4096, maxBytes: 32 * 1024 * 1024 })
        for (const node of vSub) {
          collectedNodes.set(`${node.partition}:${node.hash}`, node)
        }
      }
    }

    setOwn(imports, alias, pkg.ref)
    setOwn(entriesOut, alias, {
      alias,
      pkgHash: pkg.hash,
      pkgRef: pkg.ref,
      ...(drvHash === undefined ? {} : { drvHash }),
      ...(drvRef === undefined ? {} : { drvRef }),
      ...(verifyDrvRef === undefined ? {} : { verifyDrvRef }),
      ...(verifyResultRef === undefined ? {} : { verifyResultRef }),
      ...(verifyResult === undefined ? {} : { verifyResult }),
      manifest: pkg.manifest,
      diagnostics: entryDiagnostics,
    })
    setOwn(lockEntries, alias, {
      pkgRef: pkg.ref,
      ...(drvRef === undefined ? {} : { drvRef }),
      ...(verifyDrvRef === undefined ? {} : { verifyDrvRef }),
      ...(verifyResultRef === undefined ? {} : { verifyResultRef }),
      runtime: pkg.manifest.runtime,
      builtins: pkg.manifest.builtins,
      dependencies: pkg.manifest.dependencies,
    })

    // Export the executable package subgraph (manifest + files + dependencies; never bloaty source trees!)
    const sub = await cas.collectSubgraph([pkg.hash], { allowedPartition: partition, maxNodes: 4096, maxBytes: 32 * 1024 * 1024 })
    for (const node of sub) {
      collectedNodes.set(`${node.partition}:${node.hash}`, node)
    }
  }

  return {
    imports,
    casNodes: [...collectedNodes.values()],
    entries: entriesOut,
    lockfile: createLockfile(lockEntries),
    diagnostics: allDiagnostics,
  }
}

export interface PackNpmTarballOptions {
  readonly tarball: Uint8Array
  readonly integrity?: string
  readonly entry?: string
  readonly name?: string
  readonly version?: string
  readonly cas?: ContentAddressedStore
  readonly lint?: 'error' | 'warn' | 'off'
}
const PACK_NPM_TARBALL_OPTIONS = optionKeys<PackNpmTarballOptions>()(['tarball', 'integrity', 'entry', 'name', 'version', 'cas', 'lint'])

/**
 * Ingest a canonical npm/JSR tarball into CAS (verifying optional integrity), deterministically
 * bundle its entry point into a clean tree-shaken ESM `chronolog-pkg/v1`, and record its `chronolog-drv/v2`.
 */
export async function packNpmTarball(options: PackNpmTarballOptions): Promise<PackedEntryResult & { readonly casNodes: readonly PackedCasNode[]; readonly sourceTreeRef: string }> {
  assertKnownOptions(options, PACK_NPM_TARBALL_OPTIONS, 'packNpmTarball')
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  const tarEntries = parseCanonicalTarball(options.tarball, {
    ...(options.integrity === undefined ? {} : { integrity: options.integrity }),
  })
  const dec = new TextDecoder()
  const files: Record<string, string> = {}
  for (const e of tarEntries) setOwn(files, e.path, dec.decode(e.bytes))

  let pkgJson: { name?: string; version?: string; module?: string; main?: string; exports?: unknown } = {}
  if (files['package.json'] !== undefined) {
    pkgJson = JSON.parse(files['package.json']) as typeof pkgJson
  }
  const entryFile = normalizePosixPath(
    options.entry ??
    (typeof pkgJson.module === 'string' ? pkgJson.module : undefined) ??
    (typeof pkgJson.main === 'string' ? pkgJson.main : undefined) ??
    'index.js',
  )
  const name = options.name ?? pkgJson.name ?? 'npm-pkg'
  const version = options.version ?? pkgJson.version ?? '0.0.0'
  const sourceTree = await putTreeDag(cas, files, 'public')

  const packed = await packReducers({
    cas,
    lint: options.lint ?? 'error',
    includeDerivation: true,
    entries: {
      [name]: {
        name,
        version,
        path: entryFile,
        files,
        bundle: true,
      },
    },
  })
  const result = packed.entries[name]!
  return {
    ...result,
    casNodes: packed.casNodes,
    sourceTreeRef: sourceTree.ref,
  }
}

/**
 * A pure-JS lightweight deterministic builder that executes RIGHT INSIDE QuickJS-NG
 * as a zero-authority `profile: 'quickjs-inline'` chronolog-drv/v2 derivation!
 * Strips simple TypeScript type annotations / `as Type` casts / interfaces and writes
 * the resulting ESM source straight to CAS.
 */
export const INLINE_TS_BUILDER_SOURCE = `
import { get, put } from 'chronolog:cas';

function hexToUtf8(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

function stripSimpleTs(src) {
  return src
    .replace(/^\\s*(?:export\\s+)?(?:interface|type)\\s+[A-Za-z_$][\\w$]*[^{=]*(\\{[^}]*\\}|=[^;]+;)/gm, '')
    .replace(/(\\b(?:const|let|var)\\s+[A-Za-z_$][\\w$]*)\\s*:\\s*[A-Za-z_$][\\w$<>\\[\\]|&\\s?]*(?=\\s*=)/g, '$1')
    .replace(/(\\([A-Za-z_$][\\w$]*)\\s*:\\s*[A-Za-z_$][\\w$<>\\[\\]|&\\s?]*(?=[,)])/g, '$1')
    .replace(/(,\\s*[A-Za-z_$][\\w$]*)\\s*:\\s*[A-Za-z_$][\\w$<>\\[\\]|&\\s?]*(?=[,)])/g, '$1')
    .replace(/\\)\\s*:\\s*[A-Za-z_$][\\w$<>\\[\\]|&\\s?]*\\s*\\{/g, ') {');
}

export default {
  derive(payload) {
    const srcRef = payload && payload.inputs && payload.inputs.src;
    if (typeof srcRef !== 'string') throw new Error('INLINE_TS_MISSING_SRC');
    const raw = JSON.parse(get(srcRef));
    const tsSource = hexToUtf8(raw.bytesHex);
    const jsSource = stripSimpleTs(tsSource);
    const outHash = put(jsSource, []);
    return { output: 'cas:sha256-' + outHash };
  },
};
`.trimStart()
