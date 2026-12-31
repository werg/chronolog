import { createHash } from 'node:crypto'
import { copyFileSync, mkdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { basename, extname, isAbsolute, join, resolve } from 'node:path'

export type WorkerdOmittedEmbeddedWasm = 'wasm-native' | 'tree' | 'rights' | 'mldsa65'

export interface WorkerdWasmPluginOptions {
  /** Directory where `.wasm` assets will be copied alongside the Worker bundle. */
  readonly outDir: string
  /** Optional workspace root, used as a fallback resolution base (defaults to `process.cwd()`). */
  readonly rootDir?: string
  /** Optional callback notified whenever a `.wasm` asset is copied. */
  readonly onAsset?: (fileName: string, sourcePath: string) => void
  /**
   * Embedded base64 WASM fallback modules to stub out in single-file Worker bundles.
   * Defaults to `['wasm-native']` (the ~3.8 MB native proof prover/checker modules cannot run
   * dynamically on workerd). Callers that statically install `state-tree.wasm`, `rights.wasm`,
   * or `mldsa65.wasm` can also include `'tree'`, `'rights'`, or `'mldsa65'`.
   */
  readonly omitEmbeddedWasm?: readonly WorkerdOmittedEmbeddedWasm[]
}

interface EsbuildPluginBuildLike {
  onResolve(
    options: { readonly filter: RegExp },
    callback: (args: { readonly path: string; readonly resolveDir: string }) => { readonly path: string; readonly external?: boolean; readonly namespace?: string } | undefined,
  ): void
  onLoad(
    options: { readonly filter: RegExp; readonly namespace?: string },
    callback: (args: { readonly path: string }) => { readonly contents: string; readonly loader: 'js' },
  ): void
}

function readRightsRef(importPath: string, resolveDir: string, root: string): string {
  const candidates = [
    resolve(resolveDir, importPath),
    join(resolveDir, 'rights-wasm.ts'),
    join(root, 'packages/authority/src/rights-wasm.ts'),
    join(root, 'node_modules/@chronolog/peer-session/rights-wasm.mjs'),
  ]
  for (const file of candidates) {
    try {
      const m = readFileSync(file, 'utf8').match(/RIGHTS_REF\s*=\s*['"](cas:sha256-[0-9a-f]{64})['"]/u)
      if (m?.[1]) return m[1]
    } catch { /* try next */ }
  }
  return ''
}

const EMBEDDED_WASM_STUBS: Readonly<Record<string, (rightsRef: string) => string>> = {
  'wasm-native-prover-wasm': () => 'export const WASM_NATIVE_PROVER_WASM = { size: 0, base64: "" };',
  'wasm-native-checker-wasm': () => 'export const WASM_NATIVE_CHECKER_WASM = { size: 0, base64: "" };',
  'tree-wasm': () => 'export const TREE_WASM = { size: 0, base64: "" };',
  'rights-wasm': rightsRef => `export const RIGHTS_REF = ${JSON.stringify(rightsRef)};\nexport const RIGHTS_WASM = { size: 0, base64: "" };`,
  'mldsa65-wasm': () => 'export const MLDSA65_WASM = { size: 0, base64: "" };',
}

/**
 * Locate a `.wasm` import on disk through Node package resolution (package `exports`, any
 * hoisted or pnpm-nested layout). Relative and absolute paths resolve against the importer.
 * Bare specifiers try the importing file's directory first (where nested pnpm dependencies
 * are visible), then the workspace root.
 */
function locateWasm(specifier: string, resolveDir: string, root: string): string {
  if (specifier.startsWith('.') || isAbsolute(specifier)) return resolve(resolveDir, specifier)
  let firstError: unknown
  for (const base of [resolveDir, root]) {
    try { return createRequire(join(base, 'noop.cjs')).resolve(specifier) }
    catch (error) { firstError ??= error }
  }
  throw new Error(`chronolog-workerd-wasm: cannot resolve ${specifier} from ${resolveDir} or ${root}`, { cause: firstError })
}

/**
 * Reusable esbuild plugin for bundling Chronolog applications into Cloudflare Workers (`workerd`):
 * - Copies `@chronolog/peer-session/quickjs.wasm`, `@chronolog/peer-session/sqlite-cas.wasm`,
 *   and `*.wasm` imports beside the Worker bundle as static external `./<stem>.<sha256-prefix>.wasm`
 *   imports (so Wrangler compiles them via `CompiledWasm`). Packages are located with Node
 *   resolution, never a hardcoded `node_modules` path, and output names carry a content hash so
 *   same-named files from different packages cannot collide.
 * - Stubs `node:module` / `module` (`createRequire`) cleanly for workerd compatibility.
 * - Omits dead embedded base64 WASM modules (`omitEmbeddedWasm`, defaulting to `['wasm-native']`).
 */
export function createWorkerdWasmPlugin(options: WorkerdWasmPluginOptions): {
  readonly name: string
  setup(builder: EsbuildPluginBuildLike): void
} {
  const root = resolve(options.rootDir ?? process.cwd())
  const outDir = resolve(options.outDir)
  const omit = new Set<WorkerdOmittedEmbeddedWasm>(options.omitEmbeddedWasm ?? ['wasm-native'])
  const omittedStems = new Set<string>()
  if (omit.has('wasm-native')) {
    omittedStems.add('wasm-native-prover-wasm')
    omittedStems.add('wasm-native-checker-wasm')
  }
  if (omit.has('tree')) omittedStems.add('tree-wasm')
  if (omit.has('rights')) omittedStems.add('rights-wasm')
  if (omit.has('mldsa65')) omittedStems.add('mldsa65-wasm')

  return {
    name: 'chronolog-workerd-wasm',
    setup(builder) {
      builder.onResolve(
        { filter: /\.wasm$/ },
        args => {
          const resolved = locateWasm(args.path, args.resolveDir, root)
          const bytes = readFileSync(resolved)
          const digest = createHash('sha256').update(bytes).digest('hex').slice(0, 16)
          const stem = basename(resolved, extname(resolved))
          const name = `${stem}.${digest}.wasm`
          mkdirSync(outDir, { recursive: true })
          copyFileSync(resolved, join(outDir, name))
          options.onAsset?.(name, resolved)
          return { path: `./${name}`, external: true }
        },
      )
      if (omittedStems.size > 0) {
        builder.onResolve(
          // esbuild translates JS RegExp filters to Go RE2, which does not accept the `/u` flag
          { filter: /(?:wasm-native-(?:prover|checker)-wasm|tree-wasm|rights-wasm|mldsa65-wasm)(?:-[A-Za-z0-9_]+)?\.(?:m?js|ts)$/ },
          args => {
            const match = /(wasm-native-prover-wasm|wasm-native-checker-wasm|tree-wasm|rights-wasm|mldsa65-wasm)/u.exec(args.path)
            if (!match || !omittedStems.has(match[1]!)) return undefined
            const stem = match[1]!
            const suffix = stem === 'rights-wasm' ? `:${readRightsRef(args.path, args.resolveDir, root)}` : ''
            return { path: `${stem}${suffix}`, namespace: 'chronolog-workerd-embedded-wasm-stub' }
          },
        )
        builder.onLoad({ filter: /.*/, namespace: 'chronolog-workerd-embedded-wasm-stub' }, args => {
          const sep = args.path.indexOf(':')
          const stem = sep < 0 ? args.path : args.path.slice(0, sep)
          const rightsRef = sep < 0 ? '' : args.path.slice(sep + 1)
          const make = EMBEDDED_WASM_STUBS[stem]
          return { contents: make ? make(rightsRef) : 'export {};', loader: 'js' }
        })
      }
      builder.onResolve({ filter: /^(?:node:)?module$/ }, () => ({
        path: 'chronolog-workerd-empty-module',
        namespace: 'chronolog-workerd-stub',
      }))
      builder.onLoad({ filter: /.*/, namespace: 'chronolog-workerd-stub' }, () => ({
        contents: 'export function createRequire() { throw new Error("node:module is unavailable in Cloudflare Workers"); }',
        loader: 'js',
      }))
    },
  }
}
