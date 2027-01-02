// How the peer-session package's entries are bundled, and what each may load at once: one rule for
// packing (tools/package-peer-session.ts) and for the test beside it
// (packages/peer-session/src/entry-loads.test.ts).
import { readFileSync } from 'node:fs'
import { join, relative } from 'node:path'

import { build, type BuildResult, type Metafile, type Plugin } from 'esbuild'

export type PortableBundleResult = BuildResult<{ write: false; metafile: true }>

export const pureExternals: string[] = [
  'node:*',
  'module',
  'quickjs-emscripten-core',
  // The resumable compiler loads it on first use.
  'binaryen',
]

/**
 * Names that a build may shorten, as it does `#private` ones: a class member that only the other parts of a session
 * (`log-session-*.ts`, `log-application-*.ts`, `log-service-*.ts`) use ends in `_`. Nothing stored, sent or public is named so, and no such name is
 * in a string (`log-session-calls.test.ts`). The package's own build shortens them, so who bundles it has nothing to do; who
 * bundles the sources may leave them long.
 */
export const SHORTENED_NAMES = /^[a-z][a-zA-Z0-9]*_$/

// `./live-view` is for pages that show a session of their own and need nothing else of `./browser`,
// `./rtc-connections` is what `./browser` loads when it serves connections, `./passkey` for any page, also one without a log, `./approval` for one that asks its owner, and `./approval-window` is the window they see.
const browserThreadNames = new Set(['browser', 'live-view', 'rtc-connections', 'passkey', 'approval', 'approval-window'])

/**
 * What `./browser`, which is one file, takes from files of their own: the live view, which a page that uses both entries holds once,
 * and the connections, which a tab needs only after its first script.
 */
export const BESIDE_BROWSER: readonly string[] = ['./live-view.mjs', './rtc-connections.mjs']
const besideBrowser: Plugin = {
  name: 'beside-browser',
  setup(b) {
    b.onResolve({ filter: /^\.\/[\w-]+\.js$/ }, ({ kind, path }) => {
      const file = path.replace(/\.js$/u, '.mjs')
      return kind === 'entry-point' || !BESIDE_BROWSER.includes(file) ? undefined : { path: file, external: true, sideEffects: false }
    })
  },
}

/** The entries that run anywhere, by name, as absolute paths. */
export function portableEntries(root: string): Record<string, string> {
  const sessionDir = join(root, 'packages/peer-session')
  const manifest = JSON.parse(readFileSync(join(sessionDir, 'package.json'), 'utf8')) as {
    readonly exports: Readonly<Record<string, unknown>>
  }
  return Object.fromEntries(
    Object.entries(manifest.exports)
      .filter((pair): pair is [string, string] => pair[0] !== './webrtc-native' && typeof pair[1] === 'string' && pair[1].endsWith('.ts') && !pair[1].endsWith('.d.ts'))
      .map(([name, path]) => [name === '.' ? 'index' : name.slice(2), join(sessionDir, path)]),
  )
}

/**
 * Defer embedded base64 WASM payloads (`tree.wasm` ~189 KB, `rights.wasm` ~105 KB) out of the
 * static startup closure of portable `@chronolog/peer-session` bundles: callers that stream the
 * `.wasm` assets and call `installStateTree(module)` / `installRights(module)` never download or
 * parse the base64 chunks, while callers that rely on `await preloadStateTree()` /
 * `await preloadRights()` load them transparently on demand.
 */
const lazyEmbeddedWasm = (root: string): Plugin => ({
  name: 'lazy-embedded-wasm',
  setup(b) {
    const stateTreeIndex = join(root, 'packages/state-tree/src/index.ts')
    const treeWasmPath = join(root, 'packages/state-tree/src/tree-wasm.ts')
    const rightsDir = join(root, 'packages/authority/src')
    const rightsWasmPath = join(rightsDir, 'rights-wasm.ts')
    const rightsRefMatch = readFileSync(rightsWasmPath, 'utf8').match(/export const RIGHTS_REF = '([^']+)'/u)
    if (rightsRefMatch === null) throw new Error('Missing RIGHTS_REF in packages/authority/src/rights-wasm.ts')
    const rightsRef = rightsRefMatch[1]!
    b.onResolve({ filter: /^\.\/(?:tree|rights)-wasm\.js$/ }, args => {
      if (args.path === './tree-wasm.js' && args.importer === stateTreeIndex) {
        return { path: 'lazy-tree-wasm', namespace: 'chronolog-lazy-wasm' }
      }
      if (args.path === './rights-wasm.js' && (args.importer === join(rightsDir, 'rights-module.ts') || args.importer === join(rightsDir, 'rights.ts'))) {
        return { path: 'lazy-rights-wasm', namespace: 'chronolog-lazy-wasm' }
      }
      return undefined
    })
    b.onLoad({ filter: /^lazy-tree-wasm$/, namespace: 'chronolog-lazy-wasm' }, () => ({
      contents: `export const TREE_WASM = { async: () => import(${JSON.stringify(treeWasmPath)}).then(m => m.TREE_WASM) };`,
      resolveDir: join(root, 'packages/state-tree/src'),
      loader: 'js',
    }))
    b.onLoad({ filter: /^lazy-rights-wasm$/, namespace: 'chronolog-lazy-wasm' }, () => ({
      contents: `export const RIGHTS_REF = ${JSON.stringify(rightsRef)};\nexport const RIGHTS_WASM = { async: () => import(${JSON.stringify(rightsWasmPath)}).then(m => m.RIGHTS_WASM) };`,
      resolveDir: rightsDir,
      loader: 'js',
    }))
  },
})

/**
 * Bundles them in memory. Browser main-thread entries (`browserThreadNames`) are each one file, so
 * browser main threads never inherit shared chunks from worker/Node entries (`index`, `kernel`,
 * `worker`) that run in a separate realm and would otherwise defeat tree-shaking.
 */
export async function bundlePortableEntries(
  root: string,
  outdir: string,
): Promise<{ readonly bundled: PortableBundleResult; readonly browserBundled: PortableBundleResult }> {
  const entries = Object.entries(portableEntries(root))
  const lazyWasm = lazyEmbeddedWasm(root)
  const bundle = (browserThread: boolean): Promise<PortableBundleResult> => build({
    entryPoints: Object.fromEntries(entries.filter(([name]) => browserThreadNames.has(name) === browserThread)),
    outdir,
    write: false,
    bundle: true,
    splitting: !browserThread,
    platform: 'neutral',
    conditions: ['import', 'default'],
    mainFields: ['module', 'main'],
    format: 'esm',
    target: 'es2022',
    legalComments: 'inline',
    mangleProps: SHORTENED_NAMES,
    metafile: true,
    absWorkingDir: root,
    external: pureExternals,
    outExtension: { '.js': '.mjs' },
    chunkNames: browserThread ? 'chunks/browser-[name]-[hash]' : 'chunks/[name]-[hash]',
    plugins: browserThread ? [besideBrowser, lazyWasm] : [lazyWasm],
  })
  const [bundled, browserBundled] = await Promise.all([bundle(false), bundle(true)])
  return { bundled, browserBundled }
}

/**
 * What may not load at once with an entry (docs/PERFORMANCE.md, "What a page loads"). It may come with a
 * dynamic import, on first use.
 */
const later = [
  {
    // Durable storage, QuickJS, SQLite-CAS and the derivations
    entries: ['index', 'browser', 'worker'],
    inputs: /^(?:packages\/peer-session\/src\/(?:browser-capabilities|content)\.ts|packages\/materializer\/src\/(?:quickjs-sandbox|host-descriptor|derivation-table)\.ts|packages\/sqlite-cas\/|packages\/records\/src\/(?:browser|native|record-envelope|indexeddb-bytes-store)\.ts)/u,
  },
  {
    // What only members who vote and may lie need (log-session-members.ts)
    entries: ['index', 'browser', 'worker', 'log-service'],
    inputs: /^packages\/peer-session\/src\/(?:log-session-(?:member-code|closings|places|presence|tags)|pair-keys|vote-spread|vote-closings?|place-(?:histories|voter)|topic-histories|voting-periods|member-(?:groups|call)|agreement|vote-agreements)\.ts$/u,
  },
  {
    // Why something is refused: asked for now and then
    entries: ['index', 'browser', 'worker', 'log-service', 'log-client'],
    inputs: /^packages\/peer-session\/src\/(?:log-application-why|authority-(?:refusals|trials))\.ts$/u,
  },
  {
    // A page's tab takes no part in the log by itself
    entries: ['browser'],
    inputs: /^packages\/peer-session\/src\/(?:log-service-(?!client\.|handler\.|requests\.)[a-z-]+|log-application(?:-[a-z-]+)?)\.ts$/u,
  },
  {
    // `log-service` and `log-client` open the page's session: SQLite-CAS comes from its provider (`builtin-providers.ts`)
    entries: ['log-service', 'log-client', 'webrtc'],
    inputs: /^packages\/sqlite-cas\//u,
  },
  {
    // Browser/Worker client (`log-client`, `worker`) never loads server hosting (`LogService`, HTTP
    // handler, host copies, R2 object store), main-thread UI views (`live-view`, `view-store`,
    // `tools`), or the embedded base64 `tree-wasm.ts` / `rights-wasm.ts` binaries.
    entries: ['log-client', 'worker'],
    inputs: /^(?:packages\/peer-session\/src\/(?:log-service-(?!client\.|requests\.)[a-z-]+|log-host-copies|object-bytes-store|live-view|view-store|application-binding|tools)\.ts|packages\/state-tree\/src\/tree-wasm\.ts|packages\/authority\/src\/rights-wasm\.ts)$/u,
  },
  {
    // `log-client` and `worker` stay free of live signals (`log-signals.ts`, `log-signal-frame.ts`),
    // which load lazily on first `signals`, `presence`, `peers` or `drafts` use.
    entries: ['log-client', 'worker'],
    inputs: /^packages\/peer-session\/src\/(?:log-signals|log-signal-frame)\.ts$/u,
  },
  {
    // `log-client` also stays free of the nested reducer worker host (`reducer-host.ts`), which
    // loads lazily on first reducer call or post-open worker startup.
    entries: ['log-client'],
    inputs: /^packages\/materializer\/src\/reducer-host\.ts$/u,
  },
  {
    // What runs processes, and the standard programs' texts
    entries: ['index', 'worker', 'log-service', 'effects'],
    inputs: /^packages\/materializer\/src\/(?:wasi-proc|derivation-(?:table|job)\.ts|wasm-continuation|std\/text\/)/u,
  },
  {
    // The verifier of process proofs and the prover, 1 MB and more: each loads with the first call that needs them
    entries: ['index', 'browser', 'worker', 'log-service', 'effects', 'proofs', 'card-says', 'reducer-worker', 'rules'],
    inputs: /^packages\/materializer\/src\/wasm-native-(?:checker|prover)-wasm\.ts$/u,
  },
  {
    // Who only reads a log's rules gets no session, and of the interpreter only its name
    entries: ['rules'],
    inputs: /^packages\/(?:peer-session\/src\/log-(?:session(?:-parts)?|application(?:-[a-z-]+)?|service-runtime)\.ts|materializer\/src\/(?:quickjs(?!-interpreter-artifact\.ts$)|wasi))/u,
  },
] as const

/** The source files whose code runs or is parsed as soon as `entryPoint` (a path in `metafile`) is loaded. */
export function loadedAtOnce(metafile: Metafile, entryPoint: string): Set<string> {
  const start = Object.entries(metafile.outputs).find(([, output]) => output.entryPoint === entryPoint)?.[0]
  if (start === undefined) throw new Error(`No output for entry ${entryPoint}`)
  const visited = new Set([start])
  const sources = new Set<string>()
  for (const path of visited) {
    const output = metafile.outputs[path]
    if (output === undefined) throw new Error(`Missing emitted module: ${path}`)
    for (const [source, input] of Object.entries(output.inputs)) if (input.bytesInOutput > 0) sources.add(source)
    for (const { path: next, external, kind } of output.imports) if (!external && kind !== 'dynamic-import') visited.add(next)
  }
  return sources
}

/** The shortest way of static imports from one source file to another. */
function importChain(metafile: Metafile, from: string, to: string): string[] {
  const cameFrom = new Map<string, string | null>([[from, null]])
  for (const path of cameFrom.keys()) {
    if (path === to) break
    for (const next of metafile.inputs[path]?.imports ?? []) {
      if (!next.external && next.kind !== 'dynamic-import' && !cameFrom.has(next.path)) cameFrom.set(next.path, path)
    }
  }
  const chain: string[] = []
  for (let at: string | null = cameFrom.has(to) ? to : null; at !== null; at = cameFrom.get(at) ?? null) chain.unshift(at)
  return chain
}

/** Each source file an entry loads at once although it may only come later, with the imports that lead to it. */
export function loadedTooEarly(metafile: Metafile, entryPoints: Record<string, string>): string[] {
  return later.flatMap(rule => rule.entries.flatMap(entry => {
    const entryPoint = entryPoints[entry]
    if (entryPoint === undefined) return []
    return [...loadedAtOnce(metafile, entryPoint)].filter(source => rule.inputs.test(source)).sort()
      .map(source => `${entry} loads at once what it needs later: ${importChain(metafile, entryPoint, source).join(' -> ') || source}`)
  }))
}

/** Every rule for the real entries, each of which has to be there. */
export function entriesLoadedTooEarly(root: string, metafiles: readonly Metafile[]): string[] {
  const metafile: Metafile = {
    inputs: Object.assign({}, ...metafiles.map(m => m.inputs)) as Metafile['inputs'],
    outputs: Object.assign({}, ...metafiles.map(m => m.outputs)) as Metafile['outputs'],
  }
  const entryPoints = Object.fromEntries(Object.entries(portableEntries(root)).map(([name, path]) => [name, relative(root, path).replaceAll('\\', '/')]))
  for (const { entries } of later) for (const entry of entries) if (entryPoints[entry] === undefined) throw new Error(`Missing entry: ${entry}`)
  return loadedTooEarly(metafile, entryPoints)
}
