/** An app as files: for Tendriller's pages, and by itself to try it. */
import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { build, type BuildOptions, type PluginBuild } from 'esbuild'
import { makeApp } from './app.js'
import { checkers } from './lean.js'

export interface TryAsked {
  /** What `lean-program` gave for it. */
  readonly program: string
  readonly module: string
  readonly title: string
  /** For an app over something else than a topic with its rules. */
  readonly over?: Over
  /** The address of an approval window, for an app that signs with somebody's passkey. */
  readonly approval?: string
  /** `Board.spec.json` and `Board.release`, to have the log check it as a page's log does. */
  readonly release?: { readonly spec: Uint8Array; readonly release: Uint8Array; readonly other?: Uint8Array }
}
/** `module`: the file of a module that exports `over`, a function from `files` and the app's module to a `TryWorld`. */
export interface Over { readonly module: string; readonly files: Readonly<Record<string, Uint8Array>> }

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url))
/** A module of this package, by its name in `src`. In the published package it is a file of the same name in `dist`. */
const part = (name: string) => here(`./${name}${import.meta.url.endsWith('.ts') ? '.ts' : '.mjs'}`)
type Made = Readonly<Record<string, string | Uint8Array>>
const virtual = (files: Made) => ({ name: 'made', setup(b: PluginBuild) {
  b.onResolve({ filter: /^made:/ }, ({ path }) => ({ path, namespace: 'made' }))
  b.onLoad({ filter: /./, namespace: 'made' }, ({ path }) => ({ contents: files[path.slice(5)]!, loader: typeof files[path.slice(5)] === 'string' ? 'js' as const : 'binary' as const }))
} })
const COMMON = {
  absWorkingDir: here('.'), bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022', minify: true, legalComments: 'none', charset: 'utf8', logLevel: 'silent', jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' },
} as const satisfies BuildOptions
/** Chronolog's compilers for native hosts, which a page never loads. */
const NATIVE = ['module', 'binaryen']

async function bundle(contents: string, files: Made): Promise<string> {
  const made = await build({ ...COMMON, stdin: { contents, resolveDir: here('.'), loader: 'ts' }, loader: { '.wasm': 'binary' }, plugins: [virtual(files)], external: NATIVE })
  return made.outputFiles[0]!.text
}
/** What a tab loads: the entries by their names, and beside them the pieces of which few apps need each. */
export async function inTab(entryPoints: Readonly<Record<string, string>>, end: '.js' | '.mjs'): Promise<Readonly<Record<string, string>>> {
  const made = await build({ ...COMMON, entryPoints, outdir: '/', splitting: true, chunkNames: 'tab-[hash]', outExtension: { '.js': end }, loader: { '.css': 'text' }, external: NATIVE })
  return byName(made.outputFiles)
}
const byName = (files: readonly { readonly path: string; readonly text: string }[]) => Object.fromEntries(files.map(f => [f.path.slice(f.path.lastIndexOf('/') + 1), f.text]))

/** What a page has beside this package. `entries`: the files of more modules, by the names that they are to have (`owner` takes the place of the one here). `define`: what stands for names in them. `files`: as they are. */
export interface Beside { readonly entries?: Readonly<Record<string, string>>; readonly define?: Readonly<Record<string, string>>; readonly files?: Readonly<Record<string, string | Uint8Array>> }
/** The part of `buildForTendriller` that isn't in the tab: for its Worker and its publisher. */
export async function buildBehindTab({ entries, define }: Beside = {}): Promise<Readonly<Record<string, string>>> {
  const made = await build({ ...COMMON, entryPoints: { worker: part('tendriller/worker'), owner: part('tendriller/owner'), ...entries }, outdir: '/', define: { ...COMMON.define, ...define }, external: ['@chronolog/peer-session', '@chronolog/peer-session/*'] })
  return byName(made.outputFiles)
}
/** What Tendriller has of this package, for its Worker, its tab and its publisher. Chronolog is the one that it has itself. */
export async function buildForTendriller(beside: Beside = {}): Promise<Readonly<Record<string, string | Uint8Array>>> {
  const [behind, tab] = await Promise.all([buildBehindTab(beside), inTab({ tab: part('tendriller/tab') }, '.js')])
  const types = await Promise.all(['worker', 'owner', 'tab'].map(async name => [`${name}.d.ts`, await readFile(here(`./tendriller/types/${name}.d.ts`), 'utf8')] as const))
  const { checker, second } = await checkers(), guard = await readFile(here('../wasm/guard.wasm'))
  return { ...behind, ...tab, ...Object.fromEntries(types), 'lean-program.wasm': checker, 'lean-second.wasm': second, 'guard.wasm': new Uint8Array(guard), ...beside.files }
}

/** The app by itself (`tryApp`): two people's screens on one page, on a log that is only there. Any server of files will do. */
export async function buildTry(asked: TryAsked): Promise<Readonly<Record<string, string | Buffer>>> {
  const made = makeApp(asked.program, asked.module), given = asked.release, { over } = asked, name = JSON.stringify(asked.module)
  const quickJs = createRequire(import.meta.url).resolve('@chronolog/peer-session/quickjs.wasm'), css = await readFile(here('./web/style.css'), 'utf8')
  if (made.reducer === null && !over) throw new Error(`${asked.module} is over no topic of its own, so it has to be said what it is over`)
  const more = Object.keys(over?.files ?? {}), checked = given ? ['checker', 'second', ...Object.keys(given)] : []
  const code = [
    "import * as lean from 'made:device'", "import * as twin from 'made:twin'", "import code from 'made:code'", `import quickJs from ${JSON.stringify(quickJs)}`, `import { overTopic, tryApp } from ${JSON.stringify(part('try'))}`,
    ...over ? [`import { over } from ${JSON.stringify(over.module)}`, ...more.map((file, i) => `import f${i} from ${JSON.stringify(`made:${file}`)}`)] : ["import reducer from 'made:reducer'"],
    ...checked.map(file => `import ${file} from 'made:${file}'`),
    // A Worker that fails while it starts tells its tab nothing by itself
    `await tryApp({ lean, code, twin }, ${over ? `over({ ${more.map((file, i) => `${JSON.stringify(file)}: f${i}`).join(', ')} }, ${name})` : "overTopic('app', reducer)"}, { module: ${name}${given ? `, release: { ${checked.join(', ')} }` : ''} }, quickJs).catch(error => { self.postMessage(String(error?.stack ?? error)); throw error })`,
  ].join('\n')
  const [worker, page] = await Promise.all([
    bundle(code, { ...(given ? { ...given, ...await checkers() } : {}), ...over?.files, device: made.device, twin: makeApp(asked.program, asked.module, { quick: false }).device, code: `export default ${JSON.stringify(made.device)}`, reducer: `export default ${JSON.stringify(made.reducer)}` }),
    inTab({ page: part('try-page') }, '.mjs'),
  ])
  const title = asked.title.replace(/[&<>]/gu, c => `&#${c.charCodeAt(0)};`)
  // A new log carries its interpreter (docs/SOVEREIGN_DOMAINS.md). The device that made it fetches that from where Chronolog has it, seen from the Worker
  return { 'worker.mjs': worker, ...page, 'wasm/quickjs.wasm': await readFile(quickJs), 'index.html': `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>${css}
body { margin: 0; } #a, #b { background: var(--page); min-height: 100vh; } @media (min-width: 1500px) { body { display: grid; grid-template-columns: 1fr 1fr; } #b { border-left: 1px solid var(--line); } }</style></head>
<body${asked.approval === undefined ? '' : ` data-approval="${encodeURI(asked.approval)}"`}><div id="a" class="ui"></div><div id="b" class="ui"></div><script type="module" src="./page.mjs"></script></body></html>` }
}
