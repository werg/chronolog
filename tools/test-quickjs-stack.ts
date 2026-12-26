/**
 * Cross-host determinism check of the QuickJS stack budget: runs `runStackProbe` (trap depths and
 * builtin recursion errors at the top level and five nested `ctx.query()` runtimes deep) on Node,
 * Chromium, Firefox, WebKit (Playwright) and workerd, and fails unless every available host reports
 * the identical result. A host-native overflow shows up as a different result (or `vm:stack_exhausted`).
 *
 *   node tools/test-quickjs-stack.ts             # every host found
 *   pnpm test:quickjs-stack --require-all        # Node + all three browsers + workerd
 *   WORKERD=/path/to/workerd node tools/...      # workerd binary (default: resolved from node_modules)
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { readFileSync, writeFileSync, existsSync, rmSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.ts'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { build, type Platform } from 'esbuild'
import { chromium, firefox, webkit, type Browser } from '@playwright/test'
import type { runStackProbe } from '../packages/materializer/src/quickjs-stack-probe.js'

type StackProbeResult = Awaited<ReturnType<typeof runStackProbe>>

interface StackProbeBrowserGlobal {
  __result?: Promise<string>
}

const { values } = parseArgs({ options: { 'require-all': { type: 'boolean', default: false } } })
const browsers = { chromium, firefox, webkit }
const wanted = process.env.HOSTS?.split(',') ?? null
if (wanted !== null && (values['require-all'] || wanted.some(host => !Object.hasOwn(browsers, host) && host !== 'workerd'))) {
  throw new Error('HOSTS must name chromium, firefox, webkit or workerd and cannot restrict --require-all')
}

const workspace = resolve(import.meta.dirname, '..')
const probe = join(workspace, 'packages/materializer/src/quickjs-stack-probe.ts')
const require = createRequire(join(workspace, 'packages/materializer/package.json'))
const wasmPath = join(require.resolve('@jitl/quickjs-ng-wasmfile-release-sync/package.json'), '../dist/emscripten-module.wasm')
const wasm = readFileSync(wasmPath)
const dir = ownedTempDir('qjs-stack-')

async function bundle(contents: string, platform: Platform, external: string[] = []): Promise<string> {
  const out = await build({
    stdin: { contents, resolveDir: workspace, loader: 'ts' },
    bundle: true,
    format: 'esm',
    platform,
    write: false,
    external,
    logLevel: 'error',
    conditions: platform === 'neutral' ? ['workerd', 'worker', 'browser'] : [],
    mainFields: ['module', 'main'],
  })
  return out.outputFiles[0]!.text
}

const results: Record<string, StackProbeResult | string> = {}

// Node (this process).
let nodeResult: StackProbeResult
{
  const file = join(dir, 'node.mjs')
  writeFileSync(file, await bundle(`import { runStackProbe } from ${JSON.stringify(probe)}; export default runStackProbe`, 'node'))
  const loaded = (await import(file)) as { default: typeof runStackProbe }
  nodeResult = await loaded.default(await WebAssembly.compile(wasm))
  results.node = nodeResult
}

// Browsers.
const browserCode = await bundle(`import { runStackProbe } from ${JSON.stringify(probe)}
const res = await fetch('/quickjs.wasm'); const mod = await WebAssembly.compile(await res.arrayBuffer())
globalThis.__result = runStackProbe(mod).then(r => JSON.stringify(r), e => 'ERR ' + String(e))`, 'browser')
for (const [name, engine] of Object.entries(browsers)) {
  if (wanted !== null && !wanted.includes(name)) continue
  let browser: Browser
  try {
    browser = await engine.launch(
      name === 'chromium' && process.env.CHRONOLOG_CHROMIUM_EXECUTABLE
        ? { executablePath: process.env.CHRONOLOG_CHROMIUM_EXECUTABLE }
        : {},
    )
  } catch (e) {
    results[name] = `SKIPPED (${String(e).split('\n')[0]})`
    continue
  }
  try {
    const page = await browser.newPage()
    await page.route('https://qjs.test/**', route => {
      const url = route.request().url()
      if (url.endsWith('/probe.js')) return route.fulfill({ body: browserCode, contentType: 'text/javascript' })
      if (url.endsWith('/quickjs.wasm')) return route.fulfill({ body: wasm, contentType: 'application/wasm' })
      return route.fulfill({ body: '<!doctype html><script type="module" src="/probe.js"></script>', contentType: 'text/html' })
    })
    await page.goto('https://qjs.test/')
    await page.waitForFunction(() => (globalThis as unknown as StackProbeBrowserGlobal).__result !== undefined, null, { timeout: 120_000 })
    const raw = await page.evaluate(() => (globalThis as unknown as StackProbeBrowserGlobal).__result!)
    results[name] = raw.startsWith('ERR ') ? raw : (JSON.parse(raw) as StackProbeResult)
  } finally { await browser.close() }
}

// workerd.
let workerd = process.env.WORKERD
if (workerd === undefined) {
  try { workerd = (createRequire(import.meta.url)('workerd') as { default: string }).default } catch { /* optional host */ }
}
if (wanted !== null && !wanted.includes('workerd')) {
  /* not requested */
} else if (workerd === undefined || !existsSync(workerd)) {
  results.workerd = 'SKIPPED (workerd not found; set WORKERD)'
} else {
  writeFileSync(join(dir, 'worker.mjs'), await bundle(`import { runStackProbe } from ${JSON.stringify(probe)}
import wasm from './quickjs.wasm'
export default { async fetch() { return new Response(JSON.stringify(await runStackProbe(wasm))) } }`, 'neutral', ['./quickjs.wasm']))
  writeFileSync(join(dir, 'quickjs.wasm'), wasm)
  const port = 18000 + Math.floor(Math.random() * 1000)
  writeFileSync(join(dir, 'config.capnp'), `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "main", worker = .w)],
  sockets = [(name = "http", address = "127.0.0.1:${port}", http = (), service = "main")],
);
const w :Workerd.Worker = (
  modules = [(name = "worker.mjs", esModule = embed "worker.mjs"), (name = "./quickjs.wasm", wasm = embed "quickjs.wasm")],
  compatibilityDate = "2025-01-01",
  compatibilityFlags = ["nodejs_compat"],
);
`)
  const child = spawn(workerd, ['serve', join(dir, 'config.capnp')], { stdio: ['ignore', 'ignore', 'pipe'] })
  let stderr = ''
  child.stderr.on('data', d => { stderr += String(d) })
  try {
    let text: string | null = null
    for (let i = 0; i < 100 && text === null; i++) {
      try {
        text = await (await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(120_000) })).text()
      } catch (e) {
        const cause = e instanceof Error && 'cause' in e ? e.cause : e
        console.error('workerd fetch', i, String(cause))
        await new Promise<void>(r => { setTimeout(r, 200) })
      }
    }
    results.workerd = text === null
      ? `ERR workerd did not start: ${stderr.slice(0, 400)}`
      : text.startsWith('{') ? (JSON.parse(text) as StackProbeResult) : `ERR ${text.slice(0, 400)}`
  } finally { child.kill('SIGKILL') }
}
rmSync(dir, { recursive: true, force: true })

const reference = JSON.stringify(nodeResult)
let failed = false
for (const [host, result] of Object.entries(results)) {
  if (typeof result === 'string' && result.startsWith('SKIPPED')) {
    if (values['require-all'] || wanted !== null) failed = true
    console.log(`${host.padEnd(9)} ${result}`)
    continue
  }
  const same = JSON.stringify(result) === reference
  if (!same) failed = true
  console.log(`${host.padEnd(9)} ${same ? 'identical' : `DIFFERS: ${JSON.stringify(result).slice(0, 600)}`}`)
}
const top = nodeResult.top
const topTrap = top !== null && typeof top === 'object' && 'trap' in top ? top.trap : undefined
console.log(`budget ${nodeResult.stackBytes} B top + ${nodeResult.nestedStackBytes} B x4 nested; top-level trap: ${typeof topTrap === 'string' || typeof topTrap === 'number' || typeof topTrap === 'boolean' || topTrap == null ? String(topTrap) : JSON.stringify(topTrap)}`)
if (failed) console.log(`reference (node): ${reference}`)
// QuickJS/Playwright handles keep the loop alive: exit explicitly.
process.exit(failed ? 1 : 0)
