/* global console, process, fetch, setTimeout, WebAssembly, AbortSignal */
/**
 * Cross-host determinism check of the QuickJS stack budget: runs `runStackProbe` (trap depths and
 * builtin recursion errors at the top level and five nested `ctx.query()` runtimes deep) on Node,
 * Chromium, Firefox, WebKit (Playwright) and workerd, and fails unless every available host reports
 * the identical result. A host-native overflow shows up as a different result (or `vm:stack_exhausted`).
 *
 *   node tools/test-quickjs-stack.mjs            # every host found
 *   WORKERD=/path/to/workerd node tools/...      # workerd binary (default: resolved from node_modules)
 */
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { mkdtempSync, readFileSync, readdirSync, writeFileSync, existsSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { build } from 'esbuild'

const workspace = resolve(import.meta.dirname, '..')
const probe = join(workspace, 'packages/materializer/src/quickjs-stack-probe.ts')
const require = createRequire(join(workspace, 'packages/materializer/package.json'))
const wasmPath = join(require.resolve('@jitl/quickjs-ng-wasmfile-release-sync/package.json'), '../dist/emscripten-module.wasm')
const wasm = readFileSync(wasmPath)
const dir = mkdtempSync(join(tmpdir(), 'qjs-stack-'))

async function bundle(contents, platform, external = []) {
  const out = await build({
    stdin: { contents, resolveDir: workspace, loader: 'ts' },
    bundle: true, format: 'esm', platform, write: false, external, logLevel: 'error',
    conditions: platform === 'neutral' ? ['workerd', 'worker', 'browser'] : [],
    mainFields: ['module', 'main'],
  })
  return out.outputFiles[0].text
}

const results = {}

// Node (this process).
{
  const file = join(dir, 'node.mjs')
  writeFileSync(file, await bundle(`import { runStackProbe } from ${JSON.stringify(probe)}; export default runStackProbe`, 'node'))
  results.node = await (await import(file)).default(await WebAssembly.compile(wasm))
}

// Browsers.
const browserCode = await bundle(`import { runStackProbe } from ${JSON.stringify(probe)}
const res = await fetch('/quickjs.wasm'); const mod = await WebAssembly.compile(await res.arrayBuffer())
globalThis.__result = runStackProbe(mod).then(r => JSON.stringify(r), e => 'ERR ' + String(e))`, 'browser')
let playwright = null
try { playwright = await import(require.resolve('playwright', { paths: [workspace] })) } catch {
  // Not a direct dependency: use a copy from the pnpm store when one is installed.
  const store = join(workspace, 'node_modules/.pnpm')
  const dirName = existsSync(store) ? readdirSync(store).filter(d => /^playwright@\d/u.test(d)).sort().at(-1) : undefined
  if (dirName !== undefined) playwright = await import(join(store, dirName, 'node_modules/playwright/index.mjs'))
}
const wanted = process.env.HOSTS?.split(',') ?? null
for (const name of ['chromium', 'firefox', 'webkit']) {
  if (wanted !== null && !wanted.includes(name)) continue
  if (playwright === null) { results[name] = 'SKIPPED (playwright not installed)'; continue }
  let browser
  try { browser = await playwright[name].launch() } catch (e) { results[name] = `SKIPPED (${String(e).split('\n')[0]})`; continue }
  try {
    const page = await browser.newPage()
    await page.route('https://qjs.test/**', route => {
      const url = route.request().url()
      if (url.endsWith('/probe.js')) return route.fulfill({ body: browserCode, contentType: 'text/javascript' })
      if (url.endsWith('/quickjs.wasm')) return route.fulfill({ body: wasm, contentType: 'application/wasm' })
      return route.fulfill({ body: '<!doctype html><script type="module" src="/probe.js"></script>', contentType: 'text/html' })
    })
    await page.goto('https://qjs.test/')
    await page.waitForFunction(() => globalThis.__result !== undefined, null, { timeout: 120_000 })
    const raw = await page.evaluate(() => globalThis.__result)
    results[name] = raw.startsWith('ERR ') ? raw : JSON.parse(raw)
  } finally { await browser.close() }
}

// workerd.
let workerd = process.env.WORKERD
if (workerd === undefined) {
  for (const base of [workspace, resolve(workspace, '../tendriller')]) {
    try { workerd = createRequire(join(base, 'package.json')).resolve('workerd/bin/workerd'); break } catch { /* next */ }
  }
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
  child.stderr.on('data', d => { stderr += d })
  try {
    let text = null
    for (let i = 0; i < 100 && text === null; i++) {
      try { text = await (await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(120_000) })).text() } catch (e) { console.error('workerd fetch', i, String(e.cause ?? e)); await new Promise(r => setTimeout(r, 200)) }
    }
    results.workerd = text === null ? `ERR workerd did not start: ${stderr.slice(0, 400)}` : text.startsWith('{') ? JSON.parse(text) : `ERR ${text.slice(0, 400)}`
  } finally { child.kill('SIGKILL') }
}
rmSync(dir, { recursive: true, force: true })

const reference = JSON.stringify(results.node)
let failed = false
for (const [host, result] of Object.entries(results)) {
  if (typeof result === 'string' && result.startsWith('SKIPPED')) { console.log(`${host.padEnd(9)} ${result}`); continue }
  const same = JSON.stringify(result) === reference
  if (!same) failed = true
  console.log(`${host.padEnd(9)} ${same ? 'identical' : `DIFFERS: ${JSON.stringify(result).slice(0, 600)}`}`)
}
const top = results.node.top
console.log(`budget ${results.node.stackBytes} B top + ${results.node.nestedStackBytes} B x4 nested; top-level trap: ${top.trap}`)
if (failed) console.log(`reference (node): ${reference}`)
// QuickJS/Playwright handles keep the loop alive: exit explicitly.
process.exit(failed ? 1 : 0)
