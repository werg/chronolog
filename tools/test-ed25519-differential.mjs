/* global console, process, fetch, setTimeout, AbortSignal */
/**
 * Differential test of Chronolog's Ed25519 rule across platform verifiers: runs the Wycheproof and
 * "Taming the many EdDSAs" vectors (`test/fixtures/ed25519/`), plus 768 generated mixed-order
 * (torsion) cases, through the pure-JS rule, the async
 * rule and raw `crypto.subtle.verify('Ed25519')` on Node, Chromium, Firefox, WebKit (Playwright)
 * and workerd. Fails if any runtime's platform verdict differs from the rule after the prechecks,
 * or if the accepted sets differ between runtimes.
 *
 *   node tools/test-ed25519-differential.mjs
 *   HOSTS=node,chromium node tools/test-ed25519-differential.mjs
 */
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { mkdtempSync, readFileSync, readdirSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { build } from 'esbuild'

const workspace = resolve(import.meta.dirname, '..')
const entry = join(workspace, 'packages/protocol/src/ed25519-differential.ts')
const fixtures = join(workspace, 'test/fixtures/ed25519')
const require = createRequire(join(workspace, 'packages/protocol/package.json'))
const dir = mkdtempSync(join(tmpdir(), 'ed25519-diff-'))

const vectors = []
for (const g of JSON.parse(readFileSync(join(fixtures, 'wycheproof-ed25519.json'), 'utf8')).testGroups) {
  for (const t of g.tests) vectors.push({ name: `wycheproof-${t.tcId}`, pub: g.publicKey.pk, msg: t.msg, sig: t.sig })
}
JSON.parse(readFileSync(join(fixtures, 'speccheck-cases.json'), 'utf8')).forEach((c, i) => vectors.push({ name: `speccheck-${i}`, pub: c.pub_key, msg: c.message, sig: c.signature }))

async function bundle(contents, platform) {
  const out = await build({
    stdin: { contents, resolveDir: workspace, loader: 'ts' },
    bundle: true, format: 'esm', platform, write: false, logLevel: 'error',
    conditions: platform === 'neutral' ? ['workerd', 'worker', 'browser'] : [],
    mainFields: ['module', 'main'],
  })
  return out.outputFiles[0].text
}

// Generated torsion cases (mixed-order keys and nonces), built by the Node bundle below.
const generator = join(dir, 'gen.mjs')
writeFileSync(generator, await bundle(`export { torsionVectors } from ${JSON.stringify(entry)}`, 'node'))
vectors.push(...(await import(generator)).torsionVectors(256))
const vectorsJson = JSON.stringify(vectors)

const wanted = process.env.HOSTS?.split(',') ?? null
const want = name => wanted === null || wanted.includes(name)
const results = {}

if (want('node')) {
  const file = join(dir, 'node.mjs')
  writeFileSync(file, await bundle(`export { runEd25519Differential } from ${JSON.stringify(entry)}`, 'node'))
  results.node = await (await import(file)).runEd25519Differential(vectors)
}

const browserCode = await bundle(`import { runEd25519Differential } from ${JSON.stringify(entry)}
globalThis.__result = runEd25519Differential(${vectorsJson}).then(r => JSON.stringify(r), e => 'ERR ' + String(e))`, 'browser')
let playwright = null
try { playwright = await import(require.resolve('playwright', { paths: [workspace] })) } catch {
  const store = join(workspace, 'node_modules/.pnpm')
  const dirName = existsSync(store) ? readdirSync(store).filter(d => /^playwright@\d/u.test(d)).sort().at(-1) : undefined
  if (dirName !== undefined) playwright = await import(join(store, dirName, 'node_modules/playwright/index.mjs'))
}
for (const name of ['chromium', 'firefox', 'webkit']) {
  if (!want(name)) continue
  if (playwright === null) { results[name] = 'SKIPPED (playwright not installed)'; continue }
  let browser
  try { browser = await playwright[name].launch() } catch (e) { results[name] = `SKIPPED (${String(e).split('\n')[0]})`; continue }
  try {
    const page = await browser.newPage()
    await page.route('https://ed25519.test/**', route => {
      if (route.request().url().endsWith('/diff.js')) return route.fulfill({ body: browserCode, contentType: 'text/javascript' })
      return route.fulfill({ body: '<!doctype html><script type="module" src="/diff.js"></script>', contentType: 'text/html' })
    })
    await page.goto('https://ed25519.test/')
    await page.waitForFunction(() => globalThis.__result !== undefined, null, { timeout: 120_000 })
    const raw = await page.evaluate(() => globalThis.__result)
    results[name] = raw.startsWith('ERR ') ? raw : JSON.parse(raw)
  } finally { await browser.close() }
}

let workerd = process.env.WORKERD
if (workerd === undefined) {
  for (const base of [workspace, resolve(workspace, '../tendriller')]) {
    try { workerd = createRequire(join(base, 'package.json')).resolve('workerd/bin/workerd'); break } catch { /* next */ }
  }
}
if (!want('workerd')) {
  /* not requested */
} else if (workerd === undefined || !existsSync(workerd)) {
  results.workerd = 'SKIPPED (workerd not found; set WORKERD)'
} else {
  writeFileSync(join(dir, 'worker.mjs'), await bundle(`import { runEd25519Differential } from ${JSON.stringify(entry)}
const vectors = ${vectorsJson}
export default { async fetch() { return new Response(JSON.stringify(await runEd25519Differential(vectors))) } }`, 'neutral'))
  const port = 19000 + Math.floor(Math.random() * 1000)
  writeFileSync(join(dir, 'config.capnp'), `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "main", worker = .w)],
  sockets = [(name = "http", address = "127.0.0.1:${port}", http = (), service = "main")],
);
const w :Workerd.Worker = (
  modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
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
      try { text = await (await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(120_000) })).text() } catch { await new Promise(r => setTimeout(r, 200)) }
    }
    results.workerd = text === null ? `ERR workerd did not start: ${stderr.slice(0, 400)}` : text.startsWith('{') ? JSON.parse(text) : `ERR ${text.slice(0, 400)}`
  } finally { child.kill() }
}

let failed = false
const reference = results.node === undefined ? null : JSON.stringify(results.node.accepted)
for (const [host, r] of Object.entries(results)) {
  if (typeof r === 'string') { console.log(`${host.padEnd(9)} ${r}`); if (!r.startsWith('SKIPPED')) failed = true; continue }
  const sameSet = reference === null || JSON.stringify(r.accepted) === reference
  const ok = r.disagreements.length === 0 && sameSet && r.platform
  if (!ok) failed = true
  console.log(`${host.padEnd(9)} platform=${r.platform} vectors=${r.vectors} prechecked=${r.prechecked} accepted=${r.accepted.length} ` +
    `${sameSet ? 'same accepted set' : 'ACCEPTED SET DIFFERS'} disagreements=${r.disagreements.length === 0 ? 'none' : r.disagreements.join(',')} ` +
    `per-verify js=${r.perVerifyMs.js.toFixed(3)}ms platform=${r.perVerifyMs.platform === null ? 'n/a' : r.perVerifyMs.platform.toFixed(3) + 'ms'}`)
}
process.exit(failed ? 1 : 0)
