/**
 * ML-DSA-65 in real browsers: whether WebCrypto has it, and Chronolog's wasm / noble cost there.
 *
 *   nice -n 5 node bench/mldsa-browser.mjs [--rounds 5] [--ms 1000]
 *     [--browsers chromium,firefox,webkit] [--chrome-channel chrome]   (an installed Google Chrome too)
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { build } from 'esbuild'
import { chromium, firefox, webkit } from '@playwright/test'

const arg = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 ? process.argv[i + 1] : d }
const rounds = Number(arg('rounds', '5')), ms = Number(arg('ms', '1000'))
const names = arg('browsers', 'chromium,firefox,webkit').split(',')
const channel = arg('chrome-channel', null)

const out = await build({ entryPoints: [new URL('./mldsa-browser-entry.ts', import.meta.url).pathname], bundle: true, write: false, format: 'iife', platform: 'browser', target: 'es2022' })
const script = out.outputFiles[0].text
const engines = { chromium, firefox, webkit }
const targets = names.map(n => ({ label: n, engine: engines[n], opts: {} }))
if (channel) targets.push({ label: `chromium/${channel}`, engine: chromium, opts: { channel } })
for (const t of targets) {
  let browser
  try {
    browser = await t.engine.launch({ headless: true, ...t.opts })
    const page = await browser.newPage()
    // A secure context (WebCrypto needs one): serve a blank https-like origin via a route
    await page.route('https://bench.test/', r => r.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>mldsa</title>' }))
    await page.goto('https://bench.test/')
    await page.addScriptTag({ content: script })
    const result = await page.evaluate(async ({ rounds, ms }) => /** @type {Window & { runBench: Function }} */ (/** @type {unknown} */ (window)).runBench({ rounds, ms }), { rounds, ms })
    console.log(`BROWSER ${JSON.stringify({ browser: t.label, version: browser.version(), ...result })}`)
  } catch (e) {
    console.log(`BROWSER ${JSON.stringify({ browser: t.label, error: String(e?.message ?? e).slice(0, 300) })}`)
  } finally { await browser?.close() }
}
