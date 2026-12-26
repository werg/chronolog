/**
 * ML-DSA-65 in real browsers: whether WebCrypto has it, and Chronolog's wasm / noble cost there.
 *
 *   nice -n 5 node bench/mldsa-browser.ts [--rounds 5] [--ms 1000]
 *     [--browsers chromium,firefox,webkit] [--chrome-channel chrome]   (an installed Google Chrome too)
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.ts'
import { build } from 'esbuild'
import { chromium, firefox, webkit, type Browser, type BrowserType, type LaunchOptions } from '@playwright/test'

interface BenchWindow {
  runBench(options: { rounds: number; ms: number }): Promise<Record<string, unknown>>
}

const arg = (n: string, d: string): string => {
  const i = process.argv.indexOf(`--${n}`)
  return i >= 0 ? (process.argv[i + 1] ?? d) : d
}
const optArg = (n: string): string | null => {
  const i = process.argv.indexOf(`--${n}`)
  return i >= 0 ? (process.argv[i + 1] ?? null) : null
}

const rounds = Number(arg('rounds', '5'))
const ms = Number(arg('ms', '1000'))
const names = arg('browsers', 'chromium,firefox,webkit').split(',')
const channel = optArg('chrome-channel')

const out = await build({
  entryPoints: [new URL('./mldsa-browser-entry.ts', import.meta.url).pathname],
  bundle: true,
  write: false,
  format: 'iife',
  platform: 'browser',
  target: 'es2022',
})
const first = out.outputFiles[0]
if (!first) throw new Error('esbuild produced no output file')
const script = first.text
const engines: Record<string, BrowserType> = { chromium, firefox, webkit }

interface Target {
  readonly label: string
  readonly engine: BrowserType
  readonly opts: LaunchOptions
}

const targets: Target[] = names.map(n => {
  const engine = engines[n]
  if (!engine) throw new Error(`Unknown browser engine: ${n}`)
  return { label: n, engine, opts: {} }
})
if (channel) targets.push({ label: `chromium/${channel}`, engine: chromium, opts: { channel } })

for (const t of targets) {
  let browser: Browser | undefined
  try {
    browser = await t.engine.launch({ headless: true, ...t.opts })
    const page = await browser.newPage()
    // A secure context (WebCrypto needs one): serve a blank https-like origin via a route
    await page.route('https://bench.test/', r => r.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>mldsa</title>' }))
    await page.goto('https://bench.test/')
    await page.addScriptTag({ content: script })
    const result = await page.evaluate(
      async ({ rounds: r, ms: m }) => (window as unknown as BenchWindow).runBench({ rounds: r, ms: m }),
      { rounds, ms },
    )
    console.log(`BROWSER ${JSON.stringify({ browser: t.label, version: browser.version(), ...result })}`)
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e)
    console.log(`BROWSER ${JSON.stringify({ browser: t.label, error: message.slice(0, 300) })}`)
  } finally {
    await browser?.close()
  }
}
