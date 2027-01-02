/// <reference lib="dom" />
/**
 * What an app can do that isn't what it should be, in a browser: `pnpm tsx packages/ui/test/apart.ts chromium`. The page's Worker keeps something on the device, as it keeps its key, and starts apps
 * apart (`src/apart.ts`) that look for it, never come to an end, or break. Whatever they do, the page's Worker goes on.
 */
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { chromium, firefox, webkit } from '@playwright/test'

const [engine = 'chromium'] = process.argv.slice(2)
const worker = (await build({ stdin: { resolveDir: fileURLToPath(new URL('../src', import.meta.url)), loader: 'ts', contents: `
  import { AppHost } from './apart.js'
  import { VIEWS_WITH } from './app-side.js'
  import { GuardWorkerController } from './workers.js'
  // All that an app's module has, of which each of these gives its own \`read\`
  const names = VIEWS_WITH.filter(n => n !== 'read').map(n => n + (n === 'roots' ? ' = {}' : ' = null')).join(', ')
  const run = (read: string) => new Promise<unknown>(resolve => {
    const host = new AppHost({ lean: null as never, code: 'const ' + names + ';\\nconst read = () => { ' + read + ' };\\n' })
    const { port } = host.open(why => resolve({ stopped: why }))
    port.addEventListener('message', (e: MessageEvent) => resolve(e.data)); port.start?.()
    const late = setTimeout(() => host.stop('It does not answer any more.'), 1500)
    void late; port.postMessage({ type: 'state', id: 1, rev: 1, known: { state: null, me: '', lang: 'en' } })
  })
  onmessage = async () => {
    await new Promise<void>((resolve, reject) => { const q = indexedDB.open('keys', 1); q.onupgradeneeded = () => q.result.createObjectStore('k').put('secret', 'key'); q.onsuccess = () => resolve(); q.onerror = () => reject(q.error) })
    const [looks, never, breaks, wrong] = await Promise.all([
      run("let got; try { indexedDB.open('keys'); got = 'opened' } catch (e) { got = e.name } throw new Error(self.origin + ' ' + got)"),
      run('for (;;) {}'), run("throw new Error('broken')"), run('this is no program'),
    ])
    postMessage({ looks, never, breaks, wrong })
  }
` }, bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022', minify: true })).outputFiles[0]!.text
const browser = await { chromium, firefox, webkit }[engine as 'chromium'].launch()
try {
  const page = await browser.newPage()
  await page.route('http://localhost:8123/**', route => route.fulfill(route.request().url().endsWith('.mjs') ? { body: worker, contentType: 'text/javascript' } : { body: '<!doctype html><title>t</title>', contentType: 'text/html' }))
  await page.goto('http://localhost:8123/')
  const said = JSON.parse(await page.evaluate(async (): Promise<string> => {
    const w = new Worker('./worker.mjs', { type: 'module' })
    const heard = new Promise<string>((resolve, reject) => { w.onmessage = (e: MessageEvent<unknown>) => { resolve(JSON.stringify(e.data)) }; w.onerror = e => { reject(new Error(e.message)) } })
    w.postMessage(null)
    return await heard
  })) as Readonly<Record<string, { readonly stopped?: string }>>
  console.log(engine, JSON.stringify(said))
  // `serveView` reads the app before it hears anything, so what breaks there stops the app as a whole
  assert.match(said['looks']!.stopped ?? '', /null SecurityError/u)
  assert.equal(said['never']!.stopped, 'It does not answer any more.')
  assert.match(said['breaks']!.stopped ?? '', /broken/u)
  assert(said['wrong']!.stopped)
  console.log(`${engine}: passed`)
} finally { await browser.close() }
