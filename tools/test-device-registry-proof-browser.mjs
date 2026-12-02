import { readFile, readdir } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import console from 'node:console'
import { performance } from 'node:perf_hooks'
import { build } from 'esbuild'

const root = fileURLToPath(new URL('../', import.meta.url))
const entries = await readdir(new URL('../node_modules/.pnpm/', import.meta.url))
const playwrightDir = entries.filter(n => /^playwright@\d/.test(n)).sort().at(-1)
if (!playwrightDir) throw new Error('Playwright is required for the proof browser gate')
const { chromium } = await import(new URL(`../node_modules/.pnpm/${playwrightDir}/node_modules/playwright/index.mjs`, import.meta.url))
const wasm = await readFile(new URL('../packages/materializer/assets/device-registry-verifier.wasm', import.meta.url))
const receipt = await readFile(new URL('../proofs/device-registry/fixtures/receipt.bin', import.meta.url))
const journal = await readFile(new URL('../proofs/device-registry/fixtures/journal.json', import.meta.url))
const code = await build({ stdin: { contents: `
import { createDeviceRegistryProofVerifier } from './packages/materializer/src/device-registry-proof.ts';
import { FuelMeter } from './packages/materializer/src/wasm-sandbox.ts';
globalThis.proofResult = (async () => {
  const [wasm, receipt, journal] = await Promise.all(['verifier.wasm', 'receipt.bin', 'journal.json'].map(async path => new Uint8Array(await (await fetch('/' + path)).arrayBuffer())));
  const expected = JSON.parse(new TextDecoder().decode(journal));
  const start = performance.now();
  const verifier = await createDeviceRegistryProofVerifier(wasm);
  const compiledMs = performance.now() - start;
  const verifiedAt = performance.now();
  const fuel = new FuelMeter(2000000);
  const actual = verifier.verify({ receipt, journal }, expected, { fuel });
  const verifiedMs = performance.now() - verifiedAt;
  const altered = new TextEncoder().encode(new TextDecoder().decode(journal).replace('"valid":true', '"valid":false'));
  let refused = false;
  try { verifier.verify({ receipt, journal: altered }, expected); } catch { refused = true; }
  if (!actual.valid || !refused) throw new Error('Browser proof verification failed');
  return { actual, compiledMs, verifiedMs, verifiedFuel: fuel.used, tamperedJournalRejected: refused };
})();
`, loader: 'ts', resolveDir: root }, bundle: true, format: 'esm', platform: 'browser', write: false, logLevel: 'error' })
const browser = await chromium.launch()
const start = performance.now()
try {
  const page = await browser.newPage()
  await page.route('https://chronolog-proof.test/**', route => {
    const url = route.request().url()
    if (url.endsWith('probe.js')) return route.fulfill({ body: code.outputFiles[0].text, contentType: 'text/javascript' })
    if (url.endsWith('verifier.wasm')) return route.fulfill({ body: wasm, contentType: 'application/wasm' })
    if (url.endsWith('receipt.bin')) return route.fulfill({ body: receipt, contentType: 'application/octet-stream' })
    if (url.endsWith('journal.json')) return route.fulfill({ body: journal, contentType: 'application/json' })
    return route.fulfill({ body: '<!doctype html><script type="module" src="/probe.js"></script>', contentType: 'text/html' })
  })
  await page.goto('https://chronolog-proof.test/')
  await page.waitForFunction(() => globalThis.proofResult !== undefined, null, { timeout: 60000 })
  const result = await page.evaluate(() => globalThis.proofResult)
  console.log(JSON.stringify({ browser: 'Chromium', ...result, totalMs: performance.now() - start, receiptBytes: receipt.length, wasmBytes: wasm.length }))
} finally { await browser.close() }
