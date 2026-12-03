import { readdir } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import console from 'node:console'
import process from 'node:process'
import { build } from 'esbuild'

// This gate qualifies the disabled boundary only, not a private proof verifier.
const root = fileURLToPath(new URL('../', import.meta.url))
const entries = await readdir(new URL('../node_modules/.pnpm/', import.meta.url))
const playwrightDir = entries.filter(n => /^playwright@\d/.test(n)).sort().at(-1)
if (!playwrightDir) throw new Error('Playwright is required for the proof rejection browser gate')
const { chromium } = await import(new URL(`../node_modules/.pnpm/${playwrightDir}/node_modules/playwright/index.mjs`, import.meta.url))
const code = await build({ stdin: { contents: `
import { createDeviceRegistryProofVerifier, DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED } from './packages/materializer/src/device-registry-proof.ts';
globalThis.proofResult = (async () => {
  const wasm = Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0);
  const module = new WebAssembly.Module(wasm);
  const original = WebAssembly.compile;
  let compilationAttempted = false, rejected = 0;
  WebAssembly.compile = () => { compilationAttempted = true; throw new Error('Unexpected runtime compilation'); };
  try {
    for (const [bytes, options] of [[wasm, {}], [undefined, {precompiledModules: {untrusted: module}}]]) {
      try { await createDeviceRegistryProofVerifier(bytes, options); }
      catch (error) { if (error.code !== 'DEVICE_PROOF_PROFILE_UNSUPPORTED') throw error; rejected++; }
    }
  } finally { WebAssembly.compile = original; }
  if (DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED || rejected !== 2 || compilationAttempted) throw new Error('Unqualified proof boundary enabled');
  return { mode: 'disabled-proof-rejection-only', profileSupported: false, dynamicRejected: true, staticRejected: true, compilationAttempted };
})();
`, loader: 'ts', resolveDir: root }, bundle: true, format: 'esm', platform: 'browser', write: false, logLevel: 'error' })
const browser = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {})
try {
  const page = await browser.newPage()
  await page.route('https://chronolog-proof.test/**', route => route.fulfill(route.request().url().endsWith('probe.js')
    ? { body: code.outputFiles[0].text, contentType: 'text/javascript' }
    : { body: '<!doctype html><script type="module" src="/probe.js"></script>', contentType: 'text/html' }))
  await page.goto('https://chronolog-proof.test/')
  await page.waitForFunction(() => globalThis.proofResult !== undefined, null, { timeout: 60000 })
  console.log(JSON.stringify({ browser: 'Chromium', ...await page.evaluate(() => globalThis.proofResult) }))
} finally { await browser.close() }
