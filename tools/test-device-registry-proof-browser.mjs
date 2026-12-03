import assert from 'node:assert/strict'
import { readFile, readdir } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import { TextDecoder } from 'node:util'
import console from 'node:console'
import process from 'node:process'
import { build } from 'esbuild'

const root = fileURLToPath(new URL('../', import.meta.url))
const read = async path => [...await readFile(new URL('../' + path, import.meta.url))]
const input = {
  raw: await read('packages/materializer/assets/device-registry-verifier.wasm'),
  metered: await read('packages/materializer/assets/device-registry-verifier-metered.wasm'),
  fixtures: await Promise.all(['', 'admission/'].map(async prefix => {
    const base = 'proofs/device-registry/fixtures/' + prefix
    const journal = await read(base + 'journal.json')
    const expected = JSON.parse(await readFile(new URL('../' + base + 'expected.json', import.meta.url), 'utf8'))
    assert.equal(expected.valid, true, 'A complete positive authorization fixture is required')
    assert.deepEqual(JSON.parse(new TextDecoder().decode(Uint8Array.from(journal))), expected)
    return { name: prefix ? 'admission' : 'registry', receipt: await read(base + 'receipt.bin'), journal, expected }
  })),
}
const entries = await readdir(new URL('../node_modules/.pnpm/', import.meta.url))
const playwrightDir = entries.filter(name => /^playwright@\d/.test(name)).sort().at(-1)
if (!playwrightDir) throw new Error('Playwright is required for public proof verification')
const { chromium } = await import(new URL(`../node_modules/.pnpm/${playwrightDir}/node_modules/playwright/index.mjs`, import.meta.url))
const code = await build({ stdin: { contents: `
import { createDeviceRegistryProofVerifier, DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED } from './packages/materializer/src/device-registry-proof.ts';
import { DEVICE_REGISTRY_METERED_VERIFIER_SHA256 } from './packages/materializer/src/device-registry-proof-artifact.ts';
import { FuelMeter } from './packages/materializer/src/wasm-sandbox.ts';
globalThis.runPublicProofs = async input => {
  if (DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED !== true) throw new Error('The required public proof profile is disabled');
  const module = await WebAssembly.compile(Uint8Array.from(input.metered));
  const dynamic = await createDeviceRegistryProofVerifier(Uint8Array.from(input.raw));
  const original = WebAssembly.compile;
  let compilationAttempted = false;
  WebAssembly.compile = () => { compilationAttempted = true; throw new Error('Static verification attempted runtime compilation'); };
  try {
    const statically = await createDeviceRegistryProofVerifier(undefined, {precompiledModules: {[DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: module}});
    const results = [];
    for (const fixture of input.fixtures) {
      const proof = {receipt: Uint8Array.from(fixture.receipt), journal: Uint8Array.from(fixture.journal)};
      const meters = [new FuelMeter(2000000), new FuelMeter(2000000)];
      for (const [index, verifier] of [dynamic, statically].entries()) {
        const result = verifier.verify(proof, fixture.expected, {fuel: meters[index], maxMemoryBytes: 16 * 1024 * 1024});
        if (JSON.stringify(result) !== JSON.stringify(fixture.expected) || result.valid !== true) throw new Error('Wrong authenticated statement');
        let memoryRejected = false;
        try { verifier.verify(proof, fixture.expected, {maxMemoryBytes: 8 * 1024 * 1024}); }
        catch (error) { if (!String(error).includes('DEVICE_PROOF_MEMORY_LIMIT')) throw error; memoryRejected = true; }
        if (!memoryRejected) throw new Error('Undersized memory budget was accepted');
      }
      if (meters[0].used <= 100 || meters[0].exhausted || meters[0].used !== meters[1].used) throw new Error('Nondeterministic or absent proof metering');
      results.push({fixture: fixture.name, authenticated: true, fuelUsed: meters[0].used, receiptBytes: proof.receipt.length});
    }
    if (compilationAttempted || results.length !== 2) throw new Error('Public proof qualification incomplete');
    return {profileSupported: true, staticCompilationAttempted: compilationAttempted, results};
  } finally { WebAssembly.compile = original; }
};
`, loader: 'ts', resolveDir: root }, bundle: true, format: 'esm', platform: 'browser', write: false, logLevel: 'error' })
const browser = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {})
try {
  const page = await browser.newPage()
  await page.route('https://chronolog-proof.test/**', route => route.fulfill(route.request().url().endsWith('probe.js')
    ? { body: code.outputFiles[0].text, contentType: 'text/javascript' }
    : { body: '<!doctype html><script type="module" src="/probe.js"></script>', contentType: 'text/html' }))
  await page.goto('https://chronolog-proof.test/')
  await page.waitForFunction(() => typeof globalThis.runPublicProofs === 'function', null, { timeout: 60000 })
  console.log(JSON.stringify({ browser: 'Chromium', version: browser.version(), ...await page.evaluate(data => globalThis.runPublicProofs(data), input) }))
} finally { await browser.close() }
