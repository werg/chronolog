import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath, URL } from 'node:url'
import console from 'node:console'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { build } from 'esbuild'

// Require the committed ML-DSA/SHAKE STARK receipts and pinned verifier assets.
// The shared probe checks the actual verifier and genuine unresolved receipts.
const root = fileURLToPath(new URL('../', import.meta.url))
const { values } = parseArgs({ options: { 'chromium-executable': { type: 'string' } } })
const executablePath = values['chromium-executable'] ?? process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
const assets = join(root, 'packages/materializer/assets')
const [raw, metered] = await Promise.all(['device-registry-verifier.wasm', 'device-registry-verifier-metered.wasm']
  .map(name => readFile(join(assets, name))))
const fixtures = await Promise.all(['projection', 'admission'].map(async name => {
  const directory = join(root, 'proofs/device-registry/fixtures', name === 'admission' ? 'admission' : '')
  const [receipt, unresolved, journal, expectedBytes] = await Promise.all(['receipt.bin', 'unresolved-receipt.bin', 'journal.json', 'expected.json']
    .map(file => readFile(join(directory, file))))
  assert(receipt.length > 0 && receipt.length <= 1024 * 1024, `${name}: missing or oversized succinct receipt`)
  assert(unresolved.length > 0 && unresolved.length <= 1024 * 1024, `${name}: missing or oversized unresolved receipt`)
  assert(journal.length > 0 && journal.length <= 32768, `${name}: invalid journal size`)
  const expected = JSON.parse(expectedBytes.toString('utf8'))
  assert.deepEqual(JSON.parse(journal.toString('utf8')), expected, `${name}: journal differs from independently replayed fixture`)
  return { name, receipt: [...receipt], unresolved: [...unresolved], journal: [...journal], expected }
}))
const input = { wasm: [...raw], metered: [...metered], fixtures }
const code = await build({ entryPoints: [join(root, 'test/device-registry-proof/probe.ts')],
  bundle: true, format: 'esm', platform: 'browser', target: 'es2022', write: false, logLevel: 'error' })
assert.equal(code.outputFiles.length, 1)
const { chromium } = await import('@playwright/test')
const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) })
try {
  const results = []
  for (const mode of ['dynamic', 'static']) {
    const page = await browser.newPage()
    try {
      await page.route('https://chronolog-proof.test/**', route => route.fulfill(route.request().url().endsWith('/probe.mjs')
        ? { body: code.outputFiles[0].text, contentType: 'text/javascript' }
        : { body: '<!doctype html><title>Chronolog STARK qualification</title>', contentType: 'text/html' }))
      await page.goto('https://chronolog-proof.test/')
      results.push(await page.evaluate(async ({ input, mode }) => {
        const { runProofPlatformProbe } = await import('https://chronolog-proof.test/probe.mjs')
        // The trusted build artifact is compiled before entering the static
        // probe, which forbids all runtime compilation during verification.
        const module = mode === 'static' ? await globalThis.WebAssembly.compile(Uint8Array.from(input.metered)) : undefined
        return runProofPlatformProbe(input, mode, module)
      }, { input, mode }))
    } finally { await page.close() }
  }
  const [dynamic, staticResult] = results
  assert.equal(dynamic.mode, 'dynamic')
  assert.equal(staticResult.mode, 'static')
  assert.equal(staticResult.compilationAttempted, false)
  assert.deepEqual(dynamic.results, staticResult.results, 'Dynamic and static proof results/fuel must match')
  console.log(JSON.stringify({ browser: 'Chromium', version: browser.version(),
    profile: 'risc0-device-registry/v2', modes: ['dynamic', 'static'], staticCompilationAttempted: false,
    fixtures: dynamic.results.map(result => ({ fixture: result.fixture, fuelUsed: result.fuelUsed,
      receiptBytes: result.receiptBytes, journalBytes: result.journalBytes,
      receiptSha256: result.receiptSha256, journalSha256: result.journalSha256 })) }))
} finally { await browser.close() }
