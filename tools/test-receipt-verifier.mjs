// Checks the committed process receipts with the pinned checker in Node, Chromium and workerd
// (test/receipt-verifier). Every proof in proofs/wasi/fixtures/proofs takes part.
//
//   node tools/test-receipt-verifier.mjs     CHRONOLOG_WORKERD: the workerd binary, when it is no dependency
//
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { setTimeout, clearTimeout } from 'node:timers'
import { copyFile, mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL, URL } from 'node:url'
import { build } from 'esbuild'
import { chromium } from '@playwright/test'
import { Buffer } from 'node:buffer'
import process from 'node:process'
import console from 'node:console'

const root = fileURLToPath(new URL('../', import.meta.url))
const output = `${root}artifacts/receipt-verifier`
const assets = `${root}packages/materializer/assets`
const fixtures = `${root}proofs/wasi/fixtures/proofs`
const sp1Fixtures = `${root}proofs/wasi/fixtures/proofs-sp1`
await mkdir(output, { recursive: true })

const risc0Proofs = await Promise.all((await readdir(fixtures)).sort().map(async name => {
  const proof = JSON.parse(await readFile(`${fixtures}/${name}/proof.json`, 'utf8'))
  return {
    name, profile: /** @type {const} */ ('risc0-wasi/v1'),
    receipt: (await readFile(`${fixtures}/${name}/receipt.bin`)).toString('base64'),
    journal: (await readFile(`${fixtures}/${name}/journal.json`)).toString('base64'),
    ...(proof.engine === 'jet' ? { image: Buffer.from(proof.image, 'hex').toString('base64') } : {}),
  }
}))
const sp1Proofs = await Promise.all((await readdir(sp1Fixtures)).sort().map(async name => ({
  name: `sp1:${name}`, profile: /** @type {const} */ ('sp1-rv64-wasi/v1'),
  receipt: (await readFile(`${sp1Fixtures}/${name}/receipt.bin`)).toString('base64'),
  journal: (await readFile(`${sp1Fixtures}/${name}/journal.json`)).toString('base64'),
  image: (await readFile(`${sp1Fixtures}/${name}/vk.bin`)).toString('base64'),
})))
assert(risc0Proofs.some(p => p.image === undefined) && risc0Proofs.some(p => p.image !== undefined), 'a proof on the reference image and one on a jet')
assert(sp1Proofs.length > 0, 'at least one SP1 Mode B receipt')
const proofs = [...risc0Proofs, ...sp1Proofs]
const input = { proofs }

const entry = `${root}test/receipt-verifier/probe.ts`
for (const platform of /** @type {const} */ (['node', 'browser'])) {
  await build({ entryPoints: [entry], bundle: true, platform, format: 'esm', target: 'es2022', outfile: `${output}/${platform}.mjs` })
}
/** @type {Record<string, import('../test/receipt-verifier/probe.js').ProbeResult>} */
const report = {}
const { probe } = await import(pathToFileURL(`${output}/node.mjs`).href)
report.node = await probe(input)
report.metered = await probe(
  input,
  await globalThis.WebAssembly.compile(await readFile(`${assets}/receipt-verifier-metered.wasm`)),
  await globalThis.WebAssembly.compile(await readFile(`${assets}/sp1-receipt-verifier-metered.wasm`)),
)

const js = await readFile(`${output}/browser.mjs`)
const server = createServer((req, res) => {
  if (req.url === '/probe.mjs') { res.setHeader('content-type', 'text/javascript'); res.end(js) }
  else { res.setHeader('content-type', 'text/html'); res.end('<!doctype html><title>Process receipts</title>') }
})
await new Promise(resolve => server.listen(0, '127.0.0.1', /** @type {() => void} */ (resolve)))
let browser
try {
  browser = await chromium.launch({ executablePath: /** @type {string} */ (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) })
  const page = await browser.newPage()
  await page.goto(`http://127.0.0.1:${/** @type {import('node:net').AddressInfo} */ (server.address()).port}/`)
  report.chromium = await page.evaluate(async input => {
    const { probe } = await import(/** @type {string} */ ('/probe.mjs'))
    return probe(input)
  }, input)
} finally { await browser?.close(); await new Promise(resolve => server.close(resolve)) }

await build({ entryPoints: [`${root}test/receipt-verifier/worker.ts`], bundle: true, platform: 'browser', format: 'esm', target: 'es2022', external: ['./verifier.wasm', './sp1-verifier.wasm'], outfile: `${output}/worker.mjs` })
await copyFile(`${assets}/receipt-verifier-metered.wasm`, `${output}/verifier.wasm`)
await copyFile(`${assets}/sp1-receipt-verifier-metered.wasm`, `${output}/sp1-verifier.wasm`)
await writeFile(`${output}/workerd.capnp`, `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
 services = [(name = "proof", worker = (compatibilityDate = "2026-11-10", modules = [
  (name = "worker.mjs", esModule = embed "worker.mjs"),
  (name = "verifier.wasm", wasm = embed "verifier.wasm"),
  (name = "sp1-verifier.wasm", wasm = embed "sp1-verifier.wasm")
 ]))],
 sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "proof")]
);
`)
// Invoke the native binary: the npm CLI wrapper does not forward control fd 3.
const executable = process.env.CHRONOLOG_WORKERD ?? createRequire(import.meta.url)('workerd').default
const child = spawn(executable, ['serve', `${output}/workerd.capnp`, '--control-fd=3'], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] })
let diagnostics = ''
for (const stream of [child.stdout, child.stderr]) {
  /** @type {import('node:stream').Readable} */ (stream).on('data', b => { diagnostics = (diagnostics + String(b)).slice(-8192) })
}
const exited = new Promise(resolve => { child.once('exit', resolve); child.once('error', resolve) })
try {
  const port = await new Promise((resolve, reject) => {
    const lines = createInterface({ input: /** @type {import('node:stream').Readable} */ (child.stdio[3]) })
    const timeout = setTimeout(() => { lines.close(); reject(new Error(`workerd does not start: ${diagnostics}`)) }, 20000)
    const fail = err => { clearTimeout(timeout); lines.close(); reject(new Error(`workerd: ${err}: ${diagnostics}`)) }
    child.once('error', fail); child.once('exit', fail)
    lines.on('line', line => {
      try {
        const v = JSON.parse(line)
        if (v.event === 'listen' && v.socket === 'http' && Number.isInteger(v.port)) { clearTimeout(timeout); lines.close(); resolve(v.port) }
      } catch { /* Wait for the runtime's actual listener announcement. */ }
    })
  })
  const response = await globalThis.fetch(`http://127.0.0.1:${port}/`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input), signal: globalThis.AbortSignal.timeout(180000) })
  const result = await response.json()
  if (!response.ok) throw new Error(JSON.stringify(result))
  report.workerd = result
} finally {
  child.kill('SIGTERM')
  const timeout = setTimeout(() => child.kill('SIGKILL'), 5000)
  await exited; clearTimeout(timeout)
}
console.log(JSON.stringify(report, null, 2))
for (const [where, { fuel }] of Object.entries(report)) assert.deepEqual(fuel, report.node.fuel, `${where} uses another fuel than Node`)
