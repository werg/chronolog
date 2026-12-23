// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { spawn, execFileSync } from 'node:child_process'
import { createInterface } from 'node:readline'
import { setTimeout, clearTimeout } from 'node:timers'
import { readFile, mkdir, writeFile, copyFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { fileURLToPath, pathToFileURL, URL } from 'node:url'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { build } from 'esbuild'
import { chromium } from '@playwright/test'
import process from 'node:process'
import console from 'node:console'

const root = fileURLToPath(new URL('../', import.meta.url))
const { values } = parseArgs({ options: { package: { type: 'string' } } })
const packageRoot = values.package === undefined ? undefined : resolve(values.package)
const dir = `${root}proofs/sequence/page/fixtures`
const output = `${root}artifacts/sequence-proof${packageRoot ? '-package' : ''}`
const wasmDir = packageRoot ? `${packageRoot}/wasm` : `${root}packages/materializer/assets`
await mkdir(output, { recursive: true })
const getProof = async name => ({ receipt: [...await readFile(`${dir}/${name}.receipt`)], journal: [...await readFile(`${dir}/${name}.journal`)] })
const witness = async name => JSON.parse(await readFile(`${dir}/${name}.json`, 'utf8'))
const requirement = async name => { const w = await witness(name); return { source: w.source, label: w.label, program: JSON.parse(w.program) } }
const records = JSON.parse(await readFile(`${dir}/page-records.expected.json`, 'utf8'))
const input = {
  wasm: [...await readFile(`${wasmDir}/sequence-verifier.wasm`)],
  authentication: await getProof('page-authenticate'), other: await getProof('page-authenticate-other'),
  tally: await getProof('page-tally'), sum: await getProof('page-sum'), authorization: await getProof('page-authorization'), snapshot: await getProof('page-snapshot'),
  unresolved: { receipt: [...await readFile(`${dir}/page-authenticate-unresolved.receipt`)], journal: [...await readFile(`${dir}/page-authenticate.journal`)] },
  facts: (await witness('page-tally')).batches[0].facts.map(f => ({ payload: f.payload, signature: f.signature })),
  requirements: { tally: await requirement('page-tally'), sum: await requirement('page-sum'), authorization: await requirement('page-authorization'), snapshot: await requirement('page-snapshot') },
  expected: { tally: JSON.parse(await readFile(`${dir}/page-tally.expected.json`, 'utf8')), sum: records.sum, authorization: records.authorization, state: records.state, snapshotSalt: records.snapshotSalt },
}
const entry = `${root}test/sequence-proof/probe.ts`
const plugins = packageRoot ? [{
  name: 'packed-sequence-api',
  setup(b) {
    b.onResolve({ filter: /\/(page-sequence-proof|sequence-proof-artifact|wasm-sandbox)\.js$/ }, args =>
      args.importer === entry ? { path: `${packageRoot}/kernel.mjs` } : undefined)
    b.onResolve({ filter: /^@chronolog\/protocol$/ }, args => args.importer.endsWith('/worker.ts') ? { path: `${packageRoot}/signing.mjs` } : undefined)
  },
}] : []
for (const platform of /** @type {const} */ (['node', 'browser'])) {
  await build({ entryPoints: [entry], bundle: true, platform, format: 'esm', target: 'es2022', plugins, outfile: `${output}/${platform}.mjs` })
}
const { probe } = await import(pathToFileURL(`${output}/node.mjs`).href)
const metered = await readFile(`${wasmDir}/sequence-verifier-metered.wasm`)
const report = { node: await probe(input), static: await probe(input, await globalThis.WebAssembly.compile(metered)) }
const js = await readFile(`${output}/browser.mjs`)
const server = createServer((req, res) => {
  if (req.url === '/probe.mjs') { res.setHeader('content-type', 'text/javascript'); res.end(js) }
  else { res.setHeader('content-type', 'text/html'); res.end('<!doctype html><title>Sequence proof qualification</title>') }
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
// Exercise the real blind-host runtime with a statically compiled metered module.
await build({ entryPoints: [`${root}test/sequence-proof/worker.ts`], bundle: true, platform: 'browser', format: 'esm', target: 'es2022', plugins, external: ['./verifier.wasm', './mldsa65.wasm'], outfile: `${output}/worker.mjs` })
await copyFile(`${wasmDir}/sequence-verifier-metered.wasm`, `${output}/verifier.wasm`)
await copyFile(`${root}packages/protocol/wasm/mldsa65.wasm`, `${output}/mldsa65.wasm`)
await writeFile(`${output}/workerd.capnp`, `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
 services = [(name = "proof", worker = (compatibilityDate = "2026-11-10", modules = [
  (name = "worker.mjs", esModule = embed "worker.mjs"),
  (name = "verifier.wasm", wasm = embed "verifier.wasm"),
  (name = "mldsa65.wasm", wasm = embed "mldsa65.wasm")
 ]))],
 sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "proof")]
);
`)
// Invoke the native binary: the npm CLI wrapper does not forward control fd 3.
const executable = process.env.CHRONOLOG_WORKERD ?? createRequire(import.meta.url)('workerd').default
const child = spawn(executable, ['serve', `${output}/workerd.capnp`, '--control-fd=3'], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] })
let diagnostics = ''
;/** @type {import('node:stream').Readable} */ (child.stdout).on('data', b => { diagnostics = (diagnostics + String(b)).slice(-8192) })
;/** @type {import('node:stream').Readable} */ (child.stderr).on('data', b => { diagnostics = (diagnostics + String(b)).slice(-8192) })
const exited = new Promise(resolve => { child.once('exit', resolve); child.once('error', resolve) })
try {
  const port = await new Promise((resolve, reject) => {
    const lines = createInterface({ input: /** @type {import('node:stream').Readable} */ (child.stdio[3]) })
    const timeout = setTimeout(() => { lines.close(); reject(new Error(`Worker startup timeout: ${diagnostics}`)) }, 20000)
    const fail = err => { clearTimeout(timeout); lines.close(); reject(new Error(`Worker startup: ${err}: ${diagnostics}`)) }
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
  report.workerd = { ...result, version: execFileSync(executable, ['--version'], { encoding: 'utf8' }).trim() }
} finally {
  child.kill('SIGTERM')
  const timeout = setTimeout(() => child.kill('SIGKILL'), 5000)
  await exited; clearTimeout(timeout)
}
await writeFile(`${output}/report.json`, `${JSON.stringify(report, null, 2)}\n`)
console.log(JSON.stringify(report, null, 2))
