// Checks the committed process receipts with the pinned checker in Node, Chromium and workerd
// (test/receipt-verifier). Every proof in proofs/wasi/fixtures/proofs, proofs-sp1 and proofs/wasm-native/fixtures takes part.
//
//   node tools/test-receipt-verifier.ts     CHRONOLOG_WORKERD: the workerd binary, when it is no dependency
//
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { setTimeout, clearTimeout } from 'node:timers'
import { existsSync } from 'node:fs'
import { copyFile, mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { resolve } from 'node:path'
import { createRequire } from 'node:module'
import type { AddressInfo } from 'node:net'
import type { Readable } from 'node:stream'
import { fileURLToPath, pathToFileURL, URL } from 'node:url'
import { build } from 'esbuild'
import { chromium, type Browser } from '@playwright/test'
import { Buffer } from 'node:buffer'
import process from 'node:process'
import console from 'node:console'
import type { ProbeResult, probe as receiptProbe } from '../test/receipt-verifier/probe.js'

const root = fileURLToPath(new URL('../', import.meta.url))
const output = `${root}artifacts/receipt-verifier`
const assets = `${root}packages/materializer/assets`
const fixtures = `${root}proofs/wasi/fixtures/proofs`
const sp1Fixtures = `${root}proofs/wasi/fixtures/proofs-sp1`
const wasmNativeFixtures = `${root}proofs/wasm-native/fixtures`
await mkdir(output, { recursive: true })

/** A run's journal is its name; a batch's or a chain's is text. */
const journalOf = (dir: string) => readFile(`${dir}/${existsSync(`${dir}/journal.bin`) ? 'journal.bin' : 'journal.json'}`)
/** Every receipt that there has to be. */
const RECEIPTS = [
  ...['bound-code-jet', 'drive-mv-dir-jet', 'notes-jet', 'pipeline', 'pipeline-sealed', 'posix-passing-bytes-jet', 'posix-passing-forked-jet', 'posix-shared-memory-jet', 'private-balance-jet', 'private-notes-jet'].map(n => `proofs/${n}`),
  'proofs-folded/private-history-jet',
  ...['batch-3', 'call-fork', 'chain-3', 'chain-aot-3', 'compile-notes', 'cxx-exceptions', 'drive-cat', 'drive-mv-dir', 'filter-upper', 'fuel-limits', 'heavy-sum-sort', 'notes', 'notes-ref', 'pipe', 'pipeline', 'zk-verify-smoke'].map(n => `proofs-sp1/${n}`),
]
/** Those that are still to be made with the present guests: whoever adds one takes it out here. */
const TODO = new Set<string>([
  'proofs/pipeline-sealed', 'proofs/posix-passing-forked-jet', 'proofs-folded/private-history-jet',
  'proofs-sp1/chain-aot-3', 'proofs-sp1/compile-notes', 'proofs-sp1/heavy-sum-sort', 'proofs-sp1/zk-verify-smoke',
])
const there = new Set((await Promise.all(['proofs', 'proofs-folded', 'proofs-sp1'].map(async of => (await readdir(`${root}proofs/wasi/fixtures/${of}`).catch(() => [])).map(n => `${of}/${n}`)))).flat())
for (const name of RECEIPTS) assert(there.has(name) !== TODO.has(name), there.has(name) ? `${name} is there: take it out of TODO` : `no receipt ${name}`)
for (const name of there) assert(RECEIPTS.includes(name), `unknown receipt ${name}`)
for (const name of TODO) console.log(`todo: no receipt by the present guest yet for ${name}`)
const risc0Proofs = await Promise.all((await readdir(fixtures)).sort().map(async name => {
  const proof = JSON.parse(await readFile(`${fixtures}/${name}/proof.json`, 'utf8')) as { engine?: string; image?: string }
  return {
    name,
    profile: 'risc0-wasi/v1' as const,
    receipt: (await readFile(`${fixtures}/${name}/receipt.bin`)).toString('base64'),
    journal: (await journalOf(`${fixtures}/${name}`)).toString('base64'),
    ...(proof.engine === 'jet' && proof.image !== undefined ? { image: Buffer.from(proof.image, 'hex').toString('base64') } : {}),
  }
}))
const sp1Proofs = await Promise.all((await readdir(sp1Fixtures)).sort().map(async name => ({
  name: `sp1:${name}`,
  profile: 'sp1-rv64-wasi/v1' as const,
  receipt: (await readFile(`${sp1Fixtures}/${name}/receipt.bin`)).toString('base64'),
  journal: (await journalOf(`${sp1Fixtures}/${name}`)).toString('base64'),
  image: (await readFile(`${sp1Fixtures}/${name}/vk.bin`)).toString('base64'),
})))
assert(risc0Proofs.some(p => p.image === undefined) && risc0Proofs.some(p => p.image !== undefined), 'a proof on the reference image and one on a jet')
assert(sp1Proofs.length > 0, 'at least one SP1 Mode B receipt')
const cases = JSON.parse(await readFile(`${root}proofs/system/cases.json`, 'utf8')) as readonly { readonly name: string; readonly input: { readonly module: string; readonly executables: readonly { readonly module: string }[] } }[]
/** The folder of each begins with its program's name, or with that of a shared case and ends with `-folded`. One that is hidden has a commitment beside it. */
const wasmNativeProofs = (await Promise.all((await readdir(wasmNativeFixtures)).sort().map(async name => {
  // A proof for a list of runs says no single one, so no certificate has it: checker/tests/refusals.rs has its tests
  if (name === 'private-balance-folded-batch') return []
  const base64 = async (file: string) => (await readFile(file)).toString('base64'), dir = `${wasmNativeFixtures}/${name}`
  const command = cases.find(c => `${c.name}-folded` === name)
  const program = command === undefined ? `${root}packages/peer-session/wasm/${name.split('-', 2).join('-')}.wasm` : resolve(fixtures, '..', command.input.module)
  const of = {
    name: `wasm-native:${name}`, profile: 'wasm-native/v1' as const,
    ...(existsSync(`${dir}/program.bin`) ? { image: await base64(`${dir}/program.bin`) } : { module: await base64(program) }),
  }
  if (existsSync(`${dir}/slices.json`)) {
    const { slices } = JSON.parse(await readFile(`${dir}/slices.json`, 'utf8')) as { readonly slices: readonly { readonly run: string }[] }
    return Promise.all(slices.map(async ({ run }, i) => ({ ...of, name: `${of.name}-${i}`, beside: 3 as const, receipt: await base64(`${dir}/proof-${i}.bin`), journal: Buffer.from(run, 'hex').toString('base64') })))
  }
  return [{
    ...of, ...(name === 'private-balance-last-slice' ? { noRun: true as const } : {}), ...(command !== undefined ? { beside: 4 as const, others: await Promise.all(command.input.executables.map(e => e.module).filter(m => m !== command.input.module).map(m => base64(resolve(fixtures, '..', m)))) } : name === 'private-balance-system' ? { beside: 2 as const } : {}),
    receipt: await base64(`${dir}/proof.bin`), journal: await base64(`${dir}/run.bin`),
  }]
}))).flat()
assert(wasmNativeProofs.length > 0, 'at least one Wasm-native proof')
const proofs = [...risc0Proofs, ...sp1Proofs, ...wasmNativeProofs]
const input = { proofs }

const entry = `${root}test/receipt-verifier/probe.ts`
for (const platform of ['node', 'browser'] as const) {
  await build({ entryPoints: [entry], bundle: true, platform, format: 'esm', target: 'es2022', outfile: `${output}/${platform}.mjs` })
}
const report: Record<string, ProbeResult> = {}
const { probe } = (await import(pathToFileURL(`${output}/node.mjs`).href)) as { probe: typeof receiptProbe }
report.node = await probe(input)
report.metered = await probe(
  input,
  await globalThis.WebAssembly.compile(await readFile(`${assets}/receipt-verifier-metered.wasm`)),
  await globalThis.WebAssembly.compile(await readFile(`${assets}/sp1-receipt-verifier-metered.wasm`)),
  await globalThis.WebAssembly.compile(await readFile(`${assets}/wasm-native-checker-metered.wasm`)),
)

const js = await readFile(`${output}/browser.mjs`)
const server = createServer((req, res) => {
  if (req.url === '/probe.mjs') { res.setHeader('content-type', 'text/javascript'); res.end(js) }
  else { res.setHeader('content-type', 'text/html'); res.end('<!doctype html><title>Process receipts</title>') }
})
await new Promise<void>(resolveListen => { server.listen(0, '127.0.0.1', resolveListen) })
let browser: Browser | undefined
try {
  const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
  browser = await chromium.launch(executablePath !== undefined ? { executablePath } : {})
  const page = await browser.newPage()
  await page.goto(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`)
  report.chromium = await page.evaluate(async probeInput => {
    const probePath = '/probe.mjs'
    const mod = (await import(probePath)) as { probe: typeof receiptProbe }
    return mod.probe(probeInput)
  }, input)
} finally {
  await browser?.close()
  await new Promise<void>(resolveClose => { server.close(() => resolveClose()) })
}

await build({ entryPoints: [`${root}test/receipt-verifier/worker.ts`], bundle: true, platform: 'browser', format: 'esm', target: 'es2022', external: ['./verifier.wasm', './sp1-verifier.wasm', './wasm-native.wasm'], outfile: `${output}/worker.mjs` })
await copyFile(`${assets}/receipt-verifier-metered.wasm`, `${output}/verifier.wasm`)
await copyFile(`${assets}/sp1-receipt-verifier-metered.wasm`, `${output}/sp1-verifier.wasm`)
await copyFile(`${assets}/wasm-native-checker-metered.wasm`, `${output}/wasm-native.wasm`)
await writeFile(`${output}/workerd.capnp`, `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
 services = [(name = "proof", worker = (compatibilityDate = "2026-11-10", modules = [
  (name = "worker.mjs", esModule = embed "worker.mjs"),
  (name = "verifier.wasm", wasm = embed "verifier.wasm"),
  (name = "sp1-verifier.wasm", wasm = embed "sp1-verifier.wasm"),
  (name = "wasm-native.wasm", wasm = embed "wasm-native.wasm")
 ]))],
 sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "proof")]
);
`)
// Invoke the native binary: the npm CLI wrapper does not forward control fd 3.
const executable = process.env.CHRONOLOG_WORKERD ?? (createRequire(import.meta.url)('workerd') as { default: string }).default
const child = spawn(executable, ['serve', `${output}/workerd.capnp`, '--control-fd=3'], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] })
let diagnostics = ''
for (const stream of [child.stdout, child.stderr]) {
  ;(stream as Readable).on('data', b => { diagnostics = (diagnostics + String(b)).slice(-8192) })
}
const exited = new Promise<unknown>(resolveExit => { child.once('exit', resolveExit); child.once('error', resolveExit) })
try {
  const port = await new Promise<number>((resolvePort, reject) => {
    const lines = createInterface({ input: child.stdio[3] as Readable })
    const timeout = setTimeout(() => { lines.close(); reject(new Error(`workerd does not start: ${diagnostics}`)) }, 20000)
    const fail = (err: unknown): void => { clearTimeout(timeout); lines.close(); reject(new Error(`workerd: ${String(err)}: ${diagnostics}`)) }
    child.once('error', fail); child.once('exit', fail)
    lines.on('line', line => {
      try {
        const v = JSON.parse(line) as { event?: string; socket?: string; port?: number }
        if (v.event === 'listen' && v.socket === 'http' && Number.isInteger(v.port)) { clearTimeout(timeout); lines.close(); resolvePort(v.port!) }
      } catch { /* Wait for the runtime's actual listener announcement. */ }
    })
  })
  const response = await globalThis.fetch(`http://127.0.0.1:${port}/`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input), signal: globalThis.AbortSignal.timeout(180000),
  })
  const result = (await response.json()) as ProbeResult
  if (!response.ok) throw new Error(JSON.stringify(result))
  report.workerd = result
} finally {
  child.kill('SIGTERM')
  const timeout = setTimeout(() => child.kill('SIGKILL'), 5000)
  await exited; clearTimeout(timeout)
}
console.log(JSON.stringify(report, null, 2))
for (const [where, { fuel }] of Object.entries(report)) assert.deepEqual(fuel, report.node.fuel, `${where} uses another fuel than Node`)
