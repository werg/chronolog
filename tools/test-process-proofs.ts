// Checks the proofs in proofs/wasm-native/fixtures with the pinned verifier in Node, Chromium and workerd (test/process-proofs): every one takes part.
//
//   node tools/test-process-proofs.ts     CHRONOLOG_WORKERD: the workerd binary, when it is no dependency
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
import type { ProbeInput, ProbeResult, probe as proofProbe } from '../test/process-proofs/probe.js'

const root = fileURLToPath(new URL('../', import.meta.url))
const output = `${root}artifacts/process-proofs`
const assets = `${root}packages/materializer/assets`
const fixtures = `${root}proofs/wasm-native/fixtures`
await mkdir(output, { recursive: true })

const cases = JSON.parse(await readFile(`${root}proofs/system/cases.json`, 'utf8')) as readonly { readonly name: string; readonly input: { readonly module: string; readonly executables: readonly { readonly module: string }[] } }[]
/** The folder of each begins with its program's name, or with that of a shared case and ends with `-folded`. One that is hidden has beside it what it is known by. */
const proofs = (await Promise.all((await readdir(fixtures)).sort().map(async (name): Promise<ProbeInput['proofs']> => {
  const base64 = async (file: string) => (await readFile(file)).toString('base64'), dir = `${fixtures}/${name}`, there = (file: string) => existsSync(`${dir}/${file}`)
  if (there('list.bin')) return [{ name, proof: await base64(`${dir}/proof.bin`), run: '', list: await base64(`${dir}/list.bin`) }]
  const command = cases.find(c => `${c.name}-folded` === name), at = (module: string) => resolve(root, 'proofs/system/fixtures', module)
  const of = there('program.bin') ? { name, image: await base64(`${dir}/program.bin`) } : { name, module: await base64(command === undefined ? `${root}packages/peer-session/wasm/${name.split('-', 2).join('-')}.wasm` : at(command.input.module)) }
  if (there('meta.json') && there('statement.bin')) return []
  if (there('slices.json')) {
    const { slices } = JSON.parse(await readFile(`${dir}/slices.json`, 'utf8')) as { readonly slices: readonly { readonly run: string; readonly statement?: string }[] }
    return Promise.all(slices.map(async ({ run, statement }, i) => ({ ...of, name: `${name}-${i}`, beside: 3 as const, proof: await base64(`${dir}/proof-${i}.bin`), run: Buffer.from(statement ?? run, 'hex').toString('base64') })))
  }
  return [{
    ...of, ...(name === 'private-balance-last-slice' ? { noRun: true as const } : {}),
    ...(command !== undefined ? { beside: 4 as const, others: await Promise.all(command.input.executables.map(e => e.module).filter(m => m !== command.input.module).map(m => base64(at(m)))) } : name.endsWith('-system') ? { beside: 2 as const } : {}),
    proof: await base64(`${dir}/proof.bin`), run: await base64(`${dir}/run.bin`),
  }]
}))).flat()
assert(proofs.length > 0, 'at least one proof')
const input = { proofs }

const entry = `${root}test/process-proofs/probe.ts`
for (const platform of ['node', 'browser'] as const) {
  await build({ entryPoints: [entry], bundle: true, platform, format: 'esm', target: 'es2022', outfile: `${output}/${platform}.mjs` })
}
const report: Record<string, ProbeResult> = {}
const { probe } = (await import(pathToFileURL(`${output}/node.mjs`).href)) as { probe: typeof proofProbe }
report.node = await probe(input)
report.metered = await probe(input, await WebAssembly.compile(await readFile(`${assets}/wasm-native-checker-metered.wasm`)))

const js = await readFile(`${output}/browser.mjs`)
const server = createServer((req, res) => {
  if (req.url === '/probe.mjs') { res.setHeader('content-type', 'text/javascript'); res.end(js) }
  else { res.setHeader('content-type', 'text/html'); res.end('<!doctype html><title>Process proofs</title>') }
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
    const mod = (await import(probePath)) as { probe: typeof proofProbe }
    return mod.probe(probeInput)
  }, input)
} finally {
  await browser?.close()
  await new Promise<void>(resolveClose => { server.close(() => resolveClose()) })
}

await build({ entryPoints: [`${root}test/process-proofs/worker.ts`], bundle: true, platform: 'browser', format: 'esm', target: 'es2022', external: ['./verifier.wasm'], outfile: `${output}/worker.mjs` })
await copyFile(`${assets}/wasm-native-checker-metered.wasm`, `${output}/verifier.wasm`)
await writeFile(`${output}/workerd.capnp`, `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
 services = [(name = "proof", worker = (compatibilityDate = "2026-11-10", modules = [
  (name = "worker.mjs", esModule = embed "worker.mjs"),
  (name = "verifier.wasm", wasm = embed "verifier.wasm")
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
