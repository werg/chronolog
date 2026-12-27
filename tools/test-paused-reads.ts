/**
 * Devices that pause a step where it lacks content and devices that start it again (docs/WASI_PROCESSES.md, "A step pauses
 * where it lacks content"), in Chromium, Firefox and WebKit, all on one log: each browser is two devices, one of them without
 * `WebAssembly.Suspending`. Each executes every step itself and runs a process of its own. All of them and Node hold the same
 * state, processes (their fuel among it), outputs and reads.
 *
 *   tsx tools/test-paused-reads.ts                  # every browser found
 *   tsx tools/test-paused-reads.ts --require-all    # fails if one is missing or can't pause
 *   tsx tools/test-paused-reads.ts --only webkit
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { chromium, firefox, webkit, type Browser } from '@playwright/test'
import { build } from 'esbuild'
import { createLog, createLogIdentity, LogApplicationSession, MemoryBytesStore, notaryPolicy, type DomainLogGenesis } from '@chronolog/peer-session'
import { createLogServiceHandler, encodeLogWire, openLogServiceHost } from '../packages/peer-session/src/log-service.js'
import { compileWasmContinuation } from '../packages/materializer/src/wasm-continuation-compiler.js'
import { wat } from '../packages/materializer/src/wasi-proc-v3-test-fixture.js'
import { bindReader, known, PRINTED, READER_LIMITS, readerText, runReader } from '../packages/verify/src/paused-reads.fixture.js'
import type { DeviceMethods } from './lib/paused-reads-worker.js'

/** What a device needs to open the log: it is the writer's on another machine. */
export interface PausedReadsLog {
  readonly genesis: DomainLogGenesis
  readonly seeds: { readonly signingSeed: Uint8Array; readonly wrapSeed: Uint8Array }
  readonly descriptorRef: string
}

const { values } = parseArgs({ options: { 'require-all': { type: 'boolean', default: false }, only: { type: 'string' } } })
const workspace = resolve(import.meta.dirname, '..')
const { outputFiles } = await build({ entryPoints: ['tools/lib/paused-reads-worker.ts'], absWorkingDir: workspace, tsconfig: resolve(workspace, 'tsconfig.base.json'),
  bundle: true, format: 'esm', platform: 'browser', target: 'es2022', external: ['module', 'binaryen'], write: false, logLevel: 'error' })
const workerCode = outputFiles[0]!.contents
const materializer = createRequire(join(workspace, 'packages/materializer/package.json'))
const quickjs = await readFile(join(dirname(materializer.resolve('@jitl/quickjs-ng-wasmfile-release-sync/package.json')), 'dist/emscripten-module.wasm'))

/** The device's Worker, and `onDevice` for one method of it at a time. */
const PAGE = `<!doctype html><meta charset="utf-8"><title>Paused reads</title><script>
const worker = new Worker('/worker.js' + location.search, { type: 'module' })
globalThis.onDevice = (method, args) => new Promise((done, fail) => {
  worker.onerror = event => fail(new Error(event.message || 'the Worker did not start'))
  worker.onmessage = ({ data }) => data.error === undefined ? done(data.value) : fail(new Error(data.error))
  worker.postMessage({ method, args })
})
</script>`

const service = openLogServiceHost({ origins: at => at === origin, identity: createLogIdentity(), store: new MemoryBytesStore() })
const handle = createLogServiceHandler(service)
let origin = '', setup = ''
const server = createServer((request, response) => {
  const path = new URL(request.url ?? '/', 'http://localhost').pathname
  void (async () => {
    response.setHeader('Cache-Control', 'no-store')
    if (path.startsWith('/log/')) {
      const chunks: Buffer[] = []
      for await (const chunk of request) chunks.push(Buffer.from(chunk as Uint8Array))
      const headers = new Headers()
      for (const [name, value] of Object.entries(request.headers)) if (value !== undefined) headers.set(name, Array.isArray(value) ? value.join(', ') : value)
      const answer = await handle(new Request(origin + (request.url ?? '/'), { method: request.method ?? 'GET', headers, ...(chunks.length > 0 ? { body: Buffer.concat(chunks) } : {}) }))
      if (answer === null) { response.writeHead(404); response.end(); return }
      answer.headers.forEach((value, name) => response.setHeader(name, value))
      response.writeHead(answer.status)
      response.end(new Uint8Array(await answer.arrayBuffer()))
    } else if (path === '/worker.js') {
      response.setHeader('Content-Type', 'text/javascript')
      response.end(workerCode)
    } else if (path === '/emscripten-module.wasm') {
      response.setHeader('Content-Type', 'application/wasm')
      response.end(quickjs)
    } else if (path === '/setup') response.end(setup)
    else {
      response.setHeader('Content-Type', 'text/html')
      response.end(PAGE)
    }
  })().catch((error: unknown) => { console.error('host:', error); response.writeHead(500); response.end() })
})
server.listen(0, '127.0.0.1')
await once(server, 'listening')
const address = server.address()
assert(address !== null && typeof address !== 'string')
origin = `http://127.0.0.1:${address.port}`

const seeds = { signingSeed: new Uint8Array(32).fill(7), wrapSeed: new Uint8Array(64).fill(8) }, identity = createLogIdentity(seeds)
const genesis = await createLog(service.service, { finality: notaryPolicy(service.service.identity.publicKeyHex, { quietMs: 2_500, intervalMs: 0 }),
  creator: identity, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs'] }] })
const node = await LogApplicationSession.open({ genesis, identity, host: service.service, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, attest: 'all' } })
await node.sync()
const descriptorRef = await bindReader(node, await compileWasmContinuation(wat(readerText()), { ...READER_LIMITS, allowWasi: true, polls: 'io+fuel' }))
setup = encodeLogWire({ genesis, seeds, descriptorRef } satisfies PausedReadsLog)
await runReader(node, descriptorRef, 'first')

type Known = Awaited<ReturnType<typeof known>>
interface Device { readonly name: string; readonly pauses: boolean; readonly call: <M extends keyof DeviceMethods>(method: M, ...args: Parameters<DeviceMethods[M]>) => Promise<Awaited<ReturnType<DeviceMethods[M]>>> }
declare const onDevice: (method: string, args: readonly unknown[]) => Promise<unknown>
const devices: Device[] = [], browsers: Browser[] = [], lines: string[] = []
let failed = false
setTimeout(() => { console.error(`${lines.join('\n')}\nNo end after 5 minutes`); process.exit(1) }, 300_000).unref()
/** The device `name` in a context of its own, or null where the browser can't do what it is to do. */
async function open(browser: Browser, name: string, pauses: boolean): Promise<Device | null> {
  const page = await (await browser.newContext()).newPage()
  page.on('console', message => { if (message.type() === 'error') console.error(`${name}:`, message.text()) })
  await page.goto(origin + (pauses ? '' : '/?starts-again'))
  const call: Device['call'] = async (method, ...args) =>
    await page.evaluate(({ method, args }) => onDevice(method, args), { method, args }) as never
  const can = await call('canPause')
  if (!pauses) assert.equal(can, false)
  return can === pauses ? { name, pauses, call } : null
}
try {
  for (const [name, engine] of Object.entries({ chromium, firefox, webkit })) {
    if (values.only !== undefined && values.only !== name) continue
    let browser: Browser
    try { browser = await engine.launch() } catch (error) {
      lines.push(`${name}: NOT TRIED (${String(error).split('\n')[0]})`)
      failed ||= values['require-all']
      continue
    }
    browsers.push(browser)
    for (const pauses of [true, false]) {
      const device = await open(browser, `${name} ${browser.version()} ${pauses ? 'pauses' : 'starts again'}`, pauses)
      if (device !== null) devices.push(device)
      else {
        lines.push(`${name} ${browser.version()}: pausing NOT TRIED, it has no WebAssembly.Suspending`)
        failed ||= values['require-all']
      }
    }
  }
  // What a step reads lies in each device's store, and once it is opened again no more in its memory
  for (const { call } of devices) { await call('open'); await call('close'); await call('open') }
  await runReader(node, descriptorRef, 'second')
  for (const [i, { name, pauses, call }] of devices.entries()) {
    await call('sync')
    const { pauses: paused, restarts, inWorkers, inSession } = await call('stops')
    lines.push(`${name}: ${paused} pauses, ${restarts} restarts; ${inWorkers} calls in reducer Workers, ${inSession} in the session's`)
    assert.ok(pauses ? paused > 1 && restarts === 0 : paused === 0 && restarts > 1, name)
    assert.ok(inWorkers > 0, `${name}: no step in a reducer Worker`)
    await call('run', `device-${i}`)
  }
  await node.sync()
  const all = await known(node)
  assert.equal(all.processes.length, 2 + devices.length)
  for (const row of all.processes) assert.deepEqual([row.status, row.exitCode, row.stdout, row.fuelUsed], ['exited', 0, PRINTED, all.processes[0]!.fuelUsed])
  const answers = new Map(all.answers.map(([step, ...rest]) => [step, rest]))
  for (const { name, call } of devices) {
    await call('sync')
    const held: Known = await call('known')
    assert.deepEqual([held.state, held.processes], [all.state, all.processes], name)
    // Of the steps it executed since it was opened: `second`, and each device's process
    assert.ok(held.answers.length >= 2 * (devices.length + 1), `${name}: ${held.answers.length} steps`)
    for (const [step, ...rest] of held.answers) assert.deepEqual(rest, answers.get(step), name)
    lines.push(`${name}: same state, ${held.answers.length} steps with the same output and reads`)
  }
  lines.push(`state root ${all.state}, fuel of each process ${JSON.stringify(all.processes[0]!.fuelUsed)}, ${all.processes.length} processes, Node ${process.version}`)
} catch (error) {
  failed = true
  console.error(error)
} finally {
  console.log(lines.join('\n'))
  for (const browser of browsers) await browser.close().catch(() => undefined)
}
if (devices.length === 0) failed = true
// Sessions and browser handles keep the loop alive: exit explicitly.
process.exit(failed ? 1 : 0)
