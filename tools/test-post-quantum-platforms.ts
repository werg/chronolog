#!/usr/bin/env node
/** Bidirectional ML-DSA-65 / ML-KEM-768 interoperability in Node, Chromium and workerd. */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { execFileSync, spawn } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { createInterface } from 'node:readline'
import type { Readable } from 'node:stream'
import { clearTimeout, setTimeout } from 'node:timers'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { build, type Platform, type Plugin } from 'esbuild'
import type * as Playwright from '@playwright/test'
import type * as PqProbeModule from '../test/post-quantum-platforms/probe.js'

type PlatformResponse = Awaited<ReturnType<typeof PqProbeModule.runPlatformProbe>>

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { values } = parseArgs({
  options: {
    output: { type: 'string' },
    workerd: { type: 'string' },
    'workerd-package': { type: 'string' },
    'chromium-executable': { type: 'string' },
  },
})
const output = resolve(values.output ?? join(root, 'artifacts/post-quantum-platforms'))
await mkdir(output, { recursive: true })
const hash = (bytes: string | Uint8Array): string => createHash('sha256').update(bytes).digest('hex')
const probeEntry = join(root, 'test/post-quantum-platforms/probe.ts')
const req = createRequire(join(root, 'package.json'))
class RuntimeUnavailable extends Error {}

// workerd compiles no wasm at run time: the worker imports mldsa65.wasm as a static `CompiledWasm` module
const mldsaWasm = join(root, 'packages/protocol/wasm/mldsa65.wasm')
const staticWasm: Plugin = {
  name: 'static-mldsa65-wasm',
  setup(b) {
    b.onResolve({ filter: /^@chronolog\/protocol\/mldsa65\.wasm$/ }, () => ({ path: './mldsa65.wasm', external: true }))
  },
}
async function bundle(entry: string, platform: Platform, filename: string): Promise<{ readonly bytes: Uint8Array; readonly sha256: string }> {
  const result = await build({ entryPoints: [entry], bundle: true, write: false, format: 'esm', platform, target: 'es2022', logLevel: 'error', plugins: [staticWasm] })
  assert.equal(result.outputFiles.length, 1)
  const bytes = result.outputFiles[0]!.contents
  await writeFile(join(output, filename), bytes)
  return { bytes, sha256: hash(bytes) }
}
const nodeBundle = await bundle(probeEntry, 'node', 'node-probe.mjs')
const browserBundle = await bundle(probeEntry, 'browser', 'browser-probe.mjs')
const workerBundle = await bundle(join(root, 'test/post-quantum-platforms/worker.ts'), 'browser', 'worker-probe.mjs')
const api = (await import(pathToFileURL(join(output, 'node-probe.mjs')).href)) as typeof PqProbeModule
const fixture = await api.createPlatformFixture()
const fixtureJson = JSON.stringify(fixture, null, 2) + '\n'
await writeFile(join(output, 'fixture.json'), fixtureJson)
const report: {
  readonly format: string
  readonly source: string
  readonly dirty: boolean
  readonly fixtureSha256: string
  readonly bundles: { readonly node: string; readonly chromium: string; readonly workerd: string }
  readonly signing: string
  readonly signingContext: string
  readonly wrapping: string
  readonly runtimes: { readonly runtime: string; readonly status: string; readonly [detail: string]: unknown }[]
  passed?: boolean
} = {
  format: 'chronolog-pq-platform-report/v1',
  source: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
  dirty: execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim().length > 0,
  fixtureSha256: hash(fixtureJson),
  bundles: { node: nodeBundle.sha256, chromium: browserBundle.sha256, workerd: workerBundle.sha256 },
  signing: 'ML-DSA-65',
  signingContext: 'chronolog/ML-DSA-65/v1',
  wrapping: 'hpke-mlkem768-aes256gcm',
  runtimes: [],
}

async function chromiumProbe(): Promise<{ readonly response: PlatformResponse; readonly version: string }> {
  let chromium: Playwright.BrowserType
  try { ({ chromium } = await import('@playwright/test')) }
  catch (error) { throw new RuntimeUnavailable(`Playwright unavailable: ${error instanceof Error ? error.message : String(error)}`) }
  let browser: Playwright.Browser
  try { browser = await chromium.launch({ headless: true, ...(values['chromium-executable'] ? { executablePath: values['chromium-executable'] } : {}) }) }
  catch (error) { throw new RuntimeUnavailable(`Chromium could not start: ${error instanceof Error ? error.message : String(error)}`) }
  try {
    const page = await browser.newPage()
    // A real secure page with an intercepted local module: no external service or local port.
    await page.route('https://chronolog-pq.test/**', route => route.fulfill({ contentType: 'text/html', body: '<!doctype html><meta charset="utf-8"><title>Chronolog PQ qualification</title>' }))
    await page.route('https://chronolog-pq.test/probe.mjs', route => route.fulfill({ contentType: 'text/javascript', body: Buffer.from(browserBundle.bytes) }))
    await page.goto('https://chronolog-pq.test/')
    const response = await page.evaluate(async input => {
      const probeUrl = 'https://chronolog-pq.test/probe.mjs'
      const mod = (await import(probeUrl)) as typeof PqProbeModule
      return mod.runPlatformProbe(input, 'chromium')
    }, fixture)
    return { response, version: browser.version() }
  } finally { await browser.close() }
}

async function workerdProbe(): Promise<{ readonly response: PlatformResponse; readonly version: string }> {
  let executable: string
  // The npm bin wrapper does not forward fd 3. Resolve its exported native binary for control messages.
  try {
    executable = values.workerd
      ? resolve(values.workerd)
      : (req(values['workerd-package'] ? resolve(values['workerd-package']) : 'workerd') as { default: string }).default
  } catch {
    throw new RuntimeUnavailable('workerd unavailable; install the pinned runtime, supply --workerd-package /path/to/package, or --workerd /path/to/native/binary')
  }
  let version: string
  try { version = execFileSync(executable, ['--version'], { encoding: 'utf8' }).trim() }
  catch (error) { throw new RuntimeUnavailable(`workerd could not start: ${error instanceof Error ? error.message : String(error)}`) }
  const config = 'using Workerd = import "/workerd/workerd.capnp";\n'
    + 'const config :Workerd.Config = (\n'
    + '  services = [(name = "probe", worker = (compatibilityDate = "2026-11-10", modules = [(name = "worker-probe.mjs", esModule = embed "worker-probe.mjs"), (name = "./mldsa65.wasm", wasm = embed "mldsa65.wasm")]))],\n'
    + '  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "probe")]\n);\n'
  await writeFile(join(output, 'mldsa65.wasm'), await readFile(mldsaWasm))
  const configPath = join(output, 'workerd.capnp')
  await writeFile(configPath, config)
  const child = spawn(executable, ['serve', configPath, '--control-fd=3'], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] })
  let diagnostics = ''
  const capture = (chunk: Buffer): void => { diagnostics = (diagnostics + String(chunk)).slice(-16_384) }
  ;(child.stdout as Readable).on('data', capture)
  ;(child.stderr as Readable).on('data', capture)
  const exit = new Promise<unknown>(resolveExit => { child.once('exit', resolveExit); child.once('error', resolveExit) })
  try {
    const port = await new Promise<number>((resolvePort, reject) => {
      const lines = createInterface({ input: child.stdio[3] as Readable })
      const timer = setTimeout(() => { lines.close(); reject(new RuntimeUnavailable(`workerd startup timed out: ${diagnostics}`)) }, 20_000)
      const fail = (error: unknown): void => {
        clearTimeout(timer)
        lines.close()
        const msg = error instanceof Error ? error.message : String(error)
        reject(new RuntimeUnavailable(`workerd startup failed: ${msg}\n${diagnostics}`))
      }
      child.once('error', fail)
      child.once('exit', code => fail(`exit ${code}`))
      lines.on('line', line => {
        try {
          const value = JSON.parse(line) as { event?: string; socket?: string; port?: number }
          if (value.event !== 'listen' || value.socket !== 'http' || !Number.isInteger(value.port)) return
          clearTimeout(timer); lines.close(); resolvePort(value.port!)
        } catch { /* Other control messages do not establish readiness. */ }
      })
    })
    const result = await globalThis.fetch(`http://127.0.0.1:${port}/`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(fixture), signal: globalThis.AbortSignal.timeout(30_000),
    })
    const response = (await result.json()) as PlatformResponse
    assert.equal(result.status, 200, JSON.stringify(response))
    return { response, version }
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM')
    const kill = setTimeout(() => child.kill('SIGKILL'), 5000)
    await exit
    clearTimeout(kill)
  }
}

const runtimes: readonly [PqProbeModule.Platform, () => Promise<{ readonly response: PlatformResponse; readonly version: string }>][] = [
  ['node', async () => ({ response: await api.runPlatformProbe(fixture, 'node'), version: process.version })],
  ['chromium', chromiumProbe],
  ['workerd', workerdProbe],
]
for (const [platform, run] of runtimes) {
  try {
    const { response, version } = await run()
    await api.verifyPlatformResponse(fixture, platform, response)
    const responseJson = JSON.stringify(response, null, 2) + '\n'
    await writeFile(join(output, `${platform}-response.json`), responseJson)
    report.runtimes.push({ runtime: platform, status: 'passed', version, checks: [...api.PLATFORM_CHECKS], responseSha256: hash(responseJson) })
    console.log(`${platform}: ML-DSA-65 and ML-KEM-768 bidirectional interoperability passed`)
  } catch (error) {
    const status = error instanceof RuntimeUnavailable ? 'unavailable' : 'failed'
    const msg = error instanceof Error ? error.message : String(error)
    const stack = error instanceof Error ? (error.stack ?? msg) : String(error)
    report.runtimes.push({ runtime: platform, status, error: stack })
    console.error(`${platform}: ${status}: ${msg}`)
  }
}
report.passed = report.runtimes.every(runtime => runtime.status === 'passed')
const reportPath = join(output, 'report.json')
await writeFile(reportPath, JSON.stringify(report, null, 2) + '\n')
console.log(`PQ platform report: ${reportPath}`)
if (!report.passed) process.exitCode = 1
