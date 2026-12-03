#!/usr/bin/env node
/** Require actual new ML-DSA/SHAKE STARK receipts in Node, Chromium and workerd. */
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { execFileSync, spawn } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join, relative, resolve } from 'node:path'
import process from 'node:process'
import { createInterface } from 'node:readline'
import { clearTimeout, setTimeout } from 'node:timers'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { build } from 'esbuild'
import ts from 'typescript'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { values } = parseArgs({ options: {
  build: { type: 'string' }, receipts: { type: 'string' }, output: { type: 'string' },
  'workerd-package': { type: 'string' }, 'chromium-executable': { type: 'string' },
} })
const buildDir = values.build === undefined ? join(root, 'packages/materializer/assets') : resolve(values.build)
const receipts = values.receipts === undefined ? undefined : resolve(values.receipts)
const output = resolve(values.output ?? 'artifacts/device-registry-proof-platforms')
await mkdir(output, { recursive: true })
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const git = args => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
const source = git(['rev-parse', 'HEAD']), sourceTree = git(['rev-parse', 'HEAD^{tree}'])
const initialDirty = git(['status', '--porcelain', '--untracked-files=all']).length > 0
const raw = await readFile(join(buildDir, 'device-registry-verifier.wasm'))
const metered = await readFile(join(buildDir, 'device-registry-verifier-metered.wasm'))
const descriptorPath = join(root, 'packages/materializer/src/device-registry-proof-artifact.ts')
const descriptor = ts.createSourceFile(descriptorPath, await readFile(descriptorPath, 'utf8'), ts.ScriptTarget.Latest, true)
function artifactPin(name) {
  const declarations = descriptor.statements.flatMap(statement => {
    if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const) ||
        !statement.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) return []
    return statement.declarationList.declarations.filter(declaration => ts.isIdentifier(declaration.name) && declaration.name.text === name)
  })
  assert.equal(declarations.length, 1, `Missing or ambiguous verifier pin: ${name}`)
  const value = declarations[0].initializer
  assert(value && ts.isStringLiteral(value) && /^[0-9a-f]{64}$/.test(value.text), `Invalid verifier pin: ${name}`)
  return value.text
}
// Pin checks precede even the unmetered raw-WASM memory measurement.
assert.equal(hash(raw), artifactPin('DEVICE_REGISTRY_VERIFIER_SHA256'), 'Raw verifier differs from the committed descriptor')
assert.equal(hash(metered), artifactPin('DEVICE_REGISTRY_METERED_VERIFIER_SHA256'), 'Metered verifier differs from the committed descriptor')
const fixtures = await Promise.all(['projection', 'admission'].map(async name => {
  const directory = join(root, 'proofs/device-registry/fixtures', name === 'admission' ? 'admission' : '')
  const [receipt, unresolved, journal, independentBytes] = await Promise.all([
    readFile(receipts === undefined ? join(directory, 'receipt.bin') : join(receipts, `${name}.bin`)),
    readFile(receipts === undefined ? join(directory, 'unresolved-receipt.bin') : join(receipts, `${name}-unresolved.bin`)),
    readFile(receipts === undefined ? join(directory, 'journal.json') : join(receipts, `${name}.json`)),
    readFile(join(directory, 'expected.json'), 'utf8'),
  ])
  assert(receipt.length > 0 && receipt.length <= 1024 * 1024, `${name}: missing or oversized succinct receipt`)
  assert(unresolved.length > 0 && unresolved.length <= 1024 * 1024, `${name}: missing or oversized unresolved receipt`)
  assert(journal.length > 0 && journal.length <= 32768, `${name}: invalid journal size`)
  const expected = JSON.parse(journal.toString('utf8'))
  const independent = JSON.parse(independentBytes)
  assert.deepEqual(expected, independent, `${name}: actual journal must match independently replayed fixture`)
  assert.equal(expected.valid, true, `${name}: the positive fixture must prove authorization`)
  return { name, receipt: [...receipt], unresolved: [...unresolved], journal: [...journal], expected }
}))
assert.notEqual(hash(Buffer.from(fixtures[0].receipt)), hash(Buffer.from(fixtures[1].receipt)), 'Two independent real receipt fixtures are required')
assert.notEqual(hash(Buffer.from(fixtures[0].journal)), hash(Buffer.from(fixtures[1].journal)), 'Two independent exact journals are required')
const input = { wasm: [...raw], metered: [...metered], fixtures }
const bundles = {}
for (const [platform, entry, name] of [
  ['node', 'probe.ts', 'node-probe.mjs'], ['browser', 'probe.ts', 'browser-probe.mjs'], ['browser', 'worker.ts', 'worker-probe.mjs'],
]) {
  const result = await build({ entryPoints: [join(root, 'test/device-registry-proof', entry)], bundle: true, write: false,
    format: 'esm', platform, target: 'es2022', external: ['./verifier.wasm'], logLevel: 'error' })
  assert.equal(result.outputFiles.length, 1)
  bundles[name] = result.outputFiles[0].contents
  await writeFile(join(output, name), bundles[name])
}
await copyFile(join(buildDir, 'device-registry-verifier-metered.wasm'), join(output, 'verifier.wasm'))
const report = {
  format: 'chronolog-device-registry-proof-qualification/v2',
  source, sourceTree, dirty: initialDirty,
  artifactSource: values.build === undefined ? 'committed-assets' : 'provided-build-directory',
  receiptSource: receipts === undefined ? 'committed-fixtures' : 'provided-receipt-directory',
  artifactDirectory: relative(root, buildDir),
  receiptDirectory: relative(root, receipts ?? join(root, 'proofs/device-registry/fixtures')),
  receiptProfile: 'risc0-3.1.0-succinct-stark',
  verifierSha256: hash(raw), meteredVerifierSha256: hash(metered),
  runtimes: [], rawVerifier: [],
}

// Linear memories never shrink, so final byteLength records their high-water mark.
const rawModule = await globalThis.WebAssembly.compile(raw)
assert.equal(globalThis.WebAssembly.Module.imports(rawModule).length, 0)
for (const fixture of fixtures) {
  const e = new globalThis.WebAssembly.Instance(rawModule).exports
  const receipt = e.chronolog_zk_alloc(fixture.receipt.length), journal = e.chronolog_zk_alloc(fixture.journal.length)
  assert.ok(receipt && journal)
  new Uint8Array(e.memory.buffer, receipt, fixture.receipt.length).set(fixture.receipt)
  new Uint8Array(e.memory.buffer, journal, fixture.journal.length).set(fixture.journal)
  assert.equal(e.chronolog_zk_verify(receipt, fixture.receipt.length, journal, fixture.journal.length), 1)
  assert.ok(e.memory.buffer.byteLength <= 16 * 1024 * 1024)
  report.rawVerifier.push({ fixture: fixture.name, peakLinearMemoryBytes: e.memory.buffer.byteLength })
}

async function nodeProbe() {
  const api = await import(pathToFileURL(join(output, 'node-probe.mjs')).href)
  const dynamic = await api.runProofPlatformProbe(input, 'dynamic')
  const compiled = await globalThis.WebAssembly.compile(metered)
  const staticResult = await api.runProofPlatformProbe(input, 'static', compiled)
  assert.deepEqual(dynamic.results, staticResult.results)
  return { response: dynamic, version: process.version, staticResponse: staticResult }
}

async function chromiumProbe() {
  const { chromium } = await import('@playwright/test')
  const browser = await chromium.launch({ headless: true,
    ...(values['chromium-executable'] ? { executablePath: values['chromium-executable'] } : {}) })
  try {
    const results = []
    for (const mode of ['dynamic', 'static']) {
      const page = await browser.newPage()
      try {
        await page.route('https://chronolog-zk.test/**', route => route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Chronolog STARK qualification</title>' }))
        await page.route('https://chronolog-zk.test/probe.mjs', route => route.fulfill({ contentType: 'text/javascript', body: Buffer.from(bundles['browser-probe.mjs']) }))
        await page.goto('https://chronolog-zk.test/')
        results.push(await page.evaluate(async ({ data, mode }) => {
          const { runProofPlatformProbe } = await import('https://chronolog-zk.test/probe.mjs')
          const compiled = mode === 'static' ? await globalThis.WebAssembly.compile(Uint8Array.from(data.metered)) : undefined
          return runProofPlatformProbe(data, mode, compiled)
        }, { data: input, mode }))
      } finally { await page.close() }
    }
    const [response, staticResponse] = results
    assert.equal(response.mode, 'dynamic')
    assert.equal(staticResponse.mode, 'static')
    assert.equal(staticResponse.compilationAttempted, false)
    assert.deepEqual(response.results, staticResponse.results)
    return { response, version: browser.version(), staticResponse }
  } finally { await browser.close() }
}

async function workerdProbe() {
  const require = createRequire(join(root, 'package.json'))
  const executable = require(values['workerd-package'] ? resolve(values['workerd-package']) : 'workerd').default
  const version = execFileSync(executable, ['--version'], { encoding: 'utf8' }).trim()
  const config = 'using Workerd = import "/workerd/workerd.capnp";\n' +
    'const config :Workerd.Config = (\n' +
    '  services = [(name = "proof", worker = (compatibilityDate = "2026-11-10", modules = [\n' +
    '    (name = "worker-probe.mjs", esModule = embed "worker-probe.mjs"),\n' +
    '    (name = "verifier.wasm", wasm = embed "verifier.wasm")\n' +
    '  ]))],\n' +
    '  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "proof")]\n);\n'
  const configPath = join(output, 'workerd.capnp')
  await writeFile(configPath, config)
  const child = spawn(executable, ['serve', configPath, '--control-fd=3'], { stdio: ['ignore', 'pipe', 'pipe', 'pipe'] })
  let diagnostics = ''
  const capture = chunk => { diagnostics = (diagnostics + String(chunk)).slice(-16_384) }
  child.stdout.on('data', capture); child.stderr.on('data', capture)
  const exit = new Promise(resolveExit => { child.once('exit', resolveExit); child.once('error', resolveExit) })
  try {
    const port = await new Promise((resolvePort, reject) => {
      const lines = createInterface({ input: child.stdio[3] })
      const timer = setTimeout(() => { lines.close(); reject(new Error(`workerd startup timed out: ${diagnostics}`)) }, 20_000)
      const fail = error => { clearTimeout(timer); lines.close(); reject(new Error(`workerd startup failed: ${error?.message ?? error}\n${diagnostics}`)) }
      child.once('error', fail); child.once('exit', code => fail(`exit ${code}`))
      lines.on('line', line => {
        try {
          const value = JSON.parse(line)
          if (value.event !== 'listen' || value.socket !== 'http' || !Number.isInteger(value.port)) return
          clearTimeout(timer); lines.close(); resolvePort(value.port)
        } catch { /* Wait for the runtime's actual listener announcement. */ }
      })
    })
    const response = await globalThis.fetch(`http://127.0.0.1:${port}/`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(input), signal: globalThis.AbortSignal.timeout(180_000),
    })
    const result = await response.json()
    assert.equal(response.status, 200, JSON.stringify(result))
    return { response: result, version }
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM')
    const timer = setTimeout(() => child.kill('SIGKILL'), 5000)
    await exit; clearTimeout(timer)
  }
}

for (const [runtime, run] of [['node', nodeProbe], ['chromium', chromiumProbe], ['workerd', workerdProbe]]) {
  try {
    const value = await run()
    report.runtimes.push({ runtime, status: 'passed', ...value })
    console.log(`${runtime}: real succinct STARKs and rejection cases passed`)
  } catch (error) {
    report.runtimes.push({ runtime, status: 'failed', error: String(error.stack ?? error) })
    console.error(`${runtime}: ${error.message}`)
  }
}
report.passed = report.runtimes.length === 3 && report.runtimes.every(runtime => runtime.status === 'passed')
if (report.passed) {
  try {
    for (const runtime of report.runtimes.slice(1)) assert.deepEqual(runtime.response.results, report.runtimes[0].response.results)
  } catch (error) { report.passed = false; report.determinismError = String(error) }
}
report.dirty ||= git(['status', '--porcelain', '--untracked-files=all']).length > 0
if (git(['rev-parse', 'HEAD']) !== source) {
  report.passed = false
  report.sourceChanged = true
}
await writeFile(join(output, 'report.json'), JSON.stringify(report, null, 2) + '\n')
if (!report.passed) process.exitCode = 1
