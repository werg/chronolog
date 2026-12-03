#!/usr/bin/env node
/* global WebAssembly, fetch */
/** Direct metered-WASM qualification. This command never enables the runtime proof profile. */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import console from 'node:console'
import { createHash } from 'node:crypto'
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { createInterface } from 'node:readline'
import { clearTimeout, setTimeout } from 'node:timers'
import { fileURLToPath, pathToFileURL, URL } from 'node:url'
import { parseArgs } from 'node:util'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const artifacts = join(root, 'proofs/device-registry/artifacts')
const { values } = parseArgs({ options: {
  preliminary: { type: 'boolean', default: false },
  receipt: { type: 'string' }, journal: { type: 'string' },
  'admission-receipt': { type: 'string' }, 'admission-journal': { type: 'string' },
  wasm: { type: 'string' }, output: { type: 'string' }, fuel: { type: 'string' },
  'chromium-executable': { type: 'string' }, workerd: { type: 'string' }, 'workerd-package': { type: 'string' },
} })
const mode = values.preliminary ? 'preliminary-rejection' : 'final-receipts'
const output = resolve(values.output ?? join(artifacts, `qualification-${mode}`))
await mkdir(output, { recursive: true })
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const fuel = Number(values.fuel ?? 2_000_000)
assert(Number.isSafeInteger(fuel) && fuel >= 1 && fuel <= 1_000_000_000, 'Invalid fuel-unit budget')
const wasm = await readFile(resolve(values.wasm ?? join(artifacts, 'device-registry-verifier-metered.wasm')))
const artifactSource = await readFile(join(root, 'packages/materializer/src/device-registry-proof-artifact.ts'), 'utf8')
const expectedWasmSha256 = /DEVICE_REGISTRY_METERED_VERIFIER_SHA256 = '([a-f0-9]{64})'/.exec(artifactSource)?.[1]
assert(expectedWasmSha256, 'Missing generated metered verifier SHA-256 pin')
assert.equal(hash(wasm), expectedWasmSha256, 'Verifier does not match the generated metered artifact pin')
const req = createRequire(join(root, 'package.json'))

function declaredMemory(bytes) {
  assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0], 'Invalid WASM header')
  let at = 8
  const u32 = () => {
    let value = 0, shift = 0
    for (let count = 0; count < 5; count++) {
      assert(at < bytes.length, 'Truncated WASM LEB')
      const byte = bytes[at++]
      value += (byte & 127) * 2 ** shift
      if (!(byte & 128)) { assert(value <= 0xffffffff, 'WASM LEB overflow'); return value }
      shift += 7
    }
    throw new Error('Invalid WASM LEB')
  }
  while (at < bytes.length) {
    const section = bytes[at++], size = u32(), end = at + size
    assert(end <= bytes.length, 'Truncated WASM section')
    if (section === 5) {
      assert.equal(u32(), 1, 'Expected exactly one linear memory')
      assert.equal(u32(), 1, 'Expected an explicit unshared wasm32 memory maximum')
      const minPages = u32(), maxPages = u32()
      assert.equal(at, end, 'Unexpected memory section content')
      assert(minPages <= maxPages && maxPages * 65_536 <= 16 * 1024 * 1024, 'Verifier memory profile exceeds 16 MiB')
      return { minPages, maxPages, maxBytes: maxPages * 65_536 }
    }
    at = end
  }
  throw new Error('Verifier memory declaration missing')
}
const memory = declaredMemory(wasm)

async function fixture(label, receiptPath, journalPath) {
  const receipt = await readFile(resolve(receiptPath)), journal = await readFile(resolve(journalPath))
  assert(receipt.length > 1024 && receipt.length <= 1024 * 1024, 'Fixture receipt width is invalid')
  assert(journal.length > 0 && journal.length <= 32 * 1024, 'Fixture journal width is invalid')
  assert.equal(receipt.readUInt32LE(0), 1, 'Fixture must use the pinned succinct receipt encoding')
  if (!values.preliminary) {
    const expectedPath = join(root, 'proofs/device-registry/fixtures', ...(label === 'admission' ? ['admission'] : []), 'expected.json')
    const expected = JSON.parse(await readFile(expectedPath, 'utf8'))
    assert.equal(expected.valid, true, `${label}: positive fixture must prove authorization`)
    assert.deepEqual(JSON.parse(journal.toString('utf8')), expected, `${label}: journal differs from the independently replayed fixture`)
  }
  return { label, receipt: receipt.toString('base64'), journal: journal.toString('base64'),
    receiptSha256: hash(receipt), journalSha256: hash(journal), receiptBytes: receipt.length, journalBytes: journal.length,
    expected: values.preliminary ? 0 : 1 }
}
if (values.preliminary) assert(values.receipt && values.journal, 'Preliminary mode requires an explicit native-checked probe receipt and journal')
const fixtures = [await fixture(values.preliminary ? 'intermediate-claim' : 'registry',
  values.receipt ?? join(artifacts, 'succinct-registry-receipt.bin'), values.journal ?? join(artifacts, 'succinct-registry-journal.json'))]
if (!values.preliminary) {
  fixtures.push(await fixture('admission', values['admission-receipt'] ?? join(artifacts, 'succinct-admission-receipt.bin'),
    values['admission-journal'] ?? join(artifacts, 'succinct-admission-journal.json')))
  assert.notEqual(fixtures[0].receiptSha256, fixtures[1].receiptSha256, 'Both independent final receipt fixtures are required')
  assert.notEqual(fixtures[0].journalSha256, fixtures[1].journalSha256, 'Both independent final journals are required')
}
const input = { mode, fixtures, fuel, memory, expectedWasmSha256,
  maxReceiptBytes: 1024 * 1024, maxJournalBytes: 32 * 1024, instructionsPerFuel: 10_000 }

// This function is copied byte-for-byte into each runtime. It has no ambient
// imports; workerd receives its WebAssembly.Module as a static module binding.
function runRuntime(module, input) {
  const require = (condition, message) => { if (!condition) throw new Error(message) }
  const fromBase64 = value => Uint8Array.from(globalThis.atob(value), char => char.charCodeAt(0))
  require(module instanceof WebAssembly.Module, 'Expected a compiled module')
  require(WebAssembly.Module.imports(module).length === 0, 'Verifier has ambient imports')
  const observations = []
  const fresh = () => {
    const instance = new WebAssembly.Instance(module, {})
    const e = instance.exports
    require(e.memory instanceof WebAssembly.Memory, 'Missing verifier memory')
    require(e.__chronolog_fuel instanceof WebAssembly.Global && typeof e.__chronolog_fuel.value === 'bigint', 'Missing metered i64 fuel')
    require(e.__chronolog_depth instanceof WebAssembly.Global, 'Missing depth counter')
    for (const name of ['chronolog_zk_alloc', 'chronolog_zk_verify', 'chronolog_zk_free']) require(typeof e[name] === 'function', `Missing ${name}`)
    e.__chronolog_fuel.value = BigInt(input.fuel) * BigInt(input.instructionsPerFuel)
    return e
  }
  const call = (e, name, ...args) => { e.__chronolog_depth.value = 0; return e[name](...args) }
  const probe = (label, receipt, journal, expected, lowFuel = false) => {
    const e = fresh(), started = globalThis.performance.now()
    const initialMemoryBytes = e.memory.buffer.byteLength
    let budget = e.__chronolog_fuel.value, receiptPtr = 0, journalPtr = 0, returned = null, trapped = null
    try {
      if (receipt.length) receiptPtr = call(e, 'chronolog_zk_alloc', receipt.length) >>> 0
      if (journal.length) journalPtr = call(e, 'chronolog_zk_alloc', journal.length) >>> 0
      require(!receipt.length || receiptPtr !== 0, `${label}: receipt allocation failed`)
      require(!journal.length || journalPtr !== 0, `${label}: journal allocation failed`)
      const bytes = new Uint8Array(e.memory.buffer)
      bytes.set(receipt, receiptPtr); bytes.set(journal, journalPtr)
      if (lowFuel) { budget = BigInt(input.instructionsPerFuel); e.__chronolog_fuel.value = budget }
      returned = call(e, 'chronolog_zk_verify', receiptPtr, receipt.length, journalPtr, journal.length)
      if (!lowFuel) {
        if (receiptPtr) call(e, 'chronolog_zk_free', receiptPtr, receipt.length)
        if (journalPtr) call(e, 'chronolog_zk_free', journalPtr, journal.length)
      }
    } catch (error) {
      if (e.__chronolog_fuel.value < 0n) trapped = 'fuel_exhausted'
      else throw new Error(`${label}: unexpected verifier trap: ${error.message}`, { cause: error })
    }
    require(lowFuel ? trapped === 'fuel_exhausted' : trapped === null && returned === expected,
      `${label}: expected ${lowFuel ? 'fuel exhaustion' : expected}, got ${returned}/${trapped}`)
    const instructions = budget - e.__chronolog_fuel.value
    const peakMemoryBytes = e.memory.buffer.byteLength
    require(peakMemoryBytes <= input.memory.maxBytes, `${label}: memory maximum exceeded`)
    observations.push({ label, returned, trapped, instructions: instructions.toString(),
      fuelUnits: Number((instructions + BigInt(input.instructionsPerFuel) - 1n) / BigInt(input.instructionsPerFuel)),
      initialMemoryBytes, peakMemoryBytes, elapsedMs: globalThis.performance.now() - started,
      accounting: lowFuel ? 'verification only after allocation' : 'WASM allocation, verification and free; excludes JS and CAS work' })
  }
  for (const fixture of input.fixtures) {
    const receipt = fromBase64(fixture.receipt), journal = fromBase64(fixture.journal)
    probe(`${fixture.label}/statement`, receipt, journal, fixture.expected)
    const changedJournal = journal.slice(); changedJournal[0] ^= 1
    probe(`${fixture.label}/changed-journal`, receipt, changedJournal, 0)
    const changedSeal = receipt.slice(); changedSeal[1024] ^= 1
    probe(`${fixture.label}/changed-seal`, changedSeal, journal, 0)
    probe(`${fixture.label}/truncated`, receipt.subarray(0, receipt.length - 1), journal, 0)
    const trailing = new Uint8Array(receipt.length + 1); trailing.set(receipt)
    probe(`${fixture.label}/trailing`, trailing, journal, 0)
    const view = new DataView(receipt.buffer, receipt.byteOffset, receipt.byteLength)
    const sealWords = Number(view.getBigUint64(4, true)), controlOffset = 12 + sealWords * 4
    require(Number.isSafeInteger(sealWords) && controlOffset + 32 < receipt.length, 'Invalid fixture seal length')
    const changedControl = receipt.slice(); changedControl[controlOffset] ^= 1
    probe(`${fixture.label}/changed-control-id`, changedControl, journal, 0)
    const changedPo2 = receipt.slice(); new DataView(changedPo2.buffer).setUint32(12 + 32 * 4, 19, true)
    probe(`${fixture.label}/wrong-recursion-size`, changedPo2, journal, 0)
    for (const [kind, tag] of [['composite', 0], ['groth16', 2], ['fake', 3]]) {
      const other = receipt.slice(); new DataView(other.buffer).setUint32(0, tag, true)
      probe(`${fixture.label}/${kind}-encoding`, other, journal, 0)
    }
    probe(`${fixture.label}/verification-fuel-exhaustion`, receipt, journal, null, true)
  }
  probe('empty-receipt', new Uint8Array(), fromBase64(input.fixtures[0].journal), 0)
  const nestedComposite = new Uint8Array(4 + 20 * 10_000)
  const nestedView = new DataView(nestedComposite.buffer)
  for (let index = 0; index < 10_000; index++) nestedView.setBigUint64(12 + index * 20, 1n, true)
  probe('deep-composite-preflight', nestedComposite, fromBase64(input.fixtures[0].journal), 0)
  if (input.fixtures.length === 2) probe('cross-fixture-journal', fromBase64(input.fixtures[0].receipt), fromBase64(input.fixtures[1].journal), 0)
  const e = fresh()
  require(call(e, 'chronolog_zk_alloc', 0) === 0, 'Zero allocation must fail')
  require(call(e, 'chronolog_zk_alloc', input.maxReceiptBytes + 1) === 0, 'Oversized allocation must fail')
  const ptr = call(e, 'chronolog_zk_alloc', 4) >>> 0
  require(ptr !== 0, 'Bounds-test allocation failed')
  require(call(e, 'chronolog_zk_verify', ptr, input.maxReceiptBytes + 1, ptr, 4) === 0, 'Receipt byte cap missing')
  require(call(e, 'chronolog_zk_verify', ptr, 4, ptr, input.maxJournalBytes + 1) === 0, 'Journal byte cap missing')
  call(e, 'chronolog_zk_free', ptr, 4)
  const beforeGrow = e.memory.buffer.byteLength
  let growthRejected = false
  try { e.memory.grow(input.memory.maxPages + 1 - beforeGrow / 65_536) } catch { growthRejected = true }
  require(growthRejected && e.memory.buffer.byteLength === beforeGrow, 'Declared memory maximum was not enforced')
  return { observations, bounds: { receiptBytes: input.maxReceiptBytes, journalBytes: input.maxJournalBytes,
    declaredMemoryBytes: input.memory.maxBytes, oversizedAllocationRejected: true, memoryGrowthRejected: true },
    proofAuthorizationQualified: false, finalStatementsVerified: input.mode === 'final-receipts' }
}

const runtimeSource = `export const runRuntime = ${runRuntime.toString()};\n`
await writeFile(join(output, 'runtime-probe.mjs'), runtimeSource)
await writeFile(join(output, 'verifier.wasm'), wasm)
const report = {
  format: 'chronolog-device-registry-runtime-qualification/v1', mode,
  source: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
  dirty: execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim().length > 0,
  wasmSha256: hash(wasm), expectedWasmSha256, wasmBytes: wasm.length, declaredMemory: memory, fuelUnitsAvailable: fuel,
  fixtures: fixtures.map(item => ({ label: item.label, receiptSha256: item.receiptSha256, journalSha256: item.journalSha256,
    receiptBytes: item.receiptBytes, journalBytes: item.journalBytes, expected: item.expected })),
  preliminaryRequirement: values.preliminary ? 'Prepare the intermediate input with the native segment-probe, which verifies its STARK before wrapping an invalid final claim.' : null,
  proofAuthorizationQualified: false,
  scope: 'Direct metered-WASM ABI only; CAS, target policy, accumulated coverage and grant tests remain separate gates.',
  runtimes: [],
}

async function chromiumProbe() {
  let chromium
  try { ({ chromium } = await import('@playwright/test')) } catch {
    const entries = await readdir(join(root, 'node_modules/.pnpm'))
    const found = entries.filter(entry => /^playwright@\d/.test(entry)).sort().at(-1)
    assert(found, 'Playwright is required; a missing browser does not pass qualification')
    ;({ chromium } = await import(pathToFileURL(join(root, 'node_modules/.pnpm', found, 'node_modules/playwright/index.mjs')).href))
  }
  const executablePath = values['chromium-executable'] ?? process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
  const browser = await chromium.launch({ headless: true,
    ...(executablePath ? { executablePath } : {}), args: ['--no-sandbox'] })
  try {
    const page = await browser.newPage()
    await page.route('https://chronolog-zk-qualification.test/**', route => {
      const path = new URL(route.request().url()).pathname
      if (path === '/runtime.mjs') return route.fulfill({ contentType: 'text/javascript', body: runtimeSource })
      if (path === '/verifier.wasm') return route.fulfill({ contentType: 'application/wasm', body: wasm })
      return route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Chronolog proof qualification</title>' })
    })
    await page.goto('https://chronolog-zk-qualification.test/')
    const response = await page.evaluate(async input => {
      const { runRuntime } = await import('https://chronolog-zk-qualification.test/runtime.mjs')
      const bytes = await (await fetch('https://chronolog-zk-qualification.test/verifier.wasm')).arrayBuffer()
      const sha256 = Array.from(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes)), byte => byte.toString(16).padStart(2, '0')).join('')
      if (sha256 !== input.expectedWasmSha256) throw new Error('Browser verifier artifact SHA-256 mismatch')
      const module = await WebAssembly.compile(bytes)
      return runRuntime(module, input)
    }, input)
    return { response, version: browser.version(), staticModule: false }
  } finally { await browser.close() }
}

async function workerdProbe() {
  const executable = values.workerd ? resolve(values.workerd)
    : req(resolve(values['workerd-package'] ?? join(root, 'artifacts/pq-runtime/node_modules/workerd'))).default
  const version = execFileSync(executable, ['--version'], { encoding: 'utf8' }).trim()
  await writeFile(join(output, 'worker.mjs'), `import { runRuntime } from './runtime-probe.mjs';
import verifier from './verifier.wasm';
import verifierBytes from './verifier-bytes.bin';
export default { async fetch(request) {
  let attempted = false;
  const compile = WebAssembly.compile;
  WebAssembly.compile = () => { attempted = true; throw new Error('Dynamic WASM compilation forbidden in this gate'); };
  try {
    const input = await request.json();
    const sha256 = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', verifierBytes)), byte => byte.toString(16).padStart(2, '0')).join('');
    if (sha256 !== input.expectedWasmSha256) throw new Error('Static verifier artifact SHA-256 mismatch');
    return Response.json({ ...runRuntime(verifier, input), dynamicCompilationAttempted: attempted, staticArtifactSha256: sha256 });
  }
  catch (error) { return Response.json({ error: String(error.stack ?? error) }, { status: 500 }); }
  finally { WebAssembly.compile = compile; }
} };
`)
  const config = 'using Workerd = import "/workerd/workerd.capnp";\n' +
    'const config :Workerd.Config = (\n' +
    ' services = [(name = "proof", worker = (compatibilityDate = "2026-11-10", modules = [\n' +
    '  (name = "worker.mjs", esModule = embed "worker.mjs"),\n' +
    '  (name = "runtime-probe.mjs", esModule = embed "runtime-probe.mjs"),\n' +
    '  (name = "./verifier.wasm", wasm = embed "verifier.wasm"),\n' +
    '  (name = "./verifier-bytes.bin", data = embed "verifier.wasm")]))],\n' +
    ' sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "proof")]\n);\n'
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
      const fail = error => { clearTimeout(timer); lines.close(); reject(new Error(`workerd startup failed: ${error}\n${diagnostics}`)) }
      child.once('error', fail); child.once('exit', code => fail(`exit ${code}`))
      lines.on('line', line => {
        try {
          const value = JSON.parse(line)
          if (value.event !== 'listen' || value.socket !== 'http' || !Number.isInteger(value.port)) return
          clearTimeout(timer); lines.close(); resolvePort(value.port)
        } catch { /* Wait for the runtime's listen control message. */ }
      })
    })
    const result = await globalThis.fetch(`http://127.0.0.1:${port}/`, { method: 'POST',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(input), signal: globalThis.AbortSignal.timeout(180_000) })
    const response = await result.json()
    assert.equal(result.status, 200, JSON.stringify(response))
    assert.equal(response.dynamicCompilationAttempted, false)
    assert.equal(response.staticArtifactSha256, expectedWasmSha256)
    return { response, version, staticModule: true }
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM')
    const kill = setTimeout(() => child.kill('SIGKILL'), 5000)
    await exit; clearTimeout(kill)
  }
}

let baseline
for (const [runtime, run] of [
  ['node', async () => ({ response: runRuntime(await WebAssembly.compile(wasm), input), version: process.version, staticModule: false })],
  ['chromium', chromiumProbe], ['workerd', workerdProbe],
]) {
  const started = globalThis.performance.now()
  try {
    const { response, version, staticModule } = await run()
    const deterministic = { observations: response.observations.map(item => { const result = { ...item }; delete result.elapsedMs; return result }), bounds: response.bounds }
    if (baseline) assert.deepEqual(deterministic, baseline, `${runtime}: metering/result/memory differs from Node`)
    else baseline = deterministic
    const responseJson = JSON.stringify(response, null, 2) + '\n'
    await writeFile(join(output, `${runtime}.json`), responseJson)
    report.runtimes.push({ runtime, status: 'passed', version, staticModule, elapsedMs: globalThis.performance.now() - started,
      responseSha256: hash(responseJson), checks: response.observations.length, maximumObservedMemoryBytes: Math.max(...response.observations.map(item => item.peakMemoryBytes)) })
    console.log(`${runtime}: ${mode}, ${response.observations.length} checks passed`)
  } catch (error) {
    report.runtimes.push({ runtime, status: 'failed', error: String(error.stack ?? error) })
    console.error(`${runtime}: failed: ${error.message}`)
  }
  await writeFile(join(output, 'report.json'), JSON.stringify(report, null, 2) + '\n')
}
report.passed = report.runtimes.every(item => item.status === 'passed')
report.finalReceiptsVerified = report.passed && !values.preliminary
await writeFile(join(output, 'report.json'), JSON.stringify(report, null, 2) + '\n')
console.log(`Device proof qualification report: ${join(output, 'report.json')}`)
if (!report.passed) process.exitCode = 1
