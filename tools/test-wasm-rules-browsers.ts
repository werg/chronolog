/**
 * Cross-browser conformance check for `chronolog-wasm-rules/v3` (docs/WASM_RULES.md,
 * docs/FASTER_PROGRAMS.md Parts A & C): runs every case in `proofs/system/fixtures/rules-corpus.json`
 * (including all 236 SIMD instructions, NaN canonicalization, traps, fuel, and call-depth limits)
 * inside real Chromium, Firefox, and WebKit browser engines through both `instrumentWasmModule`
 * and `compilePausing` (fast, exactTrap, checked, sliced).
 *
 *   node tools/test-wasm-rules-browsers.ts [chromium|firefox|webkit ...]
 */
import './lib/contain-tmp.ts'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { chromium, firefox, webkit } from '@playwright/test'

interface RulesCorpusCase {
  readonly name: string
  readonly wasmBase64: string
  readonly maxFuel: number
  readonly maxMemoryBytes: number
  readonly expected: {
    readonly outcome: string
    readonly exitCode: number | null
    readonly stdout: string
    readonly fuelUsed?: number
    readonly rejectReason?: string
  }
}

interface RulesFailure {
  readonly name: string
  readonly label: string
  readonly expected?: unknown
  readonly got?: unknown
  readonly error?: string
}

interface RulesBrowserGlobal {
  runRulesCase: (c: RulesCorpusCase) => Promise<RulesFailure[]>
}

const ENGINES = { chromium, firefox, webkit }
const requested = process.argv.slice(2).filter(arg => !arg.startsWith('-'))
const corpusPath = fileURLToPath(new URL('../proofs/system/fixtures/rules-corpus.json', import.meta.url))
const corpus = JSON.parse(readFileSync(corpusPath, 'utf8')) as { readonly cases: readonly RulesCorpusCase[] }

const browserEntry = `
import { base64ToBytes } from './packages/canonical/src/index.ts'
import { instrumentWasmModule, PROCESS_MAX_CALL_DEPTH, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WasmModuleRejectedError } from './packages/materializer/src/wasm-instrumentation.ts'
import { compilePausing, PAUSE_MEMORY } from './packages/materializer/src/wasm-pausing.ts'
import { PausingRunner } from './packages/materializer/src/wasm-pausing-run.fixture.ts'

function makeWasiImports(getMem, getFuel, hostWrap = fn => fn()) {
  const stdout = []
  let exitCode = null
  const imports = {
    wasi_snapshot_preview1: {
      fd_write(fd, iovs, count, nwritten) {
        return hostWrap(() => {
          const mem = getMem()
          const dv = new DataView(mem.buffer)
          const u8 = new Uint8Array(mem.buffer)
          let total = 0
          for (let i = 0; i < count; i++) {
            const ptr = dv.getUint32(iovs + i * 8, true)
            const len = dv.getUint32(iovs + i * 8 + 4, true)
            if (fd === 1) for (let j = 0; j < len; j++) stdout.push(u8[ptr + j])
            total += len
          }
          dv.setUint32(nwritten, total, true)
          const fg = getFuel()
          const charge = 1n + (total > 0 ? 1n + BigInt(Math.floor(total / 32768)) : 0n)
          const left = fg.value - charge
          fg.value = left
          if (left < 0n) throw new WebAssembly.RuntimeError('fuel')
          return 0
        })
      },
      proc_exit(code) {
        exitCode = code | 0
        throw new Error('WASM_CORPUS_EXIT')
      },
    },
  }
  return { imports, stdout: () => new TextDecoder().decode(new Uint8Array(stdout)), exitCode: () => exitCode }
}

function runMetered(wasm, maxFuel, maxMemoryBytes) {
  let bytes
  try {
    bytes = instrumentWasmModule(wasm, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: maxMemoryBytes, maxCallDepth: PROCESS_MAX_CALL_DEPTH }).bytes
  } catch (err) {
    if (err instanceof WasmModuleRejectedError) return { outcome: 'module_rejected', exitCode: null, stdout: '', fuelUsed: 0, rejectReason: err.reason }
    throw err
  }
  const box = {}
  const wasi = makeWasiImports(() => box.mem, () => box.fg)
  const inst = new WebAssembly.Instance(new WebAssembly.Module(bytes), wasi.imports)
  box.mem = inst.exports.memory
  box.fg = inst.exports[WASM_FUEL_GLOBAL_EXPORT]
  const dg = inst.exports[WASM_DEPTH_GLOBAL_EXPORT]
  box.fg.value = BigInt(maxFuel)
  dg.value = 0
  try {
    inst.exports._start()
    return { outcome: 'exit', exitCode: 0, stdout: wasi.stdout(), fuelUsed: maxFuel - Number(box.fg.value) }
  } catch (err) {
    if (err instanceof Error && err.message === 'WASM_CORPUS_EXIT') return { outcome: 'exit', exitCode: wasi.exitCode() ?? 0, stdout: wasi.stdout(), fuelUsed: maxFuel - Number(box.fg.value) }
    if (err instanceof WebAssembly.RuntimeError) {
      const left = Number(box.fg.value)
      if (left <= 0) return { outcome: 'fuel_exhausted', exitCode: null, stdout: '', fuelUsed: maxFuel }
      if (dg.value > PROCESS_MAX_CALL_DEPTH) return { outcome: 'stack_exhausted', exitCode: null, stdout: '', fuelUsed: maxFuel - left }
      return { outcome: 'trapped', exitCode: null, stdout: '', fuelUsed: maxFuel - left }
    }
    throw err
  }
}

function runPausing(wasm, maxFuel, maxMemoryBytes, mode) {
  let prog
  try {
    prog = compilePausing(wasm, {
      allowWasiImports: true, allowProcImports: true, memoryMaxBytes: maxMemoryBytes,
      ...(mode === 'exactTrap' ? { exactTrap: true } : {}),
      ...(mode === 'checked' || mode === 'sliced' ? { pages: 'checked' } : {}),
    })
  } catch (err) {
    if (err instanceof WasmModuleRejectedError) return { outcome: 'module_rejected', exitCode: null, stdout: '', fuelUsed: 0, rejectReason: err.reason }
    throw err
  }
  let curExports = null
  const rbox = {}
  const wasi = makeWasiImports(
    () => curExports[PAUSE_MEMORY],
    () => curExports[WASM_FUEL_GLOBAL_EXPORT],
    fn => rbox.runner.host(fn),
  )
  const runner = new PausingRunner(prog, wasi.imports, () => true, [], undefined, mode === 'exactTrap')
  rbox.runner = runner
  const sliceStep = mode === 'sliced' ? 35n : 0n
  try {
    let out = runner.start('_start', [], BigInt(maxFuel), sliceStep > 0n ? BigInt(maxFuel) - sliceStep : -1n, e => { curExports = e })
    while (out.status === 'stopped') {
      const rem = out.exports[WASM_FUEL_GLOBAL_EXPORT].value
      out = runner.resume(out.state, sliceStep > 0n ? rem - sliceStep : -1n, e => { curExports = e })
    }
    const fuelLeft = Number(out.exports[WASM_FUEL_GLOBAL_EXPORT].value)
    if (out.status === 'returned') return { outcome: 'exit', exitCode: 0, stdout: wasi.stdout(), fuelUsed: maxFuel - fuelLeft }
    if (out.status === 'fuel_exhausted') return { outcome: 'fuel_exhausted', exitCode: null, stdout: '', fuelUsed: maxFuel }
    if (out.status === 'stack_exhausted') return { outcome: 'stack_exhausted', exitCode: null, stdout: '', fuelUsed: maxFuel - fuelLeft }
    return { outcome: 'trapped', exitCode: null, stdout: '', fuelUsed: maxFuel - fuelLeft }
  } catch (err) {
    if (err instanceof Error && err.message === 'WASM_CORPUS_EXIT') {
      const fuelLeft = curExports ? Number(curExports[WASM_FUEL_GLOBAL_EXPORT].value) : 0
      return { outcome: 'exit', exitCode: wasi.exitCode() ?? 0, stdout: wasi.stdout(), fuelUsed: maxFuel - fuelLeft }
    }
    throw err
  }
}

globalThis.runRulesCase = async function runRulesCase(c) {
  const failures = []
  const wasm = base64ToBytes(c.wasmBase64)
  const exp = c.expected
  const check = (label, got) => {
    if (got.outcome !== exp.outcome || got.exitCode !== exp.exitCode || got.stdout !== exp.stdout || (exp.outcome === 'module_rejected' ? got.rejectReason !== exp.rejectReason : false)) {
      failures.push({ name: c.name, label, expected: exp, got })
      return
    }
    if ((exp.outcome === 'exit' || exp.outcome === 'fuel_exhausted') && got.fuelUsed !== exp.fuelUsed) {
      failures.push({ name: c.name, label, expected: exp, got })
    }
    if ((exp.outcome === 'trapped' || exp.outcome === 'stack_exhausted') && label !== 'pausing:fast' && label !== 'pausing:checked' && label !== 'pausing:sliced' && got.fuelUsed !== exp.fuelUsed) {
      failures.push({ name: c.name, label, expected: exp, got })
    }
  }
  check('metered', runMetered(wasm, c.maxFuel, c.maxMemoryBytes))
  for (const mode of ['fast', 'exactTrap', 'checked', 'sliced']) {
    check('pausing:' + mode, runPausing(wasm, c.maxFuel, c.maxMemoryBytes, mode))
  }
  return failures
}
`

const root = fileURLToPath(new URL('..', import.meta.url))
const bundled = await build({
  stdin: { contents: browserEntry, resolveDir: root, loader: 'ts' },
  bundle: true,
  write: false,
  format: 'iife',
  platform: 'browser',
  logLevel: 'error',
})

let failed = false
for (const [name, browserType] of Object.entries(ENGINES)) {
  if (requested.length > 0 && !requested.includes(name)) continue
  const browser = name === 'chromium'
    ? await browserType.launch({ channel: 'chromium' }).catch(() => browserType.launch())
    : await browserType.launch()
  try {
    const page = await browser.newPage()
    await page.addScriptTag({ content: bundled.outputFiles[0]!.text })
    const t0 = performance.now()
    const failures: RulesFailure[] = []
    for (const c of corpus.cases) {
      try {
        const res = await page.evaluate(item => (globalThis as unknown as RulesBrowserGlobal).runRulesCase(item), c)
        failures.push(...res)
      } catch (err) {
        failures.push({ name: c.name, label: 'page.evaluate', error: String(err) })
        break
      }
    }
    const ms = (performance.now() - t0).toFixed(0)
    if (failures.length > 0) {
      failed = true
      console.error(`FAIL ${name} (${browser.version()}): ${failures.length} failure(s) in ${corpus.cases.length} cases (${ms} ms)`)
      for (const f of failures.slice(0, 10)) console.error(' ', JSON.stringify(f))
    } else {
      console.log(`PASS ${name} (${browser.version()}): ${corpus.cases.length}/${corpus.cases.length} cases × 5 forms (${ms} ms)`)
    }
  } finally {
    await browser.close()
  }
}
if (failed) process.exit(1)
