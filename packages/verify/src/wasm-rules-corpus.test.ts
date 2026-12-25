/**
 * Shared conformance suite for `chronolog-wasm-rules/v2` (docs/WASM_RULES.md).
 *
 * Executes every case in `proofs/wasi/fixtures/rules-corpus.json` through:
 *   1. TS `instrumentWasmModule`, and `tightenWasmModule`, its form for one-shot runs
 *   2. TS `compilePausing` (fast, exactTrap, checked pages, and sliced stop/resume)
 *   3. `executeWasiProcV3`
 *
 * The Rust `proofs/wasi/host` test `rules_corpus_matches_all_ts_engines` runs the exact same JSON
 * file through `chronolog-wasi-proof-core::reference::run` (`meter.rs` + `wasmi` with SIMD).
 */
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { base64ToBytes } from '@chronolog/canonical'
import {
  instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WasmModuleRejectedError,
} from '@chronolog/materializer'
import { compilePausing, PAUSE_MEMORY } from '../../materializer/src/wasm-pausing.js'
import { tightenWasmModule } from '../../materializer/src/wasm-tight.js'
import { WASM_RULES_VERSION } from '../../materializer/src/wasm-rules.js'
import { PausingRunner } from '../../materializer/src/wasm-pausing-run.fixture.js'

interface CorpusCase {
  readonly name: string
  readonly wasmBase64: string
  readonly maxFuel: number
  readonly maxMemoryBytes: number
  readonly expected: {
    readonly outcome: 'exit' | 'fuel_exhausted' | 'stack_exhausted' | 'trapped' | 'module_rejected'
    readonly exitCode: number | null
    readonly stdout: string
    readonly fuelUsed: number
    readonly rejectReason?: string
  }
}

const corpus = JSON.parse(
  readFileSync(new URL('../../../proofs/wasi/fixtures/rules-corpus.json', import.meta.url), 'utf8'),
) as { readonly rules: string; readonly cases: readonly CorpusCase[] }

function makeWasiImports(getMem: () => WebAssembly.Memory, getFuel: () => WebAssembly.Global, hostWrap: <T>(fn: () => T) => T = fn => fn()) {
  const stdout: number[] = []
  let exitCode: number | null = null
  const imports: WebAssembly.Imports = {
    wasi_snapshot_preview1: {
      fd_write: (fd: number, iovs: number, count: number, nwritten: number) => hostWrap(() => {
        const mem = getMem()
        const dv = new DataView(mem.buffer)
        const u8 = new Uint8Array(mem.buffer)
        let total = 0
        for (let i = 0; i < count; i++) {
          const ptr = dv.getUint32(iovs + i * 8, true)
          const len = dv.getUint32(iovs + i * 8 + 4, true)
          if (fd === 1) for (let j = 0; j < len; j++) stdout.push(u8[ptr + j]!)
          total += len
        }
        dv.setUint32(nwritten, total, true)
        const fg = getFuel()
        const charge = 1n + (total > 0 ? 1n + BigInt(Math.floor(total / 32768)) : 0n)
        const left = (fg.value as bigint) - charge
        fg.value = left
        if (left < 0n) throw new WebAssembly.RuntimeError('fuel')
        return 0
      }),
      proc_exit: (code: number) => {
        exitCode = code | 0
        throw new Error('WASM_CORPUS_EXIT')
      },
    },
  }
  return { imports, stdout: () => new TextDecoder().decode(new Uint8Array(stdout)), exitCode: () => exitCode }
}

function runMeteredCase(wasm: Uint8Array, maxFuel: number, maxMemoryBytes: number, instrument: typeof tightenWasmModule = instrumentWasmModule) {
  let bytes: Uint8Array<ArrayBuffer>
  try {
    bytes = instrument(wasm, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: maxMemoryBytes }).bytes
  } catch (err) {
    if (err instanceof WasmModuleRejectedError) {
      return { outcome: 'module_rejected' as const, exitCode: null, stdout: '', fuelUsed: 0, rejectReason: err.reason }
    }
    throw err
  }
  const box: { mem?: WebAssembly.Memory; fg?: WebAssembly.Global } = {}
  const wasi = makeWasiImports(() => box.mem!, () => box.fg!)
  const inst = new WebAssembly.Instance(new WebAssembly.Module(bytes), wasi.imports)
  box.mem = inst.exports['memory'] as WebAssembly.Memory
  box.fg = inst.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  const fg = box.fg
  const dg = inst.exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  fg.value = BigInt(maxFuel)
  dg.value = 0
  try {
    ;(inst.exports['_start'] as () => void)()
    return { outcome: 'exit' as const, exitCode: 0, stdout: wasi.stdout(), fuelUsed: maxFuel - Number(fg.value as bigint) }
  } catch (err) {
    if (err instanceof Error && err.message === 'WASM_CORPUS_EXIT') return { outcome: 'exit' as const, exitCode: wasi.exitCode() ?? 0, stdout: wasi.stdout(), fuelUsed: maxFuel - Number(fg.value as bigint) }
    if (err instanceof WebAssembly.RuntimeError) {
      const left = Number(fg.value as bigint)
      if (left <= 0) return { outcome: 'fuel_exhausted' as const, exitCode: null, stdout: '', fuelUsed: maxFuel }
      if ((dg.value as number) > 1024) return { outcome: 'stack_exhausted' as const, exitCode: null, stdout: '', fuelUsed: maxFuel - left }
      return { outcome: 'trapped' as const, exitCode: null, stdout: '', fuelUsed: maxFuel - left }
    }
    throw err
  }
}

function runPausingCase(wasm: Uint8Array, maxFuel: number, maxMemoryBytes: number, mode: 'fast' | 'exactTrap' | 'checked' | 'sliced') {
  let prog
  try {
    prog = compilePausing(wasm, {
      allowWasiImports: true, allowProcImports: true, memoryMaxBytes: maxMemoryBytes,
      ...(mode === 'exactTrap' ? { exactTrap: true } : {}),
      ...(mode === 'checked' || mode === 'sliced' ? { pages: 'checked' as const } : {}),
    })
  } catch (err) {
    if (err instanceof WasmModuleRejectedError) {
      return { outcome: 'module_rejected' as const, exitCode: null, stdout: '', fuelUsed: 0, rejectReason: err.reason }
    }
    throw err
  }
  let curExports: Record<string, WebAssembly.ExportValue> | null = null
  const rbox: { runner?: PausingRunner } = {}
  const wasi = makeWasiImports(
    () => curExports![PAUSE_MEMORY] as WebAssembly.Memory,
    () => curExports![WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global,
    fn => rbox.runner!.host(fn),
  )
  const runner = new PausingRunner(prog, wasi.imports, () => true, [], undefined, mode === 'exactTrap')
  rbox.runner = runner
  const sliceStep = mode === 'sliced' ? 35n : 0n
  try {
    let out = runner.start('_start', [], BigInt(maxFuel), sliceStep > 0n ? BigInt(maxFuel) - sliceStep : -1n, e => { curExports = e })
    while (out.status === 'stopped') {
      const left = out.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
      const rem = left.value as bigint
      out = runner.resume(out.state, sliceStep > 0n ? rem - sliceStep : -1n, e => { curExports = e })
    }
    const fuelLeft = Number((out.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint)
    if (out.status === 'returned') {
      return { outcome: 'exit' as const, exitCode: 0, stdout: wasi.stdout(), fuelUsed: maxFuel - fuelLeft }
    }
    if (out.status === 'fuel_exhausted') return { outcome: 'fuel_exhausted' as const, exitCode: null, stdout: '', fuelUsed: maxFuel }
    if (out.status === 'stack_exhausted') return { outcome: 'stack_exhausted' as const, exitCode: null, stdout: '', fuelUsed: maxFuel - fuelLeft }
    return { outcome: 'trapped' as const, exitCode: null, stdout: '', fuelUsed: maxFuel - fuelLeft }
  } catch (err) {
    if (err instanceof Error && err.message === 'WASM_CORPUS_EXIT') {
      const fuelLeft = Number((curExports![WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint)
      return { outcome: 'exit' as const, exitCode: wasi.exitCode() ?? 0, stdout: wasi.stdout(), fuelUsed: maxFuel - fuelLeft }
    }
    throw err
  }
}

describe(`shared Wasm rules conformance corpus (${WASM_RULES_VERSION})`, () => {
  it('matches the active rules version and has at least 15 cases', () => {
    expect(corpus.rules).toBe(WASM_RULES_VERSION)
    expect(corpus.cases.length).toBeGreaterThanOrEqual(15)
  })

  it('charges at most 16 units for code behind a `br_if` or an `if` that does not run', () => {
    const fuel = Object.fromEntries(corpus.cases.filter(c => c.name.startsWith('stretch-')).map(c => [c.name.slice(8), c.expected.fuelUsed]))
    expect(fuel).toEqual({
      'br-if-taken-past-17': 3 + 1, // 17 `nop` and the `end` behind them are a stretch of their own
      'br-if-taken-past-15': 3 + 16 + 1,
      'br-if-not-taken': 3 + 18 + 1,
      'if-skipped': 2 + 1,
      'if-entered': 2 + 31 + 1,
      'several-br-if': 3 + 12 + 1, // the second piece still fits, the third does not
      'br-if-in-dead-code': 4 + 1,
    })
  })

  for (const c of corpus.cases) {
    it(`agrees across metered and all pausing modes for ${c.name}`, () => {
      const wasm = base64ToBytes(c.wasmBase64)
      const metered = runMeteredCase(wasm, c.maxFuel, c.maxMemoryBytes)
      expect(metered).toMatchObject(c.expected)
      expect(runMeteredCase(wasm, c.maxFuel, c.maxMemoryBytes, tightenWasmModule), 'tight').toMatchObject(c.expected)
      for (const mode of ['fast', 'exactTrap', 'checked', 'sliced'] as const) {
        const res = runPausingCase(wasm, c.maxFuel, c.maxMemoryBytes, mode)
        expect(res, `mode=${mode}`).toMatchObject(c.expected)
      }
    })
  }
})
