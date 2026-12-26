import { describe, expect, it, vi } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { JetRegistry } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, casRef } from '@chronolog/records'
import {
  assertWasmCompilable, moduleRejection, WASM_COMPILE_BUDGET, wasmCompileCost, WasmCompileBudgetError, wasmFunctionCost,
} from './wasm-compile-budget.js'
import { simdOpInfo } from './wasm-rules.js'
import { WASM_CONTINUATION_COMPILER, precompileWasmContinuation, runWasmContinuationQuantum, WASM_CONTINUATION_TRANSFORM, type WasmContinuationProgram } from './wasm-continuation-prototype.js'
import {
  executeWasiProcV3, validateWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3JetInput,
} from './wasi-proc-v3.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'

const uleb = (n: number): number[] => {
  const out: number[] = []
  do { let b = n & 0x7f; n >>>= 7; if (n !== 0) b |= 0x80; out.push(b) } while (n !== 0)
  return out
}
const section = (id: number, body: number[]): number[] => [id, ...uleb(body.length), ...body]
const name = (s: string): number[] => [...uleb(s.length), ...[...s].map(c => c.charCodeAt(0))]

/**
 * A WASI program whose `_start` has `locals` i32 locals and `blocks` ifs, all after an
 * `unreachable`: an engine compiles dead code without keeping any local's state, so this module
 * compiles in milliseconds even where the budget counts it far over.
 */
function wideProgram(locals: number, blocks: number): Uint8Array<ArrayBuffer> {
  const body = [1, ...uleb(locals), 0x7f, 0x00]
  for (let i = 0; i < blocks; i++) body.push(0x20, 0x00, 0x04, 0x40, 0x0b)
  body.push(0x0b)
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [1, 0x60, 0, 0]),
    ...section(3, [1, 0]),
    ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...name('_start'), 0, 0, ...name('memory'), 2, 0]),
    ...section(10, [1, ...uleb(body.length), ...body]),
  ])
}

describe('the compile budget (locals × control constructs of one function)', () => {
  it('names the first function over the budget with its counts, and passes one under it', () => {
    expect(wasmCompileCost(wideProgram(40_000, 420))).toEqual({ functionIndex: 0, locals: 40_000, blocks: 420 })
    expect(40_000 * 420).toBeGreaterThan(WASM_COMPILE_BUDGET)
    expect(wasmCompileCost(wideProgram(40_000, 419))).toBeNull()
    expect(40_000 * 419).toBeLessThanOrEqual(WASM_COMPILE_BUDGET)
    expect(wasmCompileCost(wideProgram(16, 20_000))).toBeNull()
    // Exactly on the budget passes; one block more is over it.
    expect(wasmCompileCost(wideProgram(4096, 4096))).toBeNull()
    expect(wasmCompileCost(wideProgram(4096, 4097))).toEqual({ functionIndex: 0, locals: 4096, blocks: 4097 })

    const err = (() => { try { assertWasmCompilable(wideProgram(40_000, 420)) } catch (e) { return e } })()
    expect(err).toBeInstanceOf(WasmCompileBudgetError)
    expect(err).toBeInstanceOf(WasmModuleRejectedError)
    expect((err as WasmCompileBudgetError).rejection).toBe('wasi:module_too_complex:function_0:locals_40000:blocks_420')
    expect(moduleRejection(err as WasmCompileBudgetError)).toBe('wasi:module_too_complex:function_0:locals_40000:blocks_420')
  })

  it('counts through every fixed-width SIMD instruction', () => {
    const imm = { none: [], memarg: [4, 0], memarg_lane: [4, 0, 1], v128: Array<number>(16).fill(0x02), shuffle: Array<number>(16).fill(0x04), lane: [1] }
    const each = Array.from({ length: 256 }, (_, op) => ({ op, info: simdOpInfo(op) })).filter(({ info }) => info !== undefined)
    expect(each).toHaveLength(236)
    const simd = (locals: number, blocks: number): Uint8Array => {
      const body = [1, ...uleb(locals), 0x7f, 0x00, ...each.flatMap(({ op, info }) => [0xfd, ...uleb(op), ...imm[info!.imm]])]
      for (let i = 0; i < blocks; i++) body.push(0x02, 0x40, 0x0b)
      body.push(0x0b)
      return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...section(1, [1, 0x60, 0, 0]), ...section(3, [1, 0]), ...section(10, [1, ...uleb(body.length), ...body])])
    }
    expect(wasmFunctionCost(simd(3, 5), 0)).toEqual({ functionIndex: 0, locals: 3, blocks: 5 })
    expect(wasmCompileCost(simd(40_000, 419))).toBeNull()
    expect(wasmCompileCost(simd(40_000, 420))).toEqual({ functionIndex: 0, locals: 40_000, blocks: 420 })
    // Relaxed SIMD is none of a program's
    expect(() => wasmFunctionCost(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...section(1, [1, 0x60, 0, 0]), ...section(3, [1, 0]), ...section(10, [1, 5, 0, 0xfd, 0x80, 0x02, 0x0b])]), 0))
      .toThrow('compile_cost_0xfd_256')
  })

  it('refuses a one-shot run before any engine compiles it, with the jet\'s engine as without it', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = casRef(await cas.put(wideProgram(40_000, 300), [], 'public'))
    const descriptor = validateWasiProcV3Descriptor({
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 65_536, maxFuel: 1_000_000,
    })
    // The instrumented module has more blocks than the source: a fuel charge closes each segment.
    const refused = await executeWasiProcV3({ cas, descriptor, inputs: {}, context: {}, partition: 'public' })
    const rejected = (refused.output as { rejected: string }).rejected
    expect(rejected).toMatch(/^wasi:module_too_complex:function_\d+:locals_40004:blocks_\d+$/)

    let compiled = 0
    const registry = new JetRegistry({ auditSampleRate: 1 })
    registry.register<WasiProcV3JetInput, undefined, unknown>({
      jetId: 'budget-engine', version: '1', profileId: WASI_PROC_V3_PROFILE, programHash: program.slice('cas:sha256-'.length),
      async invoke({ runWithEngine }) {
        const value = await runWithEngine((bytes, imports) => { compiled++; return new WebAssembly.Instance(new WebAssembly.Module(bytes.slice()), imports) })
        return { value, usage: undefined as never, maxCallDepth: 0 }
      },
    })
    const viaJet = await executeWasiProcV3({ cas, descriptor, inputs: {}, context: {}, partition: 'public', jetRegistry: registry })
    expect(viaJet).toEqual(refused)
    expect(compiled).toBe(0)
    expect(registry.diagnostics()).toMatchObject({ quarantined: [] })

    // Under the budget the same program reaches the engine, and stops at its `unreachable`.
    const small = casRef(await cas.put(wideProgram(4_000, 300), [], 'public'))
    expect((await executeWasiProcV3({ cas, descriptor: { ...descriptor, program: small }, inputs: {}, context: {}, partition: 'public' })).output)
      .toEqual({ rejected: 'wasi:trapped' })
  })

  it('retries failed precompilation and shares the successful retry across callers', async () => {
    const bytes = wideProgram(3, 1)
    const program: WasmContinuationProgram = {
      format: WASM_CONTINUATION_TRANSFORM, sourceHash: bytesToHex(sha256Sync(bytes)), moduleHash: bytesToHex(sha256Sync(bytes)), bytes, prepared: bytes, preparedHash: bytesToHex(sha256Sync(bytes)),
      maxMemoryBytes: 65_536, stackMemoryBytes: 65_536, globals: [], entries: [{ name: '_start', params: [], results: [] }],
      maxCounterBytes: 32, profile: { compiler: WASM_CONTINUATION_COMPILER, polls: 'io+fuel' },
    }
    const compile = vi.spyOn(WebAssembly, 'compile').mockRejectedValueOnce(new Error('interrupted'))
    try {
      await expect(precompileWasmContinuation(program)).rejects.toThrow('interrupted')
      const [a, b] = await Promise.all([precompileWasmContinuation(program), precompileWasmContinuation(program)])
      expect(a?.module).toBeInstanceOf(WebAssembly.Module)
      expect(a?.module).toBe(b?.module)
      expect(compile).toHaveBeenCalledTimes(2)
    } finally { compile.mockRestore() }
  })

  it('refuses a continuation program before compiling it', async () => {
    const bytes = wideProgram(40_000, 420)
    const program: WasmContinuationProgram = {
      format: WASM_CONTINUATION_TRANSFORM, sourceHash: bytesToHex(sha256Sync(bytes)), moduleHash: bytesToHex(sha256Sync(bytes)), bytes, prepared: bytes, preparedHash: bytesToHex(sha256Sync(bytes)),
      maxMemoryBytes: 65_536, stackMemoryBytes: 65_536, globals: [], entries: [{ name: '_start', params: [], results: [] }],
      maxCounterBytes: 32, profile: { compiler: WASM_CONTINUATION_COMPILER, polls: 'io+fuel' },
    }
    await expect(precompileWasmContinuation(program)).rejects.toBeInstanceOf(WasmCompileBudgetError)
    const run = runWasmContinuationQuantum(program, { entry: '_start', fuelPolicy: 'lifetime', maxFuel: 1_000, quantumFuel: 1_000 })
    await expect(run).rejects.toBeInstanceOf(WasmCompileBudgetError)
    await expect(run).rejects.toMatchObject({ rejection: 'wasi:module_too_complex:function_0:locals_40000:blocks_420' })
  })
})
