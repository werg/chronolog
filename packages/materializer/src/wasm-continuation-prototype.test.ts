import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { compileWasmContinuationPrototype } from '../../../tools/prototypes/compile-wasm-continuation.js'
import { runWasmContinuationQuantum, type WasmContinuationProgram } from './wasm-continuation-prototype.js'

const PAGE = 65_536
function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try { module.setFeatures(binaryen.Features.All); return module.emitBinary() } finally { module.dispose() }
}

const LOOP = `(module
  (memory 0 2)
  (func (export "run") (param $n i32) (result i32)
    (local $i i32) (local $sum i32)
    (drop (memory.grow (i32.const 1)))
    (loop $again
      (local.set $sum (i32.add (local.get $sum) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $again (i32.lt_u (local.get $i) (local.get $n))))
    (i32.store (i32.const 0) (memory.size))
    (local.get $sum)))`

async function finish(program: WasmContinuationProgram, allowance: number) {
  let checkpoint: Uint8Array | undefined
  let pauses = 0
  for (let i = 0; i < 256; i++) {
    const outcome = await runWasmContinuationQuantum(program, {
      entry: 'run', args: [9], fuelPolicy: 'lifetime', maxFuel: 100_000, quantumFuel: allowance,
    }, checkpoint)
    expect(outcome.quantumFuelUsed).toBeLessThanOrEqual(allowance + program.maxFuelDebit - 1)
    if (outcome.status === 'returned') return { outcome, pauses }
    checkpoint = outcome.checkpoint
    pauses++
  }
  throw new Error('test quantum bound exceeded')
}

describe('isolated Wasm continuation compiler and codec', () => {
  it.each([
    ['start function', '(module (func $init (unreachable)) (start $init) (func (export "run")))', 'start_function'],
    ['imported memory', '(module (import "env" "memory" (memory 1)) (func (export "run")))', 'import_forbidden:env.memory'],
    ['shared memory', '(module (memory 1 1 shared) (func (export "run")))', 'shared_memory'],
    ['external reference table', '(module (table 1 externref) (func (export "run")))', 'WASM_CONTINUATION_UNSUPPORTED:reference_table'],
    ['passive element segment', '(module (table 1 funcref) (func $f) (elem func $f) (func (export "run") (call $f)))', 'WASM_CONTINUATION_UNSUPPORTED:passive_element_segment'],
  ])('rejects %s before running any guest code', async (_label, wat, error) => {
    await expect(compileWasmContinuationPrototype(wasm(wat), { maxMemoryBytes: PAGE })).rejects.toThrow(error)
  })

  it('instruments ordinary loops and keeps zero-page guest memory separate from its private stack', async () => {
    const program = await compileWasmContinuationPrototype(wasm(LOOP), { maxMemoryBytes: 2 * PAGE, stackMemoryBytes: PAGE })
    const fine = await finish(program, 1)
    const uninterrupted = await finish(program, 100_000)
    expect(fine.pauses).toBeGreaterThan(5)
    expect(uninterrupted.pauses).toBe(0)
    expect(fine.outcome.value).toBe(36)
    expect(fine.outcome.value).toBe(uninterrupted.outcome.value)
    expect(fine.outcome.memory).toEqual(uninterrupted.outcome.memory)
    expect(fine.outcome.globals).toEqual(uninterrupted.outcome.globals)
    expect(fine.outcome.fuelUsed).toBe(uninterrupted.outcome.fuelUsed)
    expect(fine.outcome.memory.length).toBe(PAGE)
    expect(new DataView(fine.outcome.memory.buffer).getInt32(0, true)).toBe(1)
  })

  it('pins compiler settings and restores the caller settings without changing transformed bytes', async () => {
    const bytes = wasm(LOOP)
    const expected = await compileWasmContinuationPrototype(bytes, { maxMemoryBytes: 2 * PAGE, stackMemoryBytes: PAGE })
    const previousIgnore = binaryen.getPassArgument('asyncify-ignore-indirect')
    const previousLevel = binaryen.getOptimizeLevel()
    const previousDebug = binaryen.getDebugInfo()
    try {
      binaryen.setPassArgument('asyncify-ignore-indirect', '1')
      binaryen.setOptimizeLevel(3)
      binaryen.setDebugInfo(true)
      const actual = await compileWasmContinuationPrototype(bytes, { maxMemoryBytes: 2 * PAGE, stackMemoryBytes: PAGE })
      expect(actual).toEqual(expected)
      expect(binaryen.getPassArgument('asyncify-ignore-indirect')).toBe('1')
      expect(binaryen.getOptimizeLevel()).toBe(3)
      expect(binaryen.getDebugInfo()).toBe(true)
    } finally {
      binaryen.setPassArgument('asyncify-ignore-indirect', previousIgnore)
      binaryen.setOptimizeLevel(previousLevel)
      binaryen.setDebugInfo(previousDebug)
    }
  })

  it('treats a full private control-stack memory as an atomic hard failure', async () => {
    const locals = Array.from({ length: 128 }, (_, i) => `(local $v${i} i64)`).join(' ')
    const initialize = Array.from({ length: 128 }, (_, i) =>
      `(local.set $v${i} (i64.add (i64.extend_i32_u (local.get $n)) (i64.const ${i})))`).join('\n')
    let result = '(local.get $child)'
    for (let i = 0; i < 128; i++) result = `(i64.add ${result} (local.get $v${i}))`
    const bytes = wasm(`(module (memory 1 1)
      (func $deep (param $n i32) (result i64) (local $child i64) ${locals}
        ${initialize}
        (if (i32.gt_u (local.get $n) (i32.const 0))
          (then (local.set $child (call $deep (i32.sub (local.get $n) (i32.const 1))))))
        ${result})
      (func (export "run") (result i64) (call $deep (i32.const 80))))`)
    const program = await compileWasmContinuationPrototype(bytes, { maxMemoryBytes: PAGE, stackMemoryBytes: PAGE })
    let checkpoint: Uint8Array | undefined
    let failed = false
    for (let step = 0; step < 256; step++) {
      const before = checkpoint?.slice()
      try {
        const outcome = await runWasmContinuationQuantum(program, {
          entry: 'run', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1,
        }, checkpoint)
        expect(outcome.status).toBe('suspended')
        if (outcome.status !== 'suspended') break
        checkpoint = outcome.checkpoint
      } catch (error) {
        expect(error).toBeInstanceOf(Error)
        expect((error as Error).message).toBe('WASM_CONTINUATION_STACK_EXHAUSTED')
        if (before !== undefined) expect(checkpoint).toEqual(before)
        failed = true
        break
      }
    }
    expect(failed).toBe(true)
  }, 60_000)
})
