import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { compilePinnedNativeWasmContinuation, type PinnedNativeContinuationProgram } from '../../../tools/prototypes/compile-native-wasm-continuation.js'

const PAGE = 65_536
const hash = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))
function wasm(text: string): Uint8Array<ArrayBuffer> {
  const module = binaryen.parseText(text)
  try { module.setFeatures(binaryen.Features.All); return new Uint8Array(module.emitBinary()) } finally { module.dispose() }
}
function compile(bytes: Uint8Array, originalGlobals?: readonly { internal: string; exported: string }[]) {
  return compilePinnedNativeWasmContinuation(bytes, {
    expectedSourceHash: hash(bytes), maxMemoryBytes: 2 * PAGE, stackMemoryBytes: PAGE,
    constructorFuelLimit: 100_000, ...(originalGlobals === undefined ? {} : { originalGlobals }),
  })
}
function instance(program: PinnedNativeContinuationProgram, memory: WebAssembly.Memory,
  fuel: WebAssembly.Global, depth: WebAssembly.Global, poll: () => void) {
  return new WebAssembly.Instance(new WebAssembly.Module(program.bytes), {
    env: { memory },
    [program.fuelImport.module]: { fuel, depth, poll },
  })
}

describe('pinned native continuation compiler', () => {
  it('charges original constructors to the shared ledger without calling an unregistered poll', () => {
    const bytes = wasm(`(module
      (import "env" "memory" (memory 1 4 shared))
      (func $construct (memory.fill (i32.const 0) (i32.const 7) (i32.const 128)))
      (start $construct)
      (func (export "run") (result i32) (i32.load8_u (i32.const 0))))`)
    const program = compile(bytes)
    expect(program.unpolledStartFunctionIndex).not.toBeNull()
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 2, shared: true })
    const fuel = new WebAssembly.Global({ value: 'i64', mutable: true }, 100_000n)
    const depth = new WebAssembly.Global({ value: 'i32', mutable: true }, 0)
    let polls = 0
    const first = instance(program, memory, fuel, depth, () => { polls++ })
    const constructorCost = 100_000n - BigInt(fuel.value)
    expect(constructorCost).toBeGreaterThan(0n)
    expect(polls).toBe(0)
    expect(depth.value).toBe(0)
    instance(program, memory, fuel, depth, () => { polls++ })
    expect(fuel.value).toBe(100_000n - 2n * constructorCost)
    expect(polls).toBe(0)
    ;(first.exports[program.pollEnabledExport] as WebAssembly.Global).value = 1
    expect((first.exports.run as () => number)()).toBe(7)
    expect(polls).toBeGreaterThan(0)
    fuel.value = constructorCost - 1n
    expect(() => instance(program, memory, fuel, depth, () => { polls++ })).toThrow(WebAssembly.RuntimeError)
    expect(BigInt(fuel.value)).toBeLessThan(0n)
  })

  it('omits only isolated start polls and preserves constructor costs for every exposure path', () => {
    const variants = [
      '',
      '(export "again" (func $construct))',
      '(func (export "again") (call $construct))',
      '(table (export "constructors") 1 funcref) (elem (i32.const 0) $construct)',
    ]
    let expectedCost: bigint | undefined
    for (const [index, extra] of variants.entries()) {
      const program = compile(wasm(`(module
        (import "env" "memory" (memory 1 2 shared))
        (func $construct (memory.fill (i32.const 0) (i32.const 7) (i32.const 128)))
        (start $construct) ${extra})`))
      expect(program.unpolledStartFunctionIndex === null, `exposure ${index}`).toBe(index !== 0)
      const fuel = new WebAssembly.Global({ value: 'i64', mutable: true }, 100_000n)
      const depth = new WebAssembly.Global({ value: 'i32', mutable: true }, 0)
      let polls = 0
      const guest = instance(program, new WebAssembly.Memory({ initial: 1, maximum: 2, shared: true }),
        fuel, depth, () => { polls++ })
      const cost = 100_000n - BigInt(fuel.value)
      expectedCost ??= cost
      expect(cost).toBe(expectedCost)
      expect(depth.value).toBe(0)
      expect(polls).toBe(0)
      ;(guest.exports[program.pollEnabledExport] as WebAssembly.Global).value = 1
      if (index === 1 || index === 2) (guest.exports.again as () => void)()
      if (index === 3) ((guest.exports.constructors as WebAssembly.Table).get(0) as () => void)()
      if (index >= 1 && index <= 3) expect(polls).toBeGreaterThan(0)
    }
  })

  it('meters admitted vector/atomic work and clamps the actual imported memory maximum', () => {
    const program = compile(wasm(`(module
      (import "env" "memory" (memory 1 4 shared))
      (func (export "run") (result i32)
        (v128.store (i32.const 0) (i32x4.add
          (v128.const i32x4 1 2 3 4) (i32x4.splat (i32.const 10))))
        (drop (i32.atomic.rmw.add (i32.const 0) (i32.const 5)))
        (i32.atomic.load (i32.const 0)))
      (func (export "grow") (result i32) (memory.grow (i32.const 1))))`))
    expect(program.maxMemoryBytes).toBe(2 * PAGE)
    const fuel = new WebAssembly.Global({ value: 'i64', mutable: true }, 100_000n)
    const depth = new WebAssembly.Global({ value: 'i32', mutable: true }, 0)
    expect(() => instance(program, new WebAssembly.Memory({ initial: 1, maximum: 4, shared: true }), fuel, depth, () => {}))
      .toThrow(WebAssembly.LinkError)
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 2, shared: true })
    const guest = instance(program, memory, fuel, depth, () => {})
    ;(guest.exports[program.pollEnabledExport] as WebAssembly.Global).value = 1
    expect((guest.exports.run as () => number)()).toBe(16)
    expect(Array.from(new Int32Array(memory.buffer, 0, 4))).toEqual([16, 12, 13, 14])
    expect((guest.exports.grow as () => number)()).toBe(1)
    expect((guest.exports.grow as () => number)()).toBe(-1)
    expect(memory.buffer.byteLength).toBe(2 * PAGE)
    expect(fuel.value).toBeLessThan(100_000n)
    expect(depth.value).toBe(0)
  })

  it('binds original semantic global names through explicit export aliases', () => {
    const bytes = wasm(`(module (import "env" "memory" (memory 1 2 shared))
      (global (export "original-alias") (mut i32) (i32.const 3))
      (func (export "run")))`)
    const first = compile(bytes, [{ internal: 'current_task', exported: 'original-alias' }])
    const other = compile(bytes, [{ internal: 'different_semantics', exported: 'original-alias' }])
    expect(first.mutable[0]?.internal).toBe('current_task')
    expect(first.hash).not.toBe(other.hash)
    expect(() => compile(bytes, [])).toThrow('original_global_map_incomplete')
    expect(() => compile(bytes, [{ internal: 'current_task', exported: 'absent' }])).toThrow('original_global_map')
    expect(() => compilePinnedNativeWasmContinuation(bytes, {
      expectedSourceHash: '0'.repeat(64), maxMemoryBytes: PAGE, stackMemoryBytes: PAGE, constructorFuelLimit: 100,
    })).toThrow('SOURCE_HASH')
  })

  it.each([
    ['vector floating point', '(drop (f32x4.add (v128.const i32x4 0 0 0 0) (v128.const i32x4 0 0 0 0)))', 'native_simd'],
    ['unlowered blocking wait', '(drop (memory.atomic.wait32 (i32.const 0) (i32.const 0) (i64.const -1)))', 'native_atomic_wait_requires_lowering'],
    ['unlowered notification', '(drop (memory.atomic.notify (i32.const 0) (i32.const 1)))', 'native_atomic_notify_requires_lowering'],
  ])('rejects %s instead of silently enlarging the fixture state/host contract', (_name, body, error) => {
    expect(() => compile(wasm(`(module (import "env" "memory" (memory 1 2 shared)) (func (export "run") ${body}))`)))
      .toThrow(error)
  })
})
