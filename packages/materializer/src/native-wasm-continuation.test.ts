import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { compilePinnedNativeWasmContinuation, type PinnedNativeContinuationProgram } from '../../../tools/prototypes/compile-native-wasm-continuation.js'
import { inspectNativeContinuationModule, validateNativeContinuationInventory } from '../../../tools/prototypes/native-program-inventory.mjs'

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
  it('reconstructs the prepared ABI and state without running a constructor or importing its host', () => {
    const program = compile(wasm(`(module
      (import "env" "memory" (memory 1 4 shared))
      (import "env" "note" (func $note (param i32)))
      (global $g (export "task") (mut i32) (i32.const 9))
      (table 3 3 funcref) (elem (i32.const 1) $read)
      (data "hello")
      (func $construct (call $note (i32.const 7))
        (memory.init 0 (i32.const 0) (i32.const 0) (i32.const 5)) (data.drop 0))
      (start $construct)
      (func $read (export "read") (param i32) (result i32) (global.get $g)))`),
    [{ internal: 'current_task', exported: 'task' }])
    const { inventory, bytes, ...oldMetadata } = program
    expect(inventory.memories).toEqual([
      { imported: true, shared: true, initial: 1, maximum: 2 },
      { imported: false, shared: false, initial: 1, maximum: 1 },
    ])
    expect(inventory.tables).toEqual([{ initial: 3, maximum: 3, shared: false }])
    expect(inventory.elementSegments).toEqual([{ table: 0, length: 1 }])
    expect(inventory.dataSegments).toEqual([{ memory: null, size: 5 }])
    expect(inventory.imports).toContainEqual({ module: 'env', name: 'note', kind: 'function', type: 'i32->' })
    expect(inventory.exports).toContainEqual(expect.objectContaining({ name: 'read', type: 'i32->i32' }))
    expect(inventory.mutable[0]?.internal).toBe('current_task')
    expect(inventory.start).not.toBeNull()
    expect(validateNativeContinuationInventory(oldMetadata, bytes)).toEqual(inventory)
    expect(validateNativeContinuationInventory(program, bytes)).toEqual(inventory)
    expect(() => validateNativeContinuationInventory({ ...program, stackPages: 2 }, bytes)).toThrow('MANIFEST')
    expect(() => validateNativeContinuationInventory({ ...program, maxMemoryBytes: 4 * PAGE }, bytes)).toThrow('MANIFEST')
    expect(() => validateNativeContinuationInventory({ ...program, pollImport: program.fuelImport }, bytes)).toThrow('MANIFEST')
    expect(() => validateNativeContinuationInventory({ ...program,
      inventory: { ...inventory, dataSegments: [] } }, bytes)).toThrow('MANIFEST')
  })

  it('rejects hidden segment state, memory and tables that fresh instances cannot reconstruct', () => {
    const memory = '(import "env" "memory" (memory 1 2 shared))'
    expect(() => compile(wasm(`(module ${memory} (data "abc")
      (func (export "drop") (data.drop 0)))`))).toThrow('SEGMENT_LIFETIME')
    for (const expose of ['(export "reset" (func $ctor))', '(func (export "reset") (call $ctor))',
      '(table 1 funcref) (elem (i32.const 0) $ctor)']) {
      expect(() => compile(wasm(`(module ${memory} (data "abc") (func $ctor (data.drop 0))
        (start $ctor) ${expose})`))).toThrow('SEGMENT_LIFETIME')
    }
    expect(() => compile(wasm('(module (memory 1 2) (func (export "run")))'))).toThrow('INVENTORY_MEMORY')
    expect(() => compile(wasm(`(module ${memory} (func (export "asyncify_get_state")))`))).toThrow('reserved_export')
    expect(() => inspectNativeContinuationModule(wasm(`(module ${memory}
      (table 1 funcref) (func (table.set 0 (i32.const 0) (table.get 0 (i32.const 0)))))`))).toThrow('TABLE_STATE')
    expect(() => inspectNativeContinuationModule(wasm(`(module ${memory} (table 1 externref))`))).toThrow('TABLE_TYPE')
  })

  it('rejects structurally valid Wasm with missing aliases and substituted ledger imports', () => {
    const program = compile(wasm('(module (import "env" "memory" (memory 1 2 shared)) (func (export "run")))'))
    const damaged = (before: string, after: string): Uint8Array<ArrayBuffer> => {
      const copy = program.bytes.slice()
      const at = Buffer.from(copy).indexOf(before)
      expect(at).toBeGreaterThan(0)
      copy.set(new TextEncoder().encode(after), at)
      expect(WebAssembly.validate(copy)).toBe(true)
      return copy
    }
    expect(() => inspectNativeContinuationModule(damaged('fuel', 'fual'))).toThrow('LEDGER')
    expect(() => inspectNativeContinuationModule(damaged('__chronolog_native_saved_0', 'X'))).toThrow('MISSING_GLOBAL')
    expect(() => inspectNativeContinuationModule(program.bytes.slice(0, -1))).toThrow('MODULE')
    expect(() => inspectNativeContinuationModule(new Uint8Array(new SharedArrayBuffer(PAGE)))).toThrow('BYTE_LIMIT')
    expect(() => inspectNativeContinuationModule(new Uint8Array(64 * 1024 * 1024 + 1))).toThrow('BYTE_LIMIT')
  })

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
