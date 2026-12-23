import binaryen from 'binaryen'
import * as fc from 'fast-check'
import { expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { compilePinnedNativeWasmContinuation, type PinnedNativeContinuationProgram } from '../../../tools/prototypes/compile-native-wasm-continuation.js'
import { NATIVE_CONTINUATION_INVENTORY, NATIVE_CONTINUATION_MAX_SOURCE_BYTES } from '../../../tools/prototypes/native-continuation-inventory.js'

const PAGE = 65_536
function prepare(text: string): PinnedNativeContinuationProgram {
  const module = binaryen.parseText(text)
  let bytes: Uint8Array<ArrayBuffer>
  try { module.setFeatures(binaryen.Features.All); bytes = new Uint8Array(module.emitBinary()) } finally { module.dispose() }
  return compilePinnedNativeWasmContinuation(bytes, {
    expectedSourceHash: bytesToHex(sha256Sync(bytes)), maxMemoryBytes: PAGE, stackMemoryBytes: PAGE, constructorFuelLimit: 100_000,
  })
}
function instance(program: PinnedNativeContinuationProgram) {
  const memory = new WebAssembly.Memory({ initial: 1, maximum: 1, shared: true })
  const fuel = new WebAssembly.Global({ value: 'i64', mutable: true }, 100_000n)
  const depth = new WebAssembly.Global({ value: 'i32', mutable: true }, 0)
  const guest = new WebAssembly.Instance(new WebAssembly.Module(program.bytes), {
    env: { memory }, [program.fuelImport.module]: { fuel, depth, poll: () => {} },
  })
  ;(guest.exports[program.pollEnabledExport] as WebAssembly.Global).value = 1
  return { guest, memory, fuel, depth }
}

it('enumerates every engine state surface and names explicit reconstruction obligations', () => {
  const program = prepare(`(module
    (import "env" "memory" (memory 1 4 shared))
    (global $counter (mut i32) (i32.const 5))
    (global $constant i64 (i64.const 99))
    (table (export "__indirect_function_table") 2 2 funcref)
    (func $target (result i32) (global.get $counter))
    (elem (i32.const 1) $target)
    (data (i32.const 32) "state")
    (func (export "run") (result i32) (call_indirect (result i32) (i32.const 1))))`)
  const inventory = program.reconstructionInventory
  expect(inventory.format).toBe(NATIVE_CONTINUATION_INVENTORY)
  expect(program.inventory.format).toBe('chronolog-native-program-inventory/v1')
  expect(program.inventory.controls.asyncifyState).toBe(inventory.asyncifyStateGlobal)
  expect(program.inventory.controls.pollEnabled).toBe(inventory.pollEnabledGlobal)
  expect(inventory.memories).toEqual([
    { role: 'guest', import: { module: 'env', name: 'memory' }, exports: [], minimum: 1, maximum: 1, shared: true },
    { role: 'control', import: null, exports: [program.stackExport], minimum: 1, maximum: 1, shared: false },
  ])
  expect(inventory.globals.filter(item => item.role === 'saved').map(item => item.savedExport)).toEqual(program.globals)
  expect(inventory.globals.filter(item => item.mutable).every(item => item.role === 'saved' || item.role === 'fuel' || item.role === 'depth')).toBe(true)
  expect(inventory.tables).toEqual([{ import: null, exports: ['__indirect_function_table'], minimum: 2, maximum: 2, reconstruction: 'fixed-by-module' }])
  expect(inventory.dataSegments).toEqual([{ bytes: 5, passive: false }])
  expect(inventory.elementSegments).toEqual([{ elements: 1, reconstruction: 'fixed-by-module' }])
  expect(inventory.functions).toContainEqual({ name: 'run', params: [], results: ['i32'] })
  expect(inventory.imports).toEqual(WebAssembly.Module.imports(new WebAssembly.Module(program.bytes)))
  expect(inventory.obligations).toEqual({ executor: 'single', passiveData: 'none', mutableTables: 'refused', references: 'refused',
    exceptions: 'refused', hostFrames: 'adapter-inventory-required', imageGenerations: 'adapter-inventory-required',
    resources: 'adapter-inventory-required', ancestry: 'independent-verification-required' })
  const { guest } = instance(program)
  expect((guest.exports[inventory.asyncifyStateGlobal] as WebAssembly.Global).value).toBe(0)
  expect((guest.exports[inventory.pollEnabledGlobal] as WebAssembly.Global).value).toBe(1)
  expect((guest.exports.run as () => number)()).toBe(5)
})

it('preserves a leading U+FEFF in both parts of a memory import', () => {
  const program = prepare(String.raw`(module (import "\ef\bb\bfenv" "\ef\bb\bfmemory" (memory 1 1 shared))
    (func (export "run") (result i32) (i32.load (i32.const 0))))`)
  const expected = { module: '\uFEFFenv', name: '\uFEFFmemory' }
  expect(program.reconstructionInventory.memories[0]?.import).toEqual(expected)
  expect(program.inventory.imports).toContainEqual({ ...expected, kind: 'memory' })
  expect(WebAssembly.Module.imports(new WebAssembly.Module(program.bytes))).toContainEqual({ ...expected, kind: 'memory' })
})

it('does not present passive data as serialized state or certify arbitrary constructor normalization', () => {
  const program = prepare(`(module (import "env" "memory" (memory 1 1 shared))
    (data $segment "not yet dropped")
    (func $construct
      (memory.init $segment (i32.const 0) (i32.const 0) (i32.const 4))
      (data.drop $segment))
    (start $construct)
    (func (export "run") (result i32) (i32.load (i32.const 0))))`)
  expect(program.inventory.dataSegments).toEqual([{ memory: null, size: 15 }])
  expect(program.reconstructionInventory.dataSegments).toEqual([{ bytes: 15, passive: true }])
  expect(program.reconstructionInventory.obligations.passiveData).toBe('audited-constructor-normalization')
  expect(program.reconstructionInventory.obligations.ancestry).toBe('independent-verification-required')
  expect(() => prepare(`(module (import "env" "memory" (memory 1 1 shared))
    (data $segment "not yet dropped")
    (func (export "run")
      (memory.init $segment (i32.const 0) (i32.const 0) (i32.const 4))
      (data.drop $segment)))`)).toThrow('SEGMENT_LIFETIME')
})

it.each([
  ['mutable table', '(table 1 funcref) (func (export "run") (table.set (i32.const 0) (ref.null func)))', 'native_reference_value'],
  ['reference global', '(global (mut externref) (ref.null extern))', 'mutable_global_type'],
  ['floating global', '(global (mut f64) (f64.const -0))', 'mutable_global_type'],
])('refuses %s instead of silently omitting it from the inventory', (_label, body, code) => {
  expect(() => prepare(`(module (import "env" "memory" (memory 1 1 shared)) ${body})`)).toThrow(code)
})

it('generated complete inventories reconstruct identical state in fresh instances', async () => {
  await fc.assert(fc.asyncProperty(fc.array(fc.integer({ min: -10_000, max: 10_000 }), { minLength: 1, maxLength: 12 }), async values => {
    const globals = values.map((value, index) => `(global $g${index} (mut i32) (i32.const ${value}))`).join('\n')
    const updates = values.map((_value, index) => `(global.set $g${index} (i32.add (global.get $g${index}) (i32.const ${index + 1})))`).join('\n')
    const stores = values.map((_value, index) => `(i32.store (i32.const ${index * 4}) (global.get $g${index}))`).join('\n')
    const program = prepare(`(module (import "env" "memory" (memory 1 1 shared)) ${globals}
      (func (export "run") ${updates} ${stores}))`)
    const warm = instance(program)
    ;(warm.guest.exports.run as () => void)()
    const image = new Uint8Array(warm.memory.buffer).slice()
    const saved = program.globals.map(name => (warm.guest.exports[name] as WebAssembly.Global).value as number)
    const cold = instance(program)
    new Uint8Array(cold.memory.buffer).set(image)
    // Restore only the compiler-declared saved globals and separately shared
    // ledgers. Every mutable global must be covered by exactly one of these.
    program.reconstructionInventory.globals.forEach(item => {
      if (item.role === 'saved') (cold.guest.exports[item.savedExport!] as WebAssembly.Global).value = saved[program.globals.indexOf(item.savedExport!)]!
    })
    cold.fuel.value = warm.fuel.value; cold.depth.value = warm.depth.value
    ;(warm.guest.exports.run as () => void)(); (cold.guest.exports.run as () => void)()
    expect(new Uint8Array(cold.memory.buffer)).toEqual(new Uint8Array(warm.memory.buffer))
    expect(program.globals.map(name => (cold.guest.exports[name] as WebAssembly.Global).value))
      .toEqual(program.globals.map(name => (warm.guest.exports[name] as WebAssembly.Global).value))
    expect(cold.fuel.value).toBe(warm.fuel.value)
  }), { numRuns: 20, seed: 0x494e564e })
})

it('bounds compiler input before hashing, decoding or invoking Binaryen', () => {
  expect(() => compilePinnedNativeWasmContinuation(new Uint8Array(NATIVE_CONTINUATION_MAX_SOURCE_BYTES + 1), {
    expectedSourceHash: '0'.repeat(64), maxMemoryBytes: PAGE, stackMemoryBytes: PAGE, constructorFuelLimit: 1,
  })).toThrow('NATIVE_CONTINUATION_SOURCE_SIZE')
})
