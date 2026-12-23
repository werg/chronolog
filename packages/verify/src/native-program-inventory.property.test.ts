import binaryen from 'binaryen'
import * as fc from 'fast-check'
import { expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { compilePinnedNativeWasmContinuation } from '../../../tools/prototypes/compile-native-wasm-continuation.js'
import { validateNativeContinuationInventory } from '../../../tools/prototypes/native-program-inventory.mjs'

const PAGE = 65_536
function prepare(values: readonly number[]) {
  const source = binaryen.parseText(`(module
    (import "fixture" "ram" (memory 1 3 shared))
    ${values.map((value, index) => `(global (export "constant-${index}") i32 (i32.const ${index}))
      (global (export "slot-${index}") (mut i32) (i32.const ${value}))`).join('\n')}
    (func (export "read") (result i32) (global.get 1)))`)
  let bytes
  try {
    source.setFeatures(binaryen.Features.All)
    bytes = new Uint8Array(source.emitBinary())
  } finally { source.dispose() }
  return compilePinnedNativeWasmContinuation(bytes, {
    expectedSourceHash: bytesToHex(sha256Sync(bytes)), maxMemoryBytes: 2 * PAGE,
    stackMemoryBytes: PAGE, constructorFuelLimit: 1000,
    originalGlobals: values.map((_, i) => ({ internal: 'guest slot ' + i, exported: 'slot-' + i })),
  })
}

it('independently reconstructed control and original aliases select the real engine state', async () => {
  await fc.assert(fc.asyncProperty(fc.array(fc.integer(), { minLength: 1, maxLength: 10 }), async values => {
    const { bytes, inventory, ...manifest } = prepare(values)
    const inspected = validateNativeContinuationInventory(JSON.parse(JSON.stringify(manifest)), bytes)
    expect(inspected).toEqual(inventory)
    const module = new WebAssembly.Module(bytes)
    expect(inspected.imports.map(({ module, name, kind }) => ({ module, name, kind }))).toEqual(WebAssembly.Module.imports(module))
    expect(inspected.exports.map(({ name, kind }) => ({ name, kind }))).toEqual(WebAssembly.Module.exports(module))
    const ram = new WebAssembly.Memory({ initial: 1, maximum: 2, shared: true })
    const fuel = new WebAssembly.Global({ value: 'i64', mutable: true }, 1000n)
    const depth = new WebAssembly.Global({ value: 'i32', mutable: true }, 0)
    let polls = 0
    const guest = new WebAssembly.Instance(module, {
      fixture: { ram }, chronolog_native_continuation: { fuel, depth, poll: () => { polls++ } },
    }).exports
    const global = (name: string) => guest[name] as WebAssembly.Global
    for (const [i, value] of values.entries()) {
      const alias = inspected.mutable[i]!
      expect(alias.internal).toBe('guest slot ' + i)
      expect(global(alias.saved).value).toBe(value)
      global(alias.saved).value = ~value
      expect(global('slot-' + i).value).toBe(~value)
    }
    global(inspected.controls.pollEnabled).value = 1
    expect((guest.read as () => number)()).toBe(~values[0]!)
    expect(polls).toBeGreaterThan(0)
    const stack = guest[manifest.stackExport] as WebAssembly.Memory
    const view = new DataView(stack.buffer)
    view.setUint32(16, 24, true)
    view.setUint32(20, PAGE, true)
    ;(guest.asyncify_start_unwind as (address: number) => void)(16)
    expect(global(inspected.controls.asyncifyState).value).toBe(1)
    expect(global(inspected.controls.asyncifyData).value).toBe(16)
    ;(guest.asyncify_stop_unwind as () => void)()
    expect(global(inspected.controls.asyncifyState).value).toBe(0)
  }), { numRuns: 12, seed: 270_419 })
})

it('never accepts lost, duplicated or misassigned state in decoded manifests', async () => {
  const { bytes, ...manifest } = prepare([1, 2, 3, 4])
  await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: manifest.globals.length - 1 }), fc.integer({ min: 0, max: 3 }),
    async (slot, role) => {
      const other = (slot + 1) % manifest.globals.length
      const globals = [...manifest.globals]
      globals[slot] = globals[other]!
      const mutable = [...manifest.mutable]
      mutable[role] = { ...mutable[role]!, internal: 'wrong slot' }
      const inventory = { ...manifest.inventory,
        controls: { ...manifest.inventory.controls, pollEnabled: manifest.inventory.mutable[role]!.saved } }
      for (const change of [{ globals }, { globals: manifest.globals.filter((_, i) => i !== slot) }, { mutable }, { inventory }]) {
        expect(() => validateNativeContinuationInventory({ ...manifest, ...change }, bytes)).toThrow('NATIVE_INVENTORY_MANIFEST')
      }
    }), { numRuns: 32, seed: 712_144 })
})
