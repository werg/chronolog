import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { segmentsFit } from './wasm-segments.js'

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    return module.emitBinary()
  } finally { module.dispose() }
}

const engineTakes = (bytes: Uint8Array, imports: WebAssembly.Imports = {}): boolean => {
  const module = new WebAssembly.Module(bytes.slice())
  try {
    void new WebAssembly.Instance(module, imports)
    return true
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError) return false
    throw error
  }
}

describe('whether a module\'s segments fit', () => {
  it('is what instantiation finds, to the byte and the slot', () => {
    const cases: [string, boolean][] = [
      ['(memory 1) (data (i32.const 65532) "last")', true],
      ['(memory 1) (data (i32.const 65533) "past")', false],
      ['(memory 1) (data (i32.const 65536) "")', true],
      ['(memory 1) (data (i32.const 65537) "")', false],
      ['(memory 1) (data (i32.const -1) "far")', false],
      ['(memory 1 2) (data (i32.const 65536) "it may grow, later")', false],
      ['(memory 1) (data "used when the program asks, however long")', true],
      ['(memory 1) (data (i32.const 0) "fits") (data (i32.const 65535) "not")', false],
      ['(table 2 funcref) (func $f) (elem (i32.const 0) $f $f)', true],
      ['(table 2 funcref) (func $f) (elem (i32.const 1) $f $f)', false],
      ['(table $a 1 funcref) (table $b 3 funcref) (func $f) (elem (table $b) (i32.const 1) func $f $f)', true],
      ['(table $a 3 funcref) (table $b 1 funcref) (func $f) (elem (table $b) (i32.const 1) func $f)', false],
    ]
    for (const [text, fits] of cases) {
      const bytes = wasm(`(module ${text})`)
      expect([text, segmentsFit(bytes), engineTakes(bytes)]).toEqual([text, fits, fits])
    }
  })

  it('goes by the values of the globals, the memory and the table passed in', () => {
    const bytes = wasm(`(module (import "env" "memory" (memory 1)) (import "env" "table" (table 0 funcref)) (import "env" "base" (global $base i32)) (import "env" "slots" (global $slots i32))
      (func $f) (data (global.get $base) "data") (elem (global.get $slots) $f))`)
    for (const [base, slots, fits] of [[65532, 1, true], [65533, 1, false], [65532, 2, false]] as const) {
      const global = (value: number): WebAssembly.Global => new WebAssembly.Global({ value: 'i32', mutable: false }, value)
      const engine = engineTakes(bytes, { env: {
        memory: new WebAssembly.Memory({ initial: 1 }), table: new WebAssembly.Table({ initial: 2, element: 'anyfunc' }), base: global(base), slots: global(slots),
      } })
      const own = segmentsFit(bytes, { memoryBytes: 65_536, tableLength: 2, global: (_, name) => (name === 'base' ? base : slots) })
      expect([base, slots, own, engine]).toEqual([base, slots, fits, fits])
    }
    // A value nobody gave is no answer
    expect(() => segmentsFit(bytes, { memoryBytes: 65_536, tableLength: 2 })).toThrow('segment_offset')
  })
})
