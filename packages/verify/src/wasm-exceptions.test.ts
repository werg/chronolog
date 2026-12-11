import { utf8 } from '@chronolog/canonical'
import { expect, it } from 'vitest'
import {
  instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT,
} from '../../materializer/src/wasm-instrumentation.js'

it('restores exact depth over 2,000 recursive unwinds', () => {
  // run catches the void tag at the outer block. recurse invokes itself eight times
  // before throwing. The loop lives in run so it reuses the same saved frame depth.
  const recurse = [0, 0x20, 0, 0x45, 0x04, 0x40, 0x08, 0, 0x0b,
    0x20, 0, 0x41, 1, 0x6b, 0x10, 2, 0x0b]
  const run = [0, 0x03, 0x40, 0x02, 0x40, 0x1f, 0x40, 1, 0, 0, 0,
    0x41, 8, 0x10, 2, 0x0b, 0x00, 0x0b, 0x10, 0,
    0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x0d, 0, 0x0b, 0x0b]
  const section = (id: number, body: number[]): number[] => [id, body.length, ...body]
  const source = Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [2, 0x60, 0, 0, 0x60, 1, 0x7f, 0]),
    ...section(2, [1, 9, ...utf8('chronolog'), 6, ...utf8('sha256'), 0, 0]),
    ...section(3, [2, 1, 1]),
    ...section(13, [1, 0, 0]),
    ...section(7, [1, 3, ...utf8('run'), 0, 1]),
    ...section(10, [2, run.length, ...run, recurse.length, ...recurse]))
  const bytes = instrumentWasmModule(source, { allowExceptions: true }).bytes
  expect(WebAssembly.validate(bytes)).toBe(true)
  const landingDepths: number[] = []
  // Inspect the depth at the catch landing before either the next loop header
  // or the common function exit can restore it a second time.
  const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), {
    chronolog: { sha256: () => { landingDepths.push(depth.value as number) } },
  })
  const { exports } = instance
  const depth = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  const fuel = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  fuel.value = 1_000_000n
  expect(() => (exports.run as (n: number) => void)(2000)).not.toThrow()
  expect(landingDepths).toHaveLength(2000)
  expect(new Set(landingDepths)).toEqual(new Set([1]))
  expect(depth.value).toBe(0)
  // Two fixed costs plus 2,000 iterations at 97 instructions each.
  expect(fuel.value).toBe(805_998n)
})
