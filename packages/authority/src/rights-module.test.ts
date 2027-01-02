import { compileWasmSync, unpack } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { RIGHTS_WASM } from './rights-wasm.js'

interface Calls { readonly memory: WebAssembly.Memory; alloc(size: number): number; call(at: number, size: number): bigint; untouched(): bigint }

describe('the memory of the module of rights', () => {
  // The runner puts back all but the part that the module names (`Runner.call`): what it left out there would reach the next question
  it('is as it was compiled in the part that a call says it never took', () => {
    const x = new WebAssembly.Instance(compileWasmSync(unpack(RIGHTS_WASM), 'rights'), { state: { topic: () => 0, get: () => -1, answer: () => undefined, list: () => 0, set: () => undefined, drop: () => undefined } })
      .exports as unknown as Calls
    const part = (): readonly [number, number] => { const both = BigInt.asUintN(64, x.untouched()); return [Number(both >> 32n), Number(both & 0xffff_ffffn)] }
    const image = new Uint8Array(x.memory.buffer).slice(), [whole, end] = part()
    // Until when a key may write on the page, by any power (none is named): a small question, then one with a row of its own that is long
    const small = Uint8Array.of(1, 3, ...new Uint8Array(32).fill(7), 0, 0, 1, 0, 0, 0, 1, 0, 47, 0, 0)
    for (const size of [small.length, 100_000]) {
      const at = x.alloc(size)
      new Uint8Array(x.memory.buffer).set(small, at)
      if (size === small.length) x.call(at, size)
      else new Uint8Array(x.memory.buffer).fill(9, at, at + size)
      const [taken, to] = part(), now = new Uint8Array(x.memory.buffer)
      expect(to).toBe(end)
      expect(taken).toBeGreaterThanOrEqual(whole + size)
      expect(taken).toBeLessThan(end)
      expect(now.subarray(taken, end)).toEqual(image.subarray(taken, end))
      expect(now.subarray(whole, taken)).not.toEqual(image.subarray(whole, taken))
    }
  })
})
