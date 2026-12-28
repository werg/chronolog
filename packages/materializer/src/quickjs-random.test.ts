/** More of them, and what else an update of the engine changes: `tools/check-quickjs.ts`. */
import { describe, expect, it } from 'vitest'
import { compileWasm } from '@chronolog/canonical'
import { QUICKJS_WASM } from './quickjs-builds.fixture.js'
import { newInstance } from './quickjs-engine.js'
import { inEngine, inNode } from './random-programs.fixture.js'

describe('the engine of reducers', () => {
  it('runs random programs as Node does, and alike each time: used and fresh, by result and by interrupts', async () => {
    const module = await compileWasm(new Uint8Array(QUICKJS_WASM), 'quickjs')
    const used = await newInstance({ wasmModule: module })
    const first = inEngine(used, 1, 500)
    expect(first.lines).toEqual(inNode(1, 500))
    expect(first.interrupts).toBeGreaterThan(0)
    expect(inEngine(used, 1, 500)).toEqual(first)
    expect(inEngine(await newInstance({ wasmModule: module }), 1, 500)).toEqual(first)
  }, 60_000)
})
