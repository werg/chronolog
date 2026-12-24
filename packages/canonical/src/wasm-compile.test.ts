import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from './perf.js'
import { compileWasm, compileWasmSync, instantiateWasm, resetWasmCompileCounters, WASM_SYNC_COMPILE_LIMIT, WasmModuleCache, wasmCompileCounters } from './wasm-compile.js'

// (module (func (export "answer") (result i32) i32.const 42))
const ANSWER = Uint8Array.of(
  0, 97, 115, 109, 1, 0, 0, 0,
  1, 5, 1, 0x60, 0, 1, 0x7f,
  3, 2, 1, 0,
  7, 10, 1, 6, 97, 110, 115, 119, 101, 114, 0, 0,
  10, 6, 1, 4, 0, 0x41, 42, 0x0b,
)

/** `ANSWER` with a custom section padding it to `size` bytes (same behaviour, larger module). */
function padded(size: number): Uint8Array {
  const name = Uint8Array.of(3, 112, 97, 100) // "pad"
  const payload = size - ANSWER.length - 1 - 5 - name.length
  const out = new Uint8Array(size)
  out.set(ANSWER)
  let at = ANSWER.length
  out[at++] = 0
  // A fixed 5-byte LEB128 section size
  let n = payload + name.length
  for (let i = 0; i < 5; i++) { out[at++] = (n & 0x7f) | (i < 4 ? 0x80 : 0); n >>>= 7 }
  out.set(name, at)
  return out
}

const answer = (module: WebAssembly.Module): number => (instantiateWasm(module).exports.answer as () => number)()

afterEach(() => { resetWasmCompileCounters(); resetPerfCounters() })

describe('wasm-compile: every compile counted, large synchronous compiles apart', () => {
  it('counts async and sync compiles; only a sync compile past the limit is large; the module behaves alike either way', async () => {
    expect(answer(await compileWasm(ANSWER, 'test'))).toBe(42)
    expect(answer(compileWasmSync(ANSWER, 'test'))).toBe(42)
    expect(wasmCompileCounters).toEqual({ async: 1, sync: 1, syncLarge: 0, instantiations: 2 })
    const atLimit = padded(WASM_SYNC_COMPILE_LIMIT)
    const past = padded(WASM_SYNC_COMPILE_LIMIT + 1)
    expect(atLimit.byteLength).toBe(WASM_SYNC_COMPILE_LIMIT)
    expect(answer(compileWasmSync(atLimit, 'test'))).toBe(42)
    expect(wasmCompileCounters.syncLarge).toBe(0)
    expect(answer(compileWasmSync(past, 'test'))).toBe(42)
    expect(answer(await compileWasm(past, 'test'))).toBe(42)
    expect(wasmCompileCounters).toMatchObject({ async: 2, sync: 3, syncLarge: 1 })
    expect(perfCounters()).toMatchObject({ 'wasm.compile.sync-large': 1, 'wasm.compile.sync-large:test': 1, 'wasm.compile.async:test': 2 })
  })

  it('a module cache compiles once per key however many ask, and a sync reader takes the async result without compiling', async () => {
    const cache = new WasmModuleCache('test', 2)
    const big = padded(WASM_SYNC_COMPILE_LIMIT * 2)
    const [a, b] = await Promise.all([cache.compile('k', () => big), cache.compile('k', () => big)])
    expect(a).toBe(b)
    expect(cache.compileSync('k', () => { throw new Error('no compile expected') })).toBe(a)
    expect(wasmCompileCounters).toMatchObject({ async: 1, sync: 0, syncLarge: 0 })
    // A miss on the sync path compiles here, counted
    expect(answer(cache.compileSync('cold', () => big))).toBe(42)
    expect(wasmCompileCounters).toMatchObject({ sync: 1, syncLarge: 1 })
    // Bounded: the least recently used key goes
    await cache.compile('third', () => ANSWER)
    expect(cache.size).toBe(2)
    expect(cache.get('k')).toBeUndefined()
  })

  it('a module cache keeps as many modules as fit its bytes, the least recently used going first', async () => {
    const cache = new WasmModuleCache('test', { maxBytes: 2 * ANSWER.length })
    const a = await cache.compile('a', () => ANSWER)
    cache.compileSync('b', () => ANSWER)
    expect(cache.get('a')).toBe(a)
    cache.compileSync('c', () => ANSWER)
    expect([cache.get('a'), cache.get('b'), cache.size, cache.totalBytes]).toEqual([a, undefined, 2, 2 * ANSWER.length])
    // One larger than all of it is kept alone
    cache.compileSync('large', () => padded(4 * ANSWER.length))
    expect([cache.size, cache.get('a'), cache.get('large')]).toEqual([1, undefined, expect.any(WebAssembly.Module)])
  })
})
