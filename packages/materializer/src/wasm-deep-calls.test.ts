import { describe, expect, it } from 'vitest'
import { assemble, PROGRAM, randomProgram } from './wasm-deep-calls-test-programs.js'
import { compileDeepCalls, functionsOnCycles, type DeepCallOptions } from './wasm-deep-calls.js'
import { instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_OUT_OF_FRAMES_EXPORT } from './wasm-instrumentation.js'

type Exports = Record<string, (...args: readonly (number | bigint)[]) => number | bigint> & { readonly memory: WebAssembly.Memory }
const start = (bytes: Uint8Array): Exports => new WebAssembly.Instance(new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>)).exports as Exports
const flag = (x: Exports, name: string): unknown => (x as unknown as Record<string, WebAssembly.Global>)[name]!.value

/** Sizes at which chunks end after every few calls, so that frames move all the time. */
const SIZES: readonly DeepCallOptions[] = [{}, ...[[1, 1], [1, 2], [3, 2], [2, 7], [17, 5]].map(([shallowDepth, chunkDepth]) => ({ shallowDepth: shallowDepth!, chunkDepth: chunkDepth! }))]

describe('compileDeepCalls', () => {
  it('gives the same results at every depth, wherever a chunk ends', { timeout: 60_000 }, async () => {
    const source = assemble(PROGRAM), plain = start(source)
    for (const size of SIZES) {
      const x = start((await compileDeepCalls(source, { frameMemoryBytes: 64 << 20, ...size })).bytes)
      for (const n of [0, 1, 2, 3, 5, 8, 40, 199, 200, 201, 549, 550, 551, 552, 899, 900, 901, 1250, 2500]) {
        expect([x.sum!(n), x.even!(BigInt(n)), x.ping!(n, 1.5, 0.1), x.mark!(n)]).toEqual([plain.sum!(n), plain.even!(BigInt(n)), plain.ping!(n, 1.5, 0.1), plain.mark!(n)])
      }
      for (const n of [0, 5, 195, 198, 200, 203, 545, 549, 551, 900]) expect(x.edge!(n, 9)).toBe(18)
      expect(x.fib!(17)).toBe(1597)
    }
  })

  it('nests calls as deep as its memory for frames holds, and then stops with a mark of its own', async () => {
    const { bytes } = await compileDeepCalls(assemble(PROGRAM), { frameMemoryBytes: 64 << 20 }), x = start(bytes)
    expect(x.sum!(500_000)).toBe(125_000_250_000n)
    expect(() => x.sum!(100_000_000)).toThrow(WebAssembly.RuntimeError)
    expect(flag(x, WASM_OUT_OF_FRAMES_EXPORT)).toBe(1)
    // Neither that nor a crash far down leaves anything behind
    expect(x.sum!(5_000)).toBe(12_502_500n)
    expect(() => x.crash!(5_000)).toThrow(WebAssembly.RuntimeError)
    expect(flag(x, WASM_OUT_OF_FRAMES_EXPORT)).toBe(0)
    expect(x.sum!(5_000)).toBe(12_502_500n)
  })

  it('leaves the program its own memory and table', async () => {
    const { bytes } = await compileDeepCalls(assemble(PROGRAM)), x = start(bytes)
    expect([x.size!(), x.grow!(), x.size!()]).toEqual([1, 1, 3])
    expect([x.table!(0), x.table!(2)]).toEqual([1, 5])
    for (const past of [3, 4, 5, 6, -1]) expect(() => x.table!(past)).toThrow(WebAssembly.RuntimeError)
  })

  it('returns a module in which nothing calls itself as it is', async () => {
    const source = assemble('(module (memory 1 1) (func $a (result i32) (i32.const 3)) (func (export "b") (result i32) (call $a)))')
    expect(await compileDeepCalls(source)).toEqual({ bytes: new Uint8Array(source), deepFunctions: 0 })
  })

  it('gives the same bytes each time', async () => {
    const source = assemble(PROGRAM)
    expect((await compileDeepCalls(source)).bytes).toEqual((await compileDeepCalls(source)).bytes)
  })

  it('is metered with the moves it makes, within the engine\'s call depth', async () => {
    const { bytes } = await compileDeepCalls(assemble(PROGRAM), { frameMemoryBytes: 32 << 20 })
    const metered = instrumentWasmModule(bytes, { memoryMaxBytes: 40 << 20, fixedMemories: true })
    expect(metered.maxMemoryBytes).toBe((32 << 20) + 10 * 65_536)
    const x = start(metered.bytes), globals = x as unknown as Record<string, WebAssembly.Global>
    const spend = (n: number): bigint => {
      globals[WASM_FUEL_GLOBAL_EXPORT]!.value = 10n ** 12n
      globals[WASM_DEPTH_GLOBAL_EXPORT]!.value = 0
      expect(x.sum!(n)).toBe(BigInt(n) * BigInt(n + 1) / 2n)
      return 10n ** 12n - (globals[WASM_FUEL_GLOBAL_EXPORT]!.value as bigint)
    }
    expect(spend(20_000)).toBe(spend(20_000))
    expect(spend(20_000)).toBeGreaterThan(100n * spend(200))
    // The memory for frames counts: with less than both need, the module is refused
    expect(() => instrumentWasmModule(bytes, { memoryMaxBytes: 32 << 20, fixedMemories: true })).toThrow('memory_limit')
    expect(() => instrumentWasmModule(bytes, { memoryMaxBytes: 40 << 20 })).toThrow('multi_memory')
  })

  it('refuses options and programs it cannot keep its promise for', async () => {
    const source = assemble(PROGRAM)
    await expect(compileDeepCalls(source, { shallowDepth: 500, chunkDepth: 350 })).rejects.toThrow('WASM_DEEP_CALLS_OPTIONS:depth')
    await expect(compileDeepCalls(source, { frameMemoryBytes: 65_536 })).rejects.toThrow('WASM_DEEP_CALLS_OPTIONS:frameMemoryBytes')
    const tail = assemble('(module (func $a (param i32) (result i32) (return_call $a (local.get 0))) (export "a" (func $a)))')
    await expect(compileDeepCalls(tail)).rejects.toThrow('WASM_DEEP_CALLS_UNSUPPORTED:tail_call')
  })

  it('agrees with the plain module on random programs', { timeout: 60_000 }, async () => {
    for (let seed = 1; seed <= 40; seed++) {
      const random = randomProgram(seed), source = assemble(random.text), size = SIZES[seed % SIZES.length]!
      const plain = start(source), x = start((await compileDeepCalls(source, { frameMemoryBytes: 8 << 20, ...size })).bytes)
      for (const depth of [3, 9, 30, 200, 900, 2000]) {
        const { name, args } = random.call(depth)
        const run = (from: Exports): string => {
          from.fuel!(8_000)
          return [from[name]!(...args), ...new Uint32Array(from.memory.buffer, 0, 8)].map(String).join()
        }
        expect(run(x), `seed ${seed}, ${name}(${args.join()})`).toBe(run(plain))
      }
    }
  })
})

describe('functionsOnCycles', () => {
  it('finds every function that can reach itself, and no other', () => {
    const graph = (edges: Record<string, string>): Map<string, Set<string>> => new Map(Object.entries(edges).map(([from, to]) => [from, new Set(to)]))
    expect([...functionsOnCycles(graph({ a: 'b', b: 'c', c: 'bd', d: 'e', e: '', f: 'f', g: 'ax' }))].sort()).toEqual(['b', 'c', 'f'])
    let seed = 7
    const next = (n: number): number => (seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0, (seed >>> 8) % n)
    for (let round = 0; round < 200; round++) {
      const names = [...'abcdefgh'], edges = graph(Object.fromEntries(names.map(name => [name, names.filter(() => next(6) === 0).join('')])))
      const reaches = (from: string): boolean => {
        const seen = new Set<string>(), open = [...edges.get(from)!]
        for (let at = open.pop(); at !== undefined; at = open.pop()) if (!seen.has(at)) { seen.add(at); open.push(...edges.get(at)!) }
        return seen.has(from)
      }
      expect([...functionsOnCycles(edges)].sort()).toEqual(names.filter(reaches))
    }
  })
})
