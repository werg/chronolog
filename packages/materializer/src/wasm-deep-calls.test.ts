import binaryen from 'binaryen'
import { casRef, ContentAddressedStore, MemoryBytesStore, putDerivationNode } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { evaluateDerivation } from './derivation.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { createWasiCasRunner } from './wasi-cas-runner.js'
import { compileDeepCalls, functionsOnCycles, type DeepCallOptions } from './wasm-deep-calls.js'
import { instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_OUT_OF_FRAMES_EXPORT } from './wasm-instrumentation.js'
import { WasmStackExhaustedError } from './wasm-sandbox.js'

type Exports = Record<string, (...args: readonly (number | bigint)[]) => number | bigint> & { readonly memory: WebAssembly.Memory }
const assemble = (text: string): Uint8Array => {
  const module = binaryen.parseText(text)
  try {
    module.setFeatures(binaryen.Features.All)
    if (!module.validate()) throw new Error(text)
    return module.emitBinary()
  } finally { module.dispose() }
}
const start = (bytes: Uint8Array): Exports => new WebAssembly.Instance(new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>)).exports as Exports
const flag = (x: Exports, name: string): unknown => (x as unknown as Record<string, WebAssembly.Global>)[name]!.value

/** Direct, mutual and table recursion over all four types, a function without a result, and one that calls at the bottom of its stack. */
const PROGRAM = `(module (memory (export "memory") 1 10) (table 3 3 funcref) (elem (i32.const 0) $even $odd $other)
 (type $t (func (param i64 i32) (result i32)))
 (func $other (param i64 i32) (result i32) (local.get 1))
 (func $sum (export "sum") (param i32) (result i64) (if (result i64) (local.get 0) (then (i64.add (i64.extend_i32_u (local.get 0)) (call $sum (i32.sub (local.get 0) (i32.const 1))))) (else (i64.const 0))))
 (func $fib (export "fib") (param i32) (result i32) (if (result i32) (i32.lt_u (local.get 0) (i32.const 2)) (then (local.get 0)) (else (i32.add (call $fib (i32.sub (local.get 0) (i32.const 1))) (call $fib (i32.sub (local.get 0) (i32.const 2)))))))
 (func $even (param i64 i32) (result i32) (if (result i32) (i64.eqz (local.get 0)) (then (i32.const 1)) (else (call_indirect (type $t) (i64.sub (local.get 0) (i64.const 1)) (local.get 1) (i32.const 1)))))
 (func $odd (param i64 i32) (result i32) (if (result i32) (i64.eqz (local.get 0)) (then (i32.const 0)) (else (call_indirect (type $t) (i64.sub (local.get 0) (i64.const 1)) (local.get 1) (i32.const 0)))))
 (func (export "even") (param i64) (result i32) (call_indirect (type $t) (local.get 0) (i32.const 0) (i32.const 0)))
 (func (export "table") (param i32) (result i32) (call_indirect (type $t) (i64.const 2) (i32.const 5) (local.get 0)))
 (func $ping (export "ping") (param i32 f64 f32) (result f64) (local $x f64) (if (i32.eqz (local.get 0)) (then (return (local.get 1))))
   (local.set $x (f64.mul (local.get 1) (f64.const 1.0000001))) (f64.add (local.get $x) (call $pong (f32.add (local.get 2) (f32.const 0.5)) (i32.sub (local.get 0) (i32.const 1)))))
 (func $pong (param f32 i32) (result f64) (f64.add (f64.promote_f32 (local.get 0)) (call $ping (local.get 1) (f64.const 0.25) (local.get 0))))
 (func $edge (export "edge") (param i32 i32) (result i32) (local $n i32) (local $a i32) (if (local.get 0) (then (return (call $edge (i32.sub (local.get 0) (i32.const 1)) (local.get 1)))))
   (loop $l (local.set $a (i32.add (local.get $a) (call $fib (i32.const 3)))) (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (local.get 1)))) (local.get $a))
 (func $mark (param i32) (if (local.get 0) (then (i32.store (i32.const 128) (i32.add (i32.load (i32.const 128)) (local.get 0))) (call $mark (i32.sub (local.get 0) (i32.const 1))) (i32.store (i32.const 132) (i32.xor (i32.load (i32.const 132)) (local.get 0))))))
 (func (export "mark") (param i32) (result i32) (i32.store (i32.const 128) (i32.const 0)) (i32.store (i32.const 132) (i32.const 0)) (call $mark (local.get 0)) (i32.add (i32.load (i32.const 128)) (i32.load (i32.const 132))))
 (func $crash (export "crash") (param i32) (result i32) (if (i32.eqz (local.get 0)) (then (unreachable))) (i32.add (i32.const 1) (call $crash (i32.sub (local.get 0) (i32.const 1)))))
 (func (export "size") (result i32) (memory.size)) (func (export "grow") (result i32) (memory.grow (i32.const 2))))`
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

  it('a derivation that nests too deep says so, with its frames in memory as on the engine\'s stack', async () => {
    const source = assemble(`(module (memory (export "memory") 1 1)
      (func $down (param i32) (result i32) (i32.add (i32.const 1) (call $down (local.get 0)))) (func (export "_start") (drop (call $down (i32.const 0)))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
    try {
      for (const bytes of [source, (await compileDeepCalls(source, { frameMemoryBytes: 4 << 20 })).bytes]) {
        const drv = await putDerivationNode(cas, { format: 'chronolog-drv/v2', profile: 'wasi-cas-v1', fn: casRef(await cas.put(bytes, [], 'public')), inputs: [], params: {}, limits: { maxMemoryBytes: 8 << 20, maxFuel: 1e9 }, verifiable: true }, 'public')
        const error: unknown = await evaluateDerivation({ drvRefOrHash: drv.ref, cas, sandbox, runners: { 'wasi-cas-v1': { '*': createWasiCasRunner() } } }).catch((e: unknown) => e)
        expect(error).toBeInstanceOf(WasmStackExhaustedError)
      }
    } finally { sandbox.dispose() }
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

/** Functions that call each other at random, directly and by the table, with loops, memory and all four types. */
function randomProgram(seed: number): { readonly text: string; readonly call: (depth: number) => { readonly name: string; readonly args: (number | bigint)[] } } {
  let state = seed
  const next = (n: number): number => (state = (Math.imul(state, 1_103_515_245) + 12_345) >>> 0, (state >>> 8) % n)
  const TYPES = ['i32', 'i64', 'f64', 'f32'] as const
  type T = typeof TYPES[number]
  const FROM: Record<T, string> = { i32: '', i64: 'i64.extend_i32_s', f64: 'f64.convert_i32_s', f32: 'f32.convert_i32_s' }
  const TO: Record<T, string> = { i32: '', i64: 'i32.wrap_i64', f64: 'i32.trunc_sat_f64_s', f32: 'i32.trunc_sat_f32_s' }
  const convert = (from: T, to: T, value: string): string => {
    if (from === to) return value
    const word = from === 'i32' ? value : `(${TO[from]} ${value})`
    return to === 'i32' ? word : `(${FROM[to]} ${word})`
  }
  interface F { readonly params: readonly T[]; readonly result: T }
  const functions: F[] = Array.from({ length: 2 + next(5) }, () => ({ params: Array.from({ length: next(4) }, () => TYPES[next(4)]!), result: TYPES[next(4)]! }))
  const type = (f: F): string => `$t_${f.params.join('')}_${f.result}`
  const value = (f: F, t: T, depth: number): string => {
    const kind = next(depth <= 0 ? 2 : 9)
    if (kind === 0) return `(${t}.const ${next(100)})`
    if (kind === 1) {
      const i = next(f.params.length + 2)
      return i === 0 ? convert('i32', t, '(local.get 0)') : i <= f.params.length ? convert(f.params[i - 1]!, t, `(local.get ${i})`) : convert('i32', t, `(i32.load (i32.const ${next(8) * 4}))`)
    }
    if (kind === 2) return `(if (result ${t}) ${value(f, 'i32', depth - 1)} (then ${value(f, t, depth - 1)}) (else ${value(f, t, depth - 1)}))`
    if (kind <= 4) return `(${t}.${['add', 'mul', 'sub'][next(3)]!} ${value(f, t, depth - 1)} ${value(f, t, depth - 1)})`
    if (kind === 5) return `(block (result ${t}) (i32.store (i32.const ${next(8) * 4}) ${value(f, 'i32', depth - 1)}) ${value(f, t, depth - 1)})`
    const target = next(functions.length), g = functions[target]!
    const args = [`(i32.sub (local.get 0) (i32.const ${1 + next(3)}))`, ...g.params.map(p => value(f, p, depth - 2))].join(' ')
    return convert(g.result, t, kind === 6 ? `(call_indirect (type ${type(g)}) ${args} (i32.const ${target}))` : `(call $f${target} ${args})`)
  }
  const bodies = functions.map((f, i) => `(func $f${i} (export "f${i}") (param i32 ${f.params.join(' ')}) (result ${f.result}) (local $n i32) (local $x ${f.result})
   (global.set $fuel (i32.sub (global.get $fuel) (i32.const 1)))
   (if (i32.or (i32.lt_s (local.get 0) (i32.const 1)) (i32.lt_s (global.get $fuel) (i32.const 0))) (then (return (${f.result}.const ${i}))))
   (loop $l (local.set $x (${f.result}.add (local.get $x) ${value(f, f.result, 4)})) (br_if $l (i32.lt_s (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const ${1 + next(3)}))))
   (local.get $x))`)
  const types = [...new Map(functions.map(f => [type(f), `(type ${type(f)} (func (param i32 ${f.params.join(' ')}) (result ${f.result})))`])).values()]
  return {
    text: `(module ${types.join('\n')} (memory (export "memory") 1 1) (global $fuel (mut i32) (i32.const 0)) (table ${functions.length} ${functions.length} funcref)
     (elem (i32.const 0) ${functions.map((_, i) => `$f${i}`).join(' ')}) (func (export "fuel") (param i32) (global.set $fuel (local.get 0))) ${bodies.join('\n')})`,
    call: depth => {
      const i = next(functions.length)
      return { name: `f${i}`, args: [depth, ...functions[i]!.params.map(t => t === 'i64' ? BigInt(next(50)) : next(50))] }
    },
  }
}
