import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { hasWasmThreads, lowerWasmThreads } from './wasm-threads-lowering.js'

/** A module with the features a program for threads has. */
function wat(text: string): Uint8Array<ArrayBuffer> {
  const m = binaryen.parseText(text)
  m.setFeatures(binaryen.Features.Atomics | binaryen.Features.BulkMemory | binaryen.Features.MutableGlobals | binaryen.Features.ReferenceTypes | binaryen.Features.SignExt)
  if (!m.validate()) throw new Error('invalid wat')
  const bytes = m.emitBinary().slice()
  m.dispose()
  return bytes
}
const start = (bytes: Uint8Array, imports: WebAssembly.Imports = {}) =>
  new WebAssembly.Instance(new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>), { wasi_ext: { futex_wait: () => 0, futex_wake: () => 0 }, ...imports }).exports

const VALUES = [0n, 1n, 0x7fn, 0x80n, 0xffn, 0x8000n, 0xffffn, 0x7fff_ffffn, 0x8000_0000n, 0xffff_ffffn, 0x1_0000_0001n, 0x8000_0000_0000_0000n, 0xffff_ffff_ffff_ffffn]
const WIDTHS = { i32: ['', '8', '16'], i64: ['', '8', '16', '32'] } as const

describe('threads lowering', () => {
  it('gives what the engine\'s own atomic instructions give, of every kind and width', () => {
    const functions: { name: string; wide: boolean; operands: number }[] = [], text: string[] = []
    for (const type of ['i32', 'i64'] as const) for (const width of WIDTHS[type]) {
      const add = (name: string, instruction: string, operands: number, result = true) => {
        functions.push({ name, wide: type === 'i64', operands })
        const params = Array.from({ length: operands }, (_, i) => `(param $${i} ${type})`).join(' '), args = Array.from({ length: operands }, (_, i) => `(local.get $${i})`).join(' ')
        text.push(`(func (export "${name}") (param $at i32) ${params} ${result ? `(result ${type})` : ''} (${instruction} offset=8 (local.get $at) ${args}))`)
      }
      const u = width === '' ? '' : '_u'
      add(`${type}.load${width}`, `${type}.atomic.load${width}${u}`, 0)
      add(`${type}.store${width}`, `${type}.atomic.store${width}`, 1, false)
      for (const operation of ['add', 'sub', 'and', 'or', 'xor', 'xchg']) add(`${type}.${operation}${width}`, `${type}.atomic.rmw${width}.${operation}${u}`, 1)
      add(`${type}.cmpxchg${width}`, `${type}.atomic.rmw${width}.cmpxchg${u}`, 2)
    }
    expect(functions).toHaveLength(63)
    const source = wat(`(module (memory (export "memory") 1 1 shared) ${text.join('\n')})`), lowered = lowerWasmThreads(source)
    expect([hasWasmThreads(source), hasWasmThreads(lowered)]).toEqual([true, false])
    const native = start(source), plain = start(lowered)
    const see = (exports: WebAssembly.Exports, name: string, args: (number | bigint)[]) => {
      const view = new DataView((exports.memory as WebAssembly.Memory).buffer)
      view.setBigUint64(16, 0x8899_aabb_ccdd_eeffn, true)
      view.setBigUint64(24, 0x0123_4567_89ab_cdefn, true)
      const result = (exports[name] as (...args: (number | bigint)[]) => unknown)(8, ...args)
      return [result, view.getBigUint64(8, true), view.getBigUint64(16, true), view.getBigUint64(24, true)]
    }
    for (const { name, wide, operands } of functions) {
      const value = (v: bigint) => wide ? BigInt.asIntN(64, v) : Number(BigInt.asIntN(32, v))
      // What lies there, so that a cmpxchg of each width meets the value it expects as well
      const seen = operands === 2 ? [...VALUES, 0xeeffn, 0xccdd_eeffn, 0x8899_aabb_ccdd_eeffn] : VALUES
      for (const a of seen) for (const b of operands === 2 ? VALUES : [0n]) {
        const args = [value(a), value(b)].slice(0, operands)
        expect(see(plain, name, args), `${name}(${args.join()})`).toEqual(see(native, name, args))
      }
    }
  })

  it('asks the host to wait and to wake, puts the data there before the entry and keeps every reference to a function', () => {
    const source = wat(`(module
      (import "wasi" "thread-spawn" (func $spawn (param i32) (result i32)))
      (import "env" "memory" (memory 1 2 shared))
      (import "env" "note" (func $note (param i32)))
      (table 3 3 funcref) (elem (i32.const 1) $seven $eight)
      (global $f (mut funcref) (ref.func $seven))
      (data $d "hello")
      (func $init (memory.init $d (i32.const 100) (i32.const 0) (i32.const 5)) (data.drop $d) (call $note (i32.const 1)))
      (start $init)
      (func $seven (result i32) (i32.const 7)) (func $eight (result i32) (i32.const 8))
      (func (export "_start") (atomic.fence) (call $note (i32.load8_u (i32.const 100))))
      (func (export "through") (param i32) (result i32) (call_indirect (result i32) (local.get 0)))
      (func (export "isNull") (result i32) (ref.is_null (global.get $f)))
      (func (export "spawn") (result i32) (call $spawn (i32.const 5)))
      (func (export "wait") (param i32) (result i32) (memory.atomic.wait32 offset=4 (i32.const 0) (local.get 0) (i64.const -1)))
      (func (export "wait64") (param i64) (result i32) (memory.atomic.wait64 offset=8 (i32.const 0) (local.get 0) (i64.const 9)))
      (func (export "wake") (result i32) (memory.atomic.notify offset=4 (i32.const 0) (i32.const 3))))`)
    const calls: unknown[] = []
    const exports = start(lowerWasmThreads(source), { env: { note: (n: number) => { calls.push(['note', n]) } }, wasi_ext: {
      thread_start: (arg: number) => { calls.push(['start', arg]); return 42 },
      futex_wait: (at: number, ns: bigint) => { calls.push(['wait', at, ns]); return 2 },
      futex_wake: (at: number, count: number) => { calls.push(['wake', at, count]); return 1 },
    } }) as Record<string, (...args: (number | bigint)[]) => number>
    expect(calls).toEqual([])
    exports._start!()
    expect(calls.splice(0)).toEqual([['note', 1], ['note', 'h'.charCodeAt(0)]])
    expect([exports.through!(1), exports.through!(2), exports.isNull!(), exports.spawn!()]).toEqual([7, 8, 0, 42])
    // A wait whose word has another value by now does not wait
    expect([exports.wait!(1), exports.wait!(0), exports.wait64!(1n), exports.wait64!(0n), exports.wake!()]).toEqual([1, 2, 1, 2, 1])
    expect(calls).toEqual([['start', 5], ['wait', 4, -1n], ['wait', 8, 9n], ['wake', 4, 3]])
  })

  it('leaves a program without shared memory as it is, and refuses a start without an entry', () => {
    const plain = wat('(module (memory (export "memory") 1 1) (func (export "_start")))')
    expect(lowerWasmThreads(plain)).toBe(plain)
    expect(() => lowerWasmThreads(wat('(module (memory 1 1 shared) (func $a (drop (i32.atomic.load (i32.const 0)))) (start $a))'))).toThrow('start_without_entry')
  })
})
