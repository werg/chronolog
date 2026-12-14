import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { instrumentWasmModule } from './wasm-instrumentation.js'

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  module.setFeatures(binaryen.Features.All)
  expect(module.validate()).toBeTruthy()
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

/** Both forms of the proposal: standard try_table/throw_ref/exnref, and legacy try/catch/rethrow/delegate. */
const program = wasm(`(module
  (tag $e (param i32))
  (tag $v)
  (type $ii (func (param i32) (result i32)))
  (table 2 funcref)
  (elem (i32.const 0) $raise $id)
  (global $cleanups (mut i32) (i32.const 0))
  (func $raise (param $x i32) (result i32)
    (if (i32.eq (local.get $x) (i32.const 1)) (then (throw $v)))
    (if (i32.ge_s (local.get $x) (i32.const 2)) (then (throw $e (i32.mul (local.get $x) (i32.const 10)))))
    (local.get $x))
  (func $id (param $x i32) (result i32) (local.get $x))
  (func $indirect (param $x i32) (result i32) (call_indirect (type $ii) (local.get $x) (i32.const 0)))
  (func (export "indirect") (param $x i32) (result i32)
    (i32.add (i32.const 4000) (block $c (result i32)
      (try_table (catch $e $c)
        (return (call $indirect (local.get $x))))
      (unreachable))))
  (func (export "standard") (param $x i32) (result i32)
    (block $all
      (return (i32.add (i32.const 1000) (block $c (result i32)
        (try_table (catch $e $c) (catch_all $all)
          (return (call $raise (local.get $x))))
        (unreachable)))))
    (i32.const -1))
  (func $cleanup (param $x i32) (result i32) (local $ex exnref)
    (local.set $ex (block $h (result exnref)
      (try_table (catch_all_ref $h)
        (return (call_indirect (type $ii) (local.get $x) (i32.const 0))))
      (unreachable)))
    (global.set $cleanups (i32.add (global.get $cleanups) (i32.const 1)))
    (throw_ref (local.get $ex)))
  (func (export "cleanups") (result i32) (global.get $cleanups))
  (func (export "reference") (param $x i32) (result i32)
    (block $c (result i32 exnref)
      (try_table (catch_ref $e $c)
        (return (call $cleanup (local.get $x))))
      (unreachable))
    (drop)
    (i32.add (i32.const 2000)))
  (func (export "legacy") (param $x i32) (result i32)
    (try (result i32)
      (do
        (try (result i32)
          (do
            (try (result i32)
              (do (call $raise (local.get $x)))
              (delegate 0)))
          (catch $v (i32.const 77))
          (catch_all (rethrow 0))))
      (catch $e (i32.add (i32.const 3000)))))
  (func (export "delegated") (param $x i32) (result i32)
    (try (result i32)
      (do
        (try (result i32)
          (do
            (try (result i32)
              (do (call $raise (local.get $x)))
              (delegate 1)))
          (catch $e (drop (pop i32)) (i32.const 55))
          (catch_all (i32.const 66))))
      (catch $e (i32.add (i32.const 5000)))
      (catch $v (i32.const 77))))
  (func (export "uncaught") (param $x i32) (result i32) (call $raise (local.get $x)))
  (func (export "null_reference") (result i32) (local $e exnref) (throw_ref (local.get $e)))
)`)

type Exports = Record<string, (x?: number) => number>
const instance = (bytes: Uint8Array): Exports =>
  new WebAssembly.Instance(new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>)).exports as unknown as Exports
const outcome = (run: () => number): number | string => {
  try { return run() } catch (error) { return error instanceof WebAssembly.RuntimeError ? 'trap' : 'exception' }
}

describe('lowering Wasm exceptions', () => {
  it('handles both forms as the engine does, and traps where an exception would escape', () => {
    const lowered = lowerWasmExceptions(program)
    const native = instance(program), plain = instance(lowered)
    const results = (exports: Exports) => ['standard', 'indirect', 'reference', 'legacy', 'delegated', 'uncaught'].map(name =>
      [0, 1, 2, 5].map(x => outcome(() => exports[name]!(x))))
    const engine = results(native)
    expect(engine).toEqual([
      [0, -1, 1020, 1050],
      [0, 'exception', 4020, 4050],
      [0, 'exception', 2020, 2050],
      [0, 77, 3020, 3050],
      [0, 77, 5020, 5050],
      [0, 'exception', 'exception', 'exception'],
    ])
    // An exception the program does not catch stops it as a trap; everything else is the same.
    expect(results(plain)).toEqual(engine.map(row => row.map(value => value === 'exception' ? 'trap' : value)))
    expect(plain.cleanups!()).toBe(3)
    expect(native.cleanups!()).toBe(3)
    expect(outcome(() => plain.null_reference!())).toBe('trap')
    expect(outcome(() => native.null_reference!())).toBe('trap')
    // A literal null exnref (binaryen types it noexnref, which V8 before Node 24 refuses as
    // throw_ref's operand) lowers to plain Wasm that V8 compiles, and traps as the engine would
    const literal = lowerWasmExceptions(wasm('(module (tag) (func (export "f") (result i32) (throw_ref (ref.null exn))))'))
    expect(outcome(() => instance(literal).f!())).toBe('trap')
    // The result is plain Wasm: metering admits it without the exception profile.
    expect(() => instrumentWasmModule(program)).toThrow('WASM_MODULE_REJECTED')
    expect(() => instrumentWasmModule(lowered)).not.toThrow()
  })

  it('lowers a C++ program from wasi-sdk 34, which mixes both forms, and leaves one without exceptions alone', () => {
    const cxx = readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url))
    const lowered = lowerWasmExceptions(cxx)
    expect(WebAssembly.Module.exports(new WebAssembly.Module(lowered as Uint8Array<ArrayBuffer>)).map(e => e.name)).toEqual(['memory', '_start'])
    expect(() => instrumentWasmModule(lowered, { allowWasiImports: true, memoryMaxBytes: 1 << 20 })).not.toThrow()
    const plain = wasm('(module (func (export "f") (result i32) (i32.const 1)))')
    expect(lowerWasmExceptions(plain)).toBe(plain)
  })

  it.each([
    ['exception_tag_import', '(module (import "env" "e" (tag (param i32))) (func (export "f") (throw 0 (i32.const 1))))'],
    ['exception_tag_type', '(module (tag (param f64)) (func (export "f") (throw 0 (f64.const 1))))'],
    ['exception_tag_type', '(module (tag (param i32 i32)) (func (export "f") (throw 0 (i32.const 1) (i32.const 2))))'],
  ])('refuses %s (%#)', (reason, wat) => {
    expect(() => lowerWasmExceptions(wasm(wat))).toThrow(`WASM_MODULE_REJECTED:${reason}`)
  })

  it('refuses a handler block with parameters', () => {
    // (func (result i32) (i32.const 1) (try_table (param i32) (result i32) (i32.const 1) (i32.add)))
    const section = (id: number, body: number[]) => [id, body.length, ...body]
    const bytes = Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
      ...section(1, [3, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7f, 0x60, 0, 0]),
      ...section(3, [1, 1]),
      ...section(13, [1, 0, 2]),
      ...section(10, [1, 11, 0, 0x41, 1, 0x1f, 0, 0, 0x41, 1, 0x6a, 0x0b, 0x0b]))
    expect(WebAssembly.validate(bytes)).toBe(true)
    expect(() => lowerWasmExceptions(bytes)).toThrow('WASM_MODULE_REJECTED:exception_block_params')
  })
})
