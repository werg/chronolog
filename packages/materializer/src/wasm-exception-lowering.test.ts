import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { lowerWasmExceptions, WASM_EXCEPTION_GLOBAL } from './wasm-exception-lowering.js'
import { instrumentWasmModule } from './wasm-instrumentation.js'
import { WASM_COMPILE_BUDGET, wasmCompileCost, wasmFunctionCost } from './wasm-compile-budget.js'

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

function lowerValid(...args: Parameters<typeof lowerWasmExceptions>) {
  let lowered!: ReturnType<typeof lowerWasmExceptions>
  expect(() => { lowered = lowerWasmExceptions(...args) }).not.toThrow()
  return lowered
}

describe('lowering Wasm exceptions', () => {
  it('handles both forms as the engine does, and traps where an exception would escape', () => {
    const lowered = lowerValid(program)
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
    const literal = lowerValid(wasm('(module (tag) (func (export "f") (result i32) (throw_ref (ref.null exn))))'))
    expect(outcome(() => instance(literal).f!())).toBe('trap')
    // The result is plain Wasm: metering admits it without the exception profile.
    expect(() => instrumentWasmModule(program)).toThrow('WASM_MODULE_REJECTED')
    expect(() => instrumentWasmModule(lowered)).not.toThrow()
  })

  it('lowers a C++ program from wasi-sdk 34, which mixes both forms, and leaves one without exceptions alone', () => {
    const cxx = readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url))
    const lowered = lowerValid(cxx)
    expect(WebAssembly.Module.exports(new WebAssembly.Module(lowered as Uint8Array<ArrayBuffer>)).map(e => e.name)).toEqual(['memory', '_start'])
    expect(() => instrumentWasmModule(lowered, { allowWasiImports: true, memoryMaxBytes: 1 << 20 })).not.toThrow()
    const plain = wasm('(module (func (export "f") (result i32) (i32.const 1)))')
    expect(lowerWasmExceptions(plain)).toBe(plain)
  })

  it('keeps a function\'s compile cost its own: tries in sequence share one handle, and a call\'s check is a branch, not a block', () => {
    // A C++ function as compilers make them (HiGHS's largest, in SciPy): many cleanup pads one
    // after another, each a try around a call, and many calls outside any try
    const pads = 2_400
    const calls = 2_400
    const body = [
      ...Array.from({ length: pads }, () => '(try (do (drop (call $raise (local.get $x)))) (catch_all (global.set $cleanups (i32.add (global.get $cleanups) (i32.const 1))) (rethrow 0)))'),
      ...Array.from({ length: calls }, () => '(drop (call $raise (local.get $x)))'),
    ].join('\n')
    const source = wasm(`(module
      (tag $e (param i32))
      (global $cleanups (mut i32) (i32.const 0))
      (func $raise (param $x i32) (result i32)
        (if (i32.ge_s (local.get $x) (i32.const 2)) (then (throw $e (local.get $x))))
        (local.get $x))
      (func (export "cleanups") (result i32) (global.get $cleanups))
      ;; A try inside a handler takes a handle of its own: the handler's exception is rethrown after it
      (func (export "nested") (param $x i32) (result i32)
        (try (result i32)
          (do
            (try (result i32)
              (do (call $raise (local.get $x)))
              (catch_all
                (try (do (drop (call $raise (i32.const 2)))) (catch $e (drop (pop i32))))
                (rethrow 0))))
          (catch $e (i32.add (i32.const 3000)))
          (catch_all (i32.const 77))))
      (func (export "big") (param $x i32) (result i32) ${body} (local.get $x)))`)
    const before = wasmFunctionCost(source, 3)!
    expect(before.blocks).toBe(pads)
    const lowered = lowerValid(source)
    const after = wasmFunctionCost(lowered, 3)!
    // One handle for the tries (one open at a time), the scratch local and the parameter
    expect(after.locals).toBeLessThanOrEqual(before.locals + 2)
    // Each try becomes its body and landing blocks; the checks add none (the escape block adds 2)
    expect(after.blocks).toBeLessThanOrEqual(2 * pads + 2)
    expect(wasmCompileCost(instrumentWasmModule(lowered).bytes)).toBeNull()
    expect(after.locals * after.blocks).toBeLessThan(WASM_COMPILE_BUDGET / 100)
    // It runs as the engine does: a call that throws unwinds through every pad's cleanup
    const native = instance(source), plain = instance(lowered)
    expect(plain.big!(1)).toBe(1)
    expect(native.big!(1)).toBe(1)
    expect(outcome(() => native.big!(5))).toBe('exception')
    expect(outcome(() => plain.big!(5))).toBe('trap')
    expect(plain.cleanups!()).toBe(native.cleanups!())
    expect(plain.cleanups!()).toBe(1)
    expect([0, 1, 5].map(x => native.nested!(x))).toEqual([0, 1, 3005])
    // (in an instance of its own: a trap ends a run, and leaves the exception in flight)
    const fresh = instance(lowered)
    expect([0, 1, 5].map(x => outcome(() => fresh.nested!(x))), 'the handler\'s own exception is rethrown').toEqual([0, 1, 3005])
  })

  it('moves a side module\'s own globals past the in-flight exception it imports, and copies every other instruction as it is', () => {
    const side = lowerValid(wasm(`(module
      (import "env" "g" (global $g i32))
      (global $d (mut i32) (i32.const 42))
      (func (export "own") (result i32) (global.set $d (i32.add (global.get $d) (i32.const 1))) (global.get $d))
      (func (export "imported") (result i32) (i32.mul (global.get $g) (i32.const 3))))`), 'side')
    const exn = new WebAssembly.Global({ value: 'i64', mutable: true }, 0n)
    const exports = new WebAssembly.Instance(new WebAssembly.Module(side as Uint8Array<ArrayBuffer>),
      { env: { g: new WebAssembly.Global({ value: 'i32' }, 5), [WASM_EXCEPTION_GLOBAL]: exn } }).exports as unknown as Exports
    expect([exports.own!(), exports.own!(), exports.imported!()]).toEqual([43, 44, 15])
    expect(exn.value).toBe(0n)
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
