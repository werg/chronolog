import { expect, it } from 'vitest'
import {
  instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT,
} from './wasm-instrumentation.js'

const VOID = [0x60, 0, 0]
const I32 = 0x7f
const I64 = 0x7e
const EXNREF = 0x69
const END = 0x0b
const TRAP = 0x00
const DROP = 0x1a

function wasm({
  types = [VOID], tags, imports, tables, globals, exports = [1, 1, 0x66, 0, 0],
  bodies = [[0, END]], functions = [0],
}: {
  types?: number[][]; tags?: number[]; imports?: number[]; tables?: number[]; globals?: number[]
  exports?: number[]; bodies?: number[][]; functions?: number[]
} = {}): Uint8Array<ArrayBuffer> {
  const section = (id: number, body: number[] | undefined): number[] =>
    body === undefined ? [] : [id, body.length, ...body]
  return Uint8Array.of(
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [types.length, ...types.flat()]),
    ...section(2, imports),
    ...section(3, [functions.length, ...functions]),
    ...section(4, tables),
    ...section(13, tags),
    ...section(6, globals),
    ...section(7, exports),
    ...section(10, [bodies.length, ...bodies.flatMap(body => [body.length, ...body])]),
  )
}

function enabled(source: Uint8Array<ArrayBuffer>, fuel = 1_000_000n) {
  expect(WebAssembly.validate(source)).toBe(true)
  const { bytes } = instrumentWasmModule(source, { allowExceptions: true })
  expect(WebAssembly.validate(bytes)).toBe(true)
  const { exports } = new WebAssembly.Instance(new WebAssembly.Module(bytes))
  const depth = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  const remaining = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  remaining.value = fuel
  return { run: exports.f as (...args: number[]) => unknown, depth, remaining }
}

it('keeps no-try_table output byte-identical across profiles, even with 0x1f immediates', () => {
  const source = wasm({ bodies: [[1, 12, I32, 0x41, 0x1f, DROP, END]] })
  const baseline = instrumentWasmModule(source).bytes
  expect(WebAssembly.validate(baseline)).toBe(true)
  expect(instrumentWasmModule(source, { allowExceptions: false }).bytes).toEqual(baseline)
  expect(instrumentWasmModule(source, { allowExceptions: true }).bytes).toEqual(baseline)
})

it('catches an i32/i64 tag at the function label and charges the shared exit', () => {
  const source = wasm({
    types: [[0x60, 1, I32, 2, I32, I64], [0x60, 2, I32, I64, 0], VOID, [0x60, 0, 2, I32, I64]],
    tags: [1, 0, 1],
    functions: [0, 2],
    bodies: [
      [0, 0x1f, 3, 1, 0, 0, 0, 0x10, 1, TRAP, END, TRAP, END],
      [0, 0x41, 42, 0x42, 11, 0x08, 0, END],
    ],
  })
  const { run, depth, remaining } = enabled(source, 11n)
  expect(run(0)).toEqual([42, 11n])
  expect(depth.value).toBe(0)
  expect(remaining.value).toBe(2n)
})

it('catches a reference, stores it in an exnref local and table, and rethrows to catch_all', () => {
  const source = wasm({
    tags: [1, 0, 0],
    tables: [1, EXNREF, 0, 1],
    globals: [1, EXNREF, 0, 0xd0, EXNREF, END],
    bodies: [[1, 1, EXNREF,
      0x1f, 0x40, 1, 2, 0, // catch_all at the function label
      0x02, EXNREF, 0x1f, 0x40, 1, 1, 0, 0, // catch_ref at the exnref block
      0x08, 0, END, TRAP, END,
      0x21, 0,
      0x41, 0, 0x20, 0, 0x23, 0, 0x41, 1, 0x1c, 1, EXNREF, 0x26, 0,
      0x41, 0, 0x25, 0, 0x0a, END, TRAP, END]],
  })
  const { run, depth } = enabled(source)
  expect(run()).toBeUndefined()
  expect(depth.value).toBe(0)
})

it('delivers catch_all_ref to an exnref try_table and a typed catch to a loop', () => {
  const source = wasm({
    types: [[0x60, 1, I32, 0], VOID],
    tags: [1, 0, 1],
    functions: [0, 1],
    bodies: [
      [0, 0x03, 0x40,
        0x20, 0, 0x45, 0x0d, 1,
        0x20, 0, 0x41, 1, 0x6b, 0x21, 0,
        0x1f, 0x40, 1, 0, 0, 0,
        0x02, EXNREF, 0x1f, EXNREF, 1, 3, 0,
        0x10, 1, TRAP, END, END,
        0x0a, END, TRAP, END, END],
      [0, 0x08, 0, END],
    ],
  })
  const { run, depth } = enabled(source)
  expect(run(2000)).toBeUndefined()
  expect(depth.value).toBe(0)
})

// Catch straight to a loop from a throwing callee. The enclosing function never
// reaches another restore point between the catch and the next call.
it('restores depth at a loop catch target before calling again', () => {
  const source = wasm({
    types: [[0x60, 1, I32, 0], VOID],
    tags: [1, 0, 1],
    functions: [0, 1],
    bodies: [
      [0, 0x03, 0x40, 0x20, 0, 0x45, 0x0d, 1,
        0x20, 0, 0x41, 1, 0x6b, 0x21, 0,
        0x1f, 0x40, 1, 2, 0, 0x10, 1, END, TRAP, END, END],
      [0, 0x08, 0, END],
    ],
  })
  const { run, depth } = enabled(source)
  expect(run(2000)).toBeUndefined()
  expect(depth.value).toBe(0)
})

it('rejects tag sections and standardized exception opcodes by default', () => {
  const sources = [
    wasm({ tags: [1, 0, 0] }),
    wasm({ bodies: [[0, 0x1f, 0x40, 0, END, END]] }),
    wasm({ tags: [1, 0, 0], bodies: [[0, 0x08, 0, END]] }),
  ]
  for (const source of sources) {
    expect(WebAssembly.validate(source)).toBe(true)
    expect(() => instrumentWasmModule(source)).toThrow('WASM_MODULE_REJECTED:exceptions')
    expect(() => instrumentWasmModule(source, { allowExceptions: false })).toThrow('WASM_MODULE_REJECTED:exceptions')
  }
})

it.each([
  ['tag_import_forbidden', wasm({ imports: [1, 1, 0x6d, 1, 0x74, 4, 0, 0] })],
  ['tag_export_forbidden', wasm({ tags: [1, 0, 0], exports: [1, 1, 0x74, 4, 0] })],
])('forbids tag boundary crossings in both profiles: %s', (reason, source) => {
  expect(WebAssembly.validate(source)).toBe(true)
  for (const allowExceptions of [false, true]) {
    expect(() => instrumentWasmModule(source, { allowExceptions })).toThrow(`WASM_MODULE_REJECTED:${reason}`)
  }
})

it.each([
  ['tag_attribute', wasm({ tags: [1, 1, 0] })],
  ['tag_type', wasm({ tags: [1, 0, 1] })],
  ['tag_type', wasm({ tags: [1, 0, 1], types: [VOID, [0x60, 0, 1, I32]] })],
  ['section_size', wasm({ tags: [0, 0] })],
  ['tag_index', wasm({ tags: [1, 0, 0], bodies: [[0, 0x08, 1, END]] })],
  ['tag_index', wasm({ tags: [1, 0, 0], bodies: [[0, 0x1f, 0x40, 1, 1, 1, 0, END, END]] })],
  ['label_index', wasm({ bodies: [[0, 0x1f, 0x40, 1, 2, 1, END, END]] })],
  ['try_table_catch', wasm({ bodies: [[0, 0x1f, 0x40, 1, 4, 0, END, END]] })],
])('rejects invalid exception encoding: %s (%#)', (reason, source) => {
  expect(() => instrumentWasmModule(source, { allowExceptions: true })).toThrow(`WASM_MODULE_REJECTED:${reason}`)
})

it.each([0x06, 0x07, 0x09, 0x18, 0x19])('rejects legacy exception opcode %i', op => {
  expect(() => instrumentWasmModule(wasm({ bodies: [[0, op, END]] }), {
    allowExceptions: true,
  })).toThrow('WASM_MODULE_REJECTED:legacy_exceptions')
})

it('does not admit typed references or SIMD with exceptions enabled', () => {
  for (const type of [0x63, 0x7b]) {
    expect(() => instrumentWasmModule(wasm({ types: [VOID, [0x60, 1, type, 0]] }), {
      allowExceptions: true,
    })).toThrow(type === 0x63 ? 'valtype_0x63' : 'simd')
  }
})
