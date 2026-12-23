import { expect, it } from 'vitest'
import { instrumentWasmModule, WasmReader } from './wasm-instrumentation.js'

const VOID = [0x60, 0, 0]
const END = 0x0b

function wasm({
  types = [VOID], tags, imports, exports = [1, 1, 0x66, 0, 0],
  bodies = [[0, END]], functions = [0],
}: {
  types?: number[][]; tags?: number[]; imports?: number[]
  exports?: number[]; bodies?: number[][]; functions?: number[]
} = {}): Uint8Array<ArrayBuffer> {
  const section = (id: number, body: number[] | undefined): number[] =>
    body === undefined ? [] : [id, body.length, ...body]
  return Uint8Array.of(
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [types.length, ...types.flat()]),
    ...section(2, imports),
    ...section(3, [functions.length, ...functions]),
    ...section(13, tags),
    ...section(7, exports),
    ...section(10, [bodies.length, ...bodies.flatMap(body => [body.length, ...body])]),
  )
}

// Programs with exceptions are lowered first (wasm-exception-lowering.ts); metering admits none.
it('rejects tag sections, tag imports and exception opcodes', () => {
  const sources = [
    wasm({ tags: [1, 0, 0] }),
    wasm({ bodies: [[0, 0x1f, 0x40, 0, END, END]] }),
    wasm({ tags: [1, 0, 0], bodies: [[0, 0x08, 0, END]] }),
  ]
  for (const source of sources) {
    expect(WebAssembly.validate(source)).toBe(true)
    expect(() => instrumentWasmModule(source)).toThrow('WASM_MODULE_REJECTED:exceptions')
  }
  const imported = wasm({ imports: [1, 1, 0x6d, 1, 0x74, 4, 0, 0] })
  expect(WebAssembly.validate(imported)).toBe(true)
  expect(() => instrumentWasmModule(imported)).toThrow('WASM_MODULE_REJECTED:tag_import_forbidden')
})

it('reads an unsigned LEB128 of one to five bytes, and refuses one cut short, too long or past 32 bits', () => {
  const read = (...bytes: number[]) => {
    const r = new WasmReader(Uint8Array.from(bytes))
    return [r.u32(), r.pos]
  }
  expect(read(0x00)).toEqual([0, 1])
  expect(read(0x7f, 0x01)).toEqual([127, 1])
  expect(read(0x80, 0x01)).toEqual([128, 2])
  expect(read(0xe5, 0x8e, 0x26)).toEqual([624_485, 3])
  expect(read(0xff, 0xff, 0xff, 0xff, 0x0f)).toEqual([0xffff_ffff, 5])
  // A non-minimal encoding is read as its value
  expect(read(0x80, 0x80, 0x00)).toEqual([0, 3])
  expect(() => read()).toThrow('WASM_MODULE_REJECTED:unexpected_end')
  expect(() => read(0x80, 0x80)).toThrow('WASM_MODULE_REJECTED:unexpected_end')
  expect(() => read(0x80, 0x80, 0x80, 0x80, 0x80, 0x00)).toThrow('WASM_MODULE_REJECTED:leb_too_long')
  expect(() => read(0xff, 0xff, 0xff, 0xff, 0x1f)).toThrow('WASM_MODULE_REJECTED:leb_overflow')
})

it('refuses a module with one memory that names it as one of several, which an engine that runs one memory only does not know', () => {
  const ZERO = [0x41, 0], DROP = 0x1a
  // Each instruction with the place for a memory in the form every engine knows, and in another
  const forms: Record<string, [number[], number[]]> = {
    'memory.size': [[0x3f, 0, DROP], [0x3f, 0x80, 0, DROP]],
    'memory.grow': [[...ZERO, 0x40, 0, DROP], [...ZERO, 0x40, 0x80, 0, DROP]],
    'i32.load': [[...ZERO, 0x28, 2, 0, DROP], [...ZERO, 0x28, 0x42, 0, 0, DROP]],
    'memory.copy': [[...ZERO, ...ZERO, ...ZERO, 0xfc, 10, 0, 0], [...ZERO, ...ZERO, ...ZERO, 0xfc, 10, 0, 0x80, 0]],
    'memory.fill': [[...ZERO, ...ZERO, ...ZERO, 0xfc, 11, 0], [...ZERO, ...ZERO, ...ZERO, 0xfc, 11, 0x80, 0]],
  }
  const module = (body: number[], memories: number[]) => Uint8Array.of(
    0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, ...VOID, 3, 2, 1, 0, 5, memories.length, ...memories, 10, body.length + 4, 1, body.length + 2, 0, ...body, END,
  )
  const ONE = [1, 1, 1, 1], TWO = [2, 1, 1, 1, 1, 1, 1]
  for (const [name, [plain, other]] of Object.entries(forms)) {
    for (const fixedMemories of [false, true]) {
      expect(() => instrumentWasmModule(module(plain, ONE), { fixedMemories }), name).not.toThrow()
      expect(() => instrumentWasmModule(module(other, ONE), { fixedMemories }), name).toThrow('WASM_MODULE_REJECTED')
    }
    // With several memories it is how they are named
    if (name !== 'memory.grow') expect(() => instrumentWasmModule(module(other, TWO), { fixedMemories: true }), name).not.toThrow()
  }
})
