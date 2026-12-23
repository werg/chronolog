/**
 * The limits every engine puts on a module, checked before the engine sees it.
 *
 * The WebAssembly JavaScript Interface fixes them exactly: "An implementation must reject a module
 * that exceeds one of the following limits with a CompileError"
 * (https://webassembly.github.io/spec/js-api/#limits, "Implementation-defined Limits"; the numbers
 * below are from the Editor's Draft of 11 December 2026, the same as in
 * https://www.w3.org/TR/wasm-js-api-2/#limits).
 *
 * A program's source is validated when it is admitted, so a source over a limit is refused there.
 * But what runs is the source lowered, metered and, for a continuation, transformed, and each of
 * those makes it larger: a module the engine accepts can become one it refuses. An error of the
 * engine says nothing the device may record, since it could be the device's own, so without this
 * check such a program had no outcome at all. The check is a pure function of the bytes: every
 * engine and every replica refuses the same module.
 *
 * It covers what a rewrite can add to. Table initializers and memory limits stay as the admitted
 * source has them. A table's entries have a limit of our own (`WASM_TABLE_ENTRIES`).
 */
import { WasmModuleRejectedError, WasmReader } from './wasm-instrumentation.js'

/** The limits, by the reason a module over one is refused with (`wasm_limit_<name>`). */
export const WASM_ENGINE_LIMITS = {
  module_size: 1_073_741_824,
  types: 1_000_000,
  functions: 1_000_000,
  imports: 1_000_000,
  exports: 1_000_000,
  globals: 1_000_000,
  tags: 1_000_000,
  data_segments: 100_000,
  tables: 100_000,
  memories: 100,
  parameters: 1_000,
  results: 1_000,
  /** One function body, its local declarations included. */
  function_size: 7_654_321,
  /** One function's locals, its parameters included. */
  locals: 50_000,
} as const

/**
 * The most entries all tables a module defines may start with. An engine allocates them when it
 * instantiates the module, about 32 bytes each in V8, before any fuel is spent; the 10,000,000 it
 * allows for each table would take more memory than a browser tab has. A program cannot grow a
 * table (the metering refuses the instruction). The largest measured is LLVM's with 41,417 entries,
 * CPython has 8,304 and SQLite 982: this is over 12 times the largest. A run holds at most 17
 * processes, one inside the other, so its tables stay under 300 MB.
 */
export const WASM_TABLE_ENTRIES = 1 << 19

type Limit = keyof typeof WASM_ENGINE_LIMITS

function within(limit: Limit, n: number): void {
  if (n > WASM_ENGINE_LIMITS[limit]) throw new WasmModuleRejectedError(`wasm_limit_${limit}`)
}

/** Sections that begin with the number of what they define. */
const COUNTED: ReadonlyMap<number, Limit> = new Map([
  [1, 'types'], [2, 'imports'], [3, 'functions'], [6, 'globals'], [7, 'exports'], [11, 'data_segments'], [13, 'tags'],
])

const skipValType = (r: WasmReader): void => {
  const b = r.byte()
  if (b === 0x63 || b === 0x64) r.skipSleb(5)
}

const skipLimits = (r: WasmReader): void => {
  const flags = r.byte()
  r.skipSleb(10)
  if ((flags & 1) !== 0) r.skipSleb(10)
}

/**
 * Refuse a module over one of the limits (`WasmModuleRejectedError`, `wasm_limit_<name>`). Reads
 * the counts, the types, the imports, the tables and each function's size and local declarations,
 * never an instruction.
 */
export function assertWasmEngineLimits(bytes: Uint8Array): void {
  within('module_size', bytes.byteLength)
  const r = new WasmReader(bytes)
  r.pos = 8
  const params: number[] = []
  const funcTypes: number[] = []
  let tables = 0
  let memories = 0
  while (!r.done) {
    const id = r.byte()
    const size = r.u32()
    const end = r.pos + size
    if (end > bytes.byteLength) throw new WasmModuleRejectedError('section_size')
    const counted = COUNTED.get(id)
    const n = counted === undefined && id !== 4 && id !== 5 && id !== 10 ? 0 : r.u32()
    if (counted !== undefined) within(counted, n)
    if (id === 1) {
      for (let i = 0; i < n; i++) {
        if (r.byte() !== 0x60) throw new WasmModuleRejectedError('non_func_type')
        const p = r.u32()
        within('parameters', p)
        for (let j = 0; j < p; j++) skipValType(r)
        const q = r.u32()
        within('results', q)
        for (let j = 0; j < q; j++) skipValType(r)
        params.push(p)
      }
    } else if (id === 2) {
      for (let i = 0; i < n; i++) {
        r.skip(r.u32())
        r.skip(r.u32())
        const kind = r.byte()
        if (kind === 0x00) r.u32()
        else if (kind === 0x01) { tables++; skipValType(r); skipLimits(r) }
        else if (kind === 0x02) { memories++; skipLimits(r) }
        else if (kind === 0x03) { skipValType(r); r.byte() }
        else if (kind === 0x04) { r.byte(); r.u32() }
        else throw new WasmModuleRejectedError('import_kind')
      }
    } else if (id === 3) {
      for (let i = 0; i < n; i++) funcTypes.push(r.u32())
    } else if (id === 4) {
      tables += n
      let entries = 0
      for (let i = 0; i < n; i++) {
        // Metered and transformed modules have plain tables only, never one with an initial value
        if (r.peek() === 0x40) throw new WasmModuleRejectedError('table_type')
        skipValType(r)
        const flags = r.byte()
        entries += r.u32()
        if ((flags & 1) !== 0) r.u32()
      }
      if (entries > WASM_TABLE_ENTRIES) throw new WasmModuleRejectedError('wasm_limit_table_entries')
    } else if (id === 5) memories += n
    else if (id === 10) {
      for (let i = 0; i < n; i++) {
        const bodySize = r.u32()
        within('function_size', bodySize)
        const bodyEnd = r.pos + bodySize
        let locals = params[funcTypes[i] ?? -1] ?? 0
        const groups = r.u32()
        for (let g = 0; g < groups; g++) { locals += r.u32(); skipValType(r) }
        within('locals', locals)
        r.pos = bodyEnd
      }
    }
    r.pos = end
  }
  within('tables', tables)
  within('memories', memories)
}
