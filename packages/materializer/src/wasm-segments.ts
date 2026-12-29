import { skipValType } from './wasm-compile-budget.js'
import { WasmModuleRejectedError, WasmReader } from './wasm-reader.js'

/** What a module is instantiated with, as far as its segments need it. */
export interface SegmentHost {
  /** The value of an imported i32 global; undefined for any other global. */
  readonly global?: (module: string, name: string) => number | undefined
  /** The length in bytes of the memory, and in slots of the table, that is passed in. */
  readonly memoryBytes?: number
  readonly tableLength?: number
}

/**
 * Whether the active data and element segments of `bytes` lie within the memory and tables they
 * fill. Instantiation traps when one does not, and an engine may report its own lack of memory the
 * same way, so a run asks here: the answer is the module's, the same on every device. Throws
 * `WasmModuleRejectedError` for bytes it cannot read and for an offset it cannot work out.
 */
export function segmentsFit(bytes: Uint8Array, host: SegmentHost = {}): boolean {
  const r = new WasmReader(bytes)
  const globals: (number | undefined)[] = [], tables: number[] = [], memories: number[] = []
  const limitsMin = (): number => {
    const flags = r.byte(), min = r.u32()
    if ((flags & 1) !== 0) r.u32()
    return min
  }
  const offset = (): number => {
    const value = constant(r, globals)
    if (value === undefined) throw new WasmModuleRejectedError('segment_offset')
    return value >>> 0
  }
  const within = (at: number, length: number, sizes: readonly number[], index: number): boolean => {
    const size = sizes[index]
    if (size === undefined) throw new WasmModuleRejectedError('segment_target')
    return at + length <= size
  }
  let fit = true
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (id === 2) {
      for (let n = r.u32(); n > 0; n--) {
        const module = r.name(), name = r.name(), kind = r.byte()
        if (kind === 0) r.u32()
        else if (kind === 1) { skipValType(r); limitsMin(); tables.push(host.tableLength ?? 0) }
        else if (kind === 2) { limitsMin(); memories.push(host.memoryBytes ?? 0) }
        else if (kind === 3) { skipValType(r); r.byte(); globals.push(host.global?.(module, name)) }
        else if (kind === 4) { r.byte(); r.u32() } // an exception's tag
        else throw new WasmModuleRejectedError('import_kind')
      }
    } else if (id === 4) {
      for (let n = r.u32(); n > 0; n--) {
        // 0x40 0x00: a table whose entries start with a value of their own
        const filled = r.peek() === 0x40
        if (filled) r.skip(2)
        skipValType(r)
        tables.push(limitsMin())
        if (filled) constant(r, globals)
      }
    } else if (id === 5) {
      for (let n = r.u32(); n > 0; n--) memories.push(limitsMin() * 65_536)
    } else if (id === 6) {
      for (let n = r.u32(); n > 0; n--) { skipValType(r); r.byte(); globals.push(constant(r, globals)) }
    } else if (id === 9) {
      for (let n = r.u32(); n > 0; n--) {
        const flags = r.u32(), active = (flags & 1) === 0
        const table = active && (flags & 2) !== 0 ? r.u32() : 0
        const at = active ? offset() : 0
        if ((flags & 3) !== 0) { if ((flags & 4) !== 0) skipValType(r); else r.byte() }
        const length = r.u32()
        for (let i = 0; i < length; i++) if ((flags & 4) !== 0) constant(r, globals); else r.u32()
        if (active && !within(at, length, tables, table)) fit = false
      }
    } else if (id === 11) {
      for (let n = r.u32(); n > 0; n--) {
        const flags = r.u32(), active = (flags & 1) === 0
        const memory = flags === 2 ? r.u32() : 0
        const at = active ? offset() : 0
        const length = r.u32()
        r.skip(length)
        if (active && !within(at, length, memories, memory)) fit = false
      }
    }
    r.pos = end
  }
  return fit
}

/** How long the table is, as a program begins, that it exports for its libraries to share; null where it exports none. */
export function sharedTableLength(bytes: Uint8Array): number | null {
  const r = new WasmReader(bytes), tables: number[] = []
  const table = (): void => {
    skipValType(r)
    const flags = r.byte()
    tables.push(r.u32())
    if ((flags & 1) !== 0) r.u32()
  }
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (id === 2) {
      for (let n = r.u32(); n > 0; n--) {
        r.name()
        r.name()
        const kind = r.byte()
        if (kind === 1) table()
        else if (kind === 0) r.u32()
        else if (kind === 2) { const flags = r.byte(); r.u32(); if ((flags & 1) !== 0) r.u32() }
        else if (kind === 3) { skipValType(r); r.byte() }
        else { r.byte(); r.u32() }
      }
    } else if (id === 4) {
      for (let n = r.u32(); n > 0; n--) table()
    } else if (id === 7) {
      for (let n = r.u32(); n > 0; n--) {
        const name = r.name(), kind = r.byte(), index = r.u32()
        if (kind === 1 && name === '__indirect_function_table') return tables[index] ?? null
      }
    }
    r.pos = end
  }
  return null
}

/** The i32 value of a constant expression, or undefined when it gives a value of another type. */
function constant(r: WasmReader, globals: readonly (number | undefined)[]): number | undefined {
  const stack: (number | undefined)[] = []
  for (;;) {
    const op = r.byte()
    if (op === 0x0b) return stack.pop()
    if (op === 0x41) stack.push(sleb32(r))
    else if (op === 0x42) { r.skipSleb(10); stack.push(undefined) }
    else if (op === 0x43) { r.skip(4); stack.push(undefined) }
    else if (op === 0x44) { r.skip(8); stack.push(undefined) }
    else if (op === 0x23) stack.push(globals[r.u32()])
    else if (op === 0xd2) { r.u32(); stack.push(undefined) }
    else if (op === 0xd0) { r.skipSleb(5); stack.push(undefined) }
    else if (op === 0xfd && r.u32() === 12) { r.skip(16); stack.push(undefined) }
    else if (op === 0x7c || op === 0x7d || op === 0x7e) { stack.pop(); stack.pop(); stack.push(undefined) }
    else if (op === 0x6a || op === 0x6b || op === 0x6c) {
      const b = stack.pop(), a = stack.pop()
      stack.push(a === undefined || b === undefined ? undefined : op === 0x6a ? (a + b) | 0 : op === 0x6b ? (a - b) | 0 : Math.imul(a, b))
    } else throw new WasmModuleRejectedError(`const_expr_0x${op.toString(16)}`)
  }
}

function sleb32(r: WasmReader): number {
  let result = 0
  for (let shift = 0; shift < 35; shift += 7) {
    const b = r.byte()
    result |= (b & 0x7f) << shift
    if ((b & 0x80) === 0) return shift < 28 && (b & 0x40) !== 0 ? result | (-1 << (shift + 7)) : result
  }
  throw new WasmModuleRejectedError('leb_too_long')
}
