/**
 * Lowers a program built for `wasm32-wasip1-threads` to plain Wasm (docs/THREADS.md). Threads take turns, and no other runs
 * between two instructions of one, so an atomic instruction is the plain ones that do the same. This pass makes of the module
 * one that the rules know (docs/WASM_RULES.md):
 *
 * - The shared memory is a memory of its own, exported as `memory`.
 * - Atomic loads and stores are plain ones, a fence is nothing, and what reads and writes at once is a load and a store, with
 *   locals of its own. An address that is not aligned works, where the instruction would trap.
 * - `memory.atomic.wait` compares and then asks the host to wait, `notify` tells it to wake: `wasi_ext.futex_wait(address,
 *   nanoseconds)` and `futex_wake(address, count)`, each in a function that this pass adds. `wasi.thread-spawn` is
 *   `wasi_ext.thread_start`.
 * - The start function, which puts the data in its place, is what `_start` and `_initialize` call first.
 * - A data segment that was dropped is still there. What the linker writes never asks for it again. `memory.init` is a call of
 *   a function that does nothing else, so that a program that stops never stops in one with a segment (`wasm-pausing.ts`).
 *
 * Exceptions are lowered before it.
 *
 * A library that a program loads has the program's memory and no start of its own: only its atomic instructions are lowered, and one that
 * waits or wakes by itself, rather than with a call of the C library, is refused.
 */
import { utf8 } from '@chronolog/canonical'
import { encodeS64, encodeU32, skipImmediates, WasmModuleRejectedError, WasmReader, type InstrumentationPolicy } from './wasm-instrumentation.js'

/** Names, for proofs, what `lowerWasmThreads` makes of a module, byte for byte: a change of its output takes a new version. */
export const WASM_THREADS_LOWERING = 'chronolog-wasm-threads-lowering/v1'

const PLAIN: InstrumentationPolicy = { native: false }
const I32 = 0x7f, I64 = 0x7e
const SHARED = 2
const EXT = 'wasi_ext'
const reject = (reason: string): never => { throw new WasmModuleRejectedError(reason) }

interface Section { readonly id: number; readonly bytes: Uint8Array }
function sectionsOf(bytes: Uint8Array): Section[] {
  const r = new WasmReader(bytes), out: Section[] = []
  if (bytes.byteLength < 8) reject('unexpected_end')
  r.skip(8)
  while (!r.done) {
    const id = r.byte(), size = r.u32(), start = r.pos
    r.skip(size)
    out.push({ id, bytes: bytes.subarray(start, r.pos) })
  }
  return out
}

/** Reads past what an import is, and says whether that is a shared memory. */
function importedShared(r: WasmReader): boolean {
  const kind = r.byte()
  if (kind === 0) r.u32()
  else if (kind === 1 || kind === 2) {
    if (kind === 1) r.byte()
    const flags = r.byte()
    r.u32()
    if (flags & 1) r.u32()
    return kind === 2 && (flags & SHARED) !== 0
  } else if (kind === 3) { r.byte(); r.byte() }
  else reject('import_kind')
  return false
}

/** Whether a module has a shared memory, as every program for threads. */
export function hasWasmThreads(bytes: Uint8Array): boolean {
  return sectionsOf(bytes).some(({ id, bytes }) => {
    const r = new WasmReader(bytes)
    if (id === 5) return r.u32() > 0 && (r.byte() & SHARED) !== 0
    if (id !== 2) return false
    for (let n = r.u32(); n > 0; n--) { r.name(); r.name(); if (r.peek() === 4) return false; if (importedShared(r)) return true }
    return false
  })
}

/** Whether the code of a module has atomic instructions, as a library for programs with threads may. */
function hasAtomics(code: Uint8Array | undefined): boolean {
  if (code === undefined || !code.includes(0xfe)) return false
  const r = new WasmReader(code)
  for (let n = r.u32(); n > 0; n--) {
    const end = r.u32() + r.pos
    for (let groups = r.u32(); groups > 0; groups--) { r.u32(); r.byte() }
    while (r.pos < end) {
      const op = r.byte()
      if (op === 0xfe) return true
      skipImmediates(r, op, PLAIN)
    }
  }
  return false
}

/** Each width of an atomic instruction, in the order of the opcodes: its type, its plain load and store, and their alignment. */
const WIDTHS = [
  { type: I32, load: 0x28, store: 0x36, align: 2 }, { type: I64, load: 0x29, store: 0x37, align: 3 },
  { type: I32, load: 0x2d, store: 0x3a, align: 0 }, { type: I32, load: 0x2f, store: 0x3b, align: 1 },
  { type: I64, load: 0x31, store: 0x3c, align: 0 }, { type: I64, load: 0x33, store: 0x3d, align: 1 }, { type: I64, load: 0x35, store: 0x3e, align: 2 },
] as const
/** What `rmw` does with the old value and the operand: `add`, `sub`, `and`, `or`, `xor`, of either type; then `xchg` and `cmpxchg`. */
const OPERATIONS = [[0x6a, 0x7c], [0x6b, 0x7d], [0x71, 0x83], [0x72, 0x84], [0x73, 0x85]] as const
const NOTIFY = 0, WAIT32 = 1, WAIT64 = 2, FENCE = 3, LOAD = 0x10, STORE = 0x17, RMW = 0x1e, XCHG = 5, CMPXCHG = 6, LAST = 0x4e
/** From here on a number stands for `memory.init` of a segment. */
const INIT = 0x100

interface Helper { readonly params: readonly number[]; readonly result: number | null; readonly code: readonly number[] }
/** The function for an instruction. Its last parameter is the instruction's offset, which begins as part of the address. */
function helperOf(sub: number, hostWait: number, hostWake: number): Helper {
  if (sub >= INIT) return { params: [I32, I32, I32], result: null, code: [0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 8, ...encodeU32(sub - INIT), 0] }
  const at = (offset: number) => [0x20, 0, 0x20, offset, 0x6a, 0x22, 0]
  if (sub === NOTIFY) return { params: [I32, I32, I32], result: I32, code: [...at(2), 0x20, 1, 0x10, ...encodeU32(hostWake)] }
  if (sub === WAIT32 || sub === WAIT64) {
    const wide = sub === WAIT64
    return { params: [I32, wide ? I64 : I32, I64, I32], result: I32, code: [
      ...at(3), wide ? 0x29 : 0x28, wide ? 3 : 2, 0, 0x20, 1, wide ? 0x52 : 0x47, 0x04, 0x40, 0x41, 1, 0x0f, 0x0b, // 1: another value
      0x20, 0, 0x20, 2, 0x10, ...encodeU32(hostWait),
    ] }
  }
  return reject('atomic_opcode')
}

/** What an instruction that reads and writes becomes. `local`: the number of the function's own `n`th local of a type for this. */
function exchange(sub: number, offset: number, local: (type: number, n: number) => number): number[] {
  const { type, load, store, align } = WIDTHS[(sub - RMW) % 7]!, operation = Math.floor((sub - RMW) / 7), wide = type === I64
  const get = (l: number) => [0x20, ...encodeU32(l)], set = (l: number) => [0x21, ...encodeU32(l)], tee = (l: number) => [0x22, ...encodeU32(l)]
  const at = [align, ...encodeU32(offset)], address = local(I32, 0), old = local(type, 1), operand = local(type, 2)
  if (operation === CMPXCHG) {
    // Of what is expected, only as many bits count as are read
    const expected = local(type, 3), bits = 8 << align, wrapped = bits === (wide ? 64 : 32) ? [] : [wide ? 0x42 : 0x41, ...encodeS64((1n << BigInt(bits)) - 1n), wide ? 0x83 : 0x71]
    return [...set(operand), ...set(expected), ...tee(address), load, ...at, ...tee(old), ...get(expected), ...wrapped, wide ? 0x51 : 0x46,
      0x04, 0x40, ...get(address), ...get(operand), store, ...at, 0x0b, ...get(old)]
  }
  return [...set(operand), ...tee(address), ...get(address), load, ...at, ...(operation === XCHG ? [...set(old), ...get(operand)] : [...tee(old), ...get(operand), OPERATIONS[operation]![wide ? 1 : 0]]),
    store, ...at, ...get(old)]
}

/** A module of parts, each part a run of bytes. */
class Parts {
  readonly #parts: (Uint8Array | readonly number[])[] = []
  length = 0
  push(...parts: (Uint8Array | readonly number[])[]): this {
    for (const part of parts) { this.#parts.push(part); this.length += part.length }
    return this
  }
  sized(of: Parts): this { this.push(encodeU32(of.length)); for (const part of of.#parts) this.push(part); return this }
  bytes(): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(this.length)
    let at = 0
    for (const part of this.#parts) { out.set(part, at); at += part.length }
    return out
  }
}

/** The module without threads' instructions, or `bytes` where it has no shared memory; a library (`side`) without its atomic ones, or `bytes`. */
export function lowerWasmThreads(bytes: Uint8Array, linking?: 'side'): Uint8Array {
  const side = linking === 'side'
  if (!side && !hasWasmThreads(bytes)) return bytes
  const sections = sectionsOf(bytes), body = (id: number) => sections.find(s => s.id === id)?.bytes
  if (side && !hasAtomics(body(10))) return bytes
  if (side && hasWasmThreads(bytes)) reject('side_shared_memory')
  const count = (id: number): number => { const b = body(id); return b === undefined ? 0 : new WasmReader(b).u32() }

  // Imports: the memory goes, thread-spawn has the host's name, and the two calls to wait and wake come last
  const imports = new Parts()
  let importedFunctions = 0, kept = 0, memory: Uint8Array | null = null
  const memoryOf = (r: WasmReader): Uint8Array => {
    const flags = r.byte(), min = r.u32()
    if ((flags & 1) === 0) reject('shared_memory_unbounded')
    return new Uint8Array([1, 1, ...encodeU32(min), ...encodeU32(r.u32())])
  }
  if (body(2) !== undefined) {
    const r = new WasmReader(body(2)!)
    for (let n = r.u32(); n > 0; n--) {
      const start = r.pos, module = r.name(), name = r.name(), described = r.pos, kind = r.peek()
      if (kind === 2 && !side) {
        if (memory !== null) reject('multi_memory')
        r.byte()
        memory = memoryOf(r)
        continue
      }
      importedShared(r)
      kept++
      if (kind === 0) importedFunctions++
      if (kind === 0 && module === 'wasi' && name === 'thread-spawn') imports.push(nameOf(EXT), nameOf('thread_start'), cut(r, described, r.pos))
      else imports.push(cut(r, start, r.pos))
    }
  }
  const memories = body(5)
  if (memories !== undefined) {
    const r = new WasmReader(memories), n = r.u32()
    if (n > 0) { if (n > 1 || memory !== null) reject('multi_memory'); memory = memoryOf(r) }
  }

  const functions = count(3), types = count(1), hostWait = importedFunctions, hostWake = importedFunctions + 1, shift = side ? 0 : 2
  const moved = (f: number): number => f < importedFunctions ? f : f + shift
  const helpers = new Map<number, number>(), firstOwn = importedFunctions + shift + functions
  const helper = (sub: number): number => {
    if (side) reject(sub >= INIT ? 'side_passive_segment' : 'side_atomic_wait')
    let f = helpers.get(sub)
    if (f === undefined) helpers.set(sub, f = firstOwn + helpers.size)
    return f
  }

  const code = new Parts()
  {
    const r = new WasmReader(body(10) ?? new Uint8Array([0]))
    if (r.u32() !== functions) reject('function_count')
    const params = parameters(body(1)), typeOf = new WasmReader(body(3) ?? new Uint8Array([0]))
    typeOf.u32()
    for (let n = functions; n > 0; n--) {
      const size = r.u32(), end = r.pos + size, out = new Parts(), groups = r.u32(), declared = r.pos
      let locals = params[typeOf.u32()] ?? reject('type_index')
      for (let i = 0; i < groups; i++) { locals += r.u32(); r.byte() }
      const instructions = r.pos, added = new Map<number, number>(), types: number[] = []
      const local = (type: number, n: number): number => {
        const key = n * 256 + type
        let l = added.get(key)
        if (l === undefined) { added.set(key, l = locals + types.length); types.push(type) }
        return l
      }
      let copied = r.pos
      /** What stands between `copied` and `from` stays; `by` takes the place of what was read since. */
      const replace = (from: number, by: readonly number[]): void => { out.push(cut(r, copied, from), by); copied = r.pos }
      while (r.pos < end) {
        const start = r.pos, op = r.byte()
        if (op === 0x10 || op === 0xd2) {
          const f = r.u32()
          if (f >= importedFunctions) replace(start, [op, ...encodeU32(moved(f))])
        } else if (op === 0xfe) {
          const sub = r.u32()
          if (sub === FENCE) { r.byte(); replace(start, []); continue }
          if (sub > LAST || (sub > FENCE && sub < LOAD)) reject('atomic_opcode')
          const align = r.u32(), offset = r.u32()
          if (sub >= LOAD && sub < RMW) replace(start, [sub < STORE ? WIDTHS[sub - LOAD]!.load : WIDTHS[sub - STORE]!.store, ...encodeU32(align), ...encodeU32(offset)])
          else if (sub >= RMW) replace(start, exchange(sub, offset, local))
          else replace(start, [0x41, ...encodeS64(BigInt(offset | 0)), 0x10, ...encodeU32(helper(sub))])
        } else if (op === 0xfc && r.peek() === 8) {
          r.byte()
          const segment = r.u32()
          r.byte()
          replace(start, [0x10, ...encodeU32(helper(INIT + segment))])
        } else if (skipImmediates(r, op, PLAIN) === 9 && op === 0xfc) replace(start, [])
      }
      if (r.pos !== end) reject('function_body')
      out.push(cut(r, copied, end))
      code.sized(new Parts().push(encodeU32(groups + types.length), cut(r, declared, instructions), types.flatMap(t => [1, t]), out.bytes()))
    }
  }

  // The start function first, then the program's entry
  const start = body(8) === undefined ? null : moved(new WasmReader(body(8)!).u32()), entries: { readonly index: number; readonly calls: number }[] = []
  const own = [...helpers.keys()].map(sub => helperOf(sub, hostWait, hostWake)), exported = new Parts()
  let exports = 0, exportsMemory = false
  if (body(7) !== undefined) {
    const r = new WasmReader(body(7)!)
    for (let n = r.u32(); n > 0; n--) {
      const name = r.name(), kind = r.byte()
      let index = r.u32()
      if (kind === 0) index = moved(index)
      if (kind === 0 && start !== null && (name === '_start' || name === '_initialize')) {
        entries.push({ index: firstOwn + own.length + entries.length, calls: index })
        index = entries.at(-1)!.index
      }
      if (kind === 2) exportsMemory ||= name === 'memory'
      exported.push(nameOf(name), [kind], encodeU32(index))
      exports++
    }
  }
  if (!side && start !== null && entries.length === 0) reject('start_without_entry')
  if (!side && !exportsMemory) { exported.push(nameOf('memory'), [2, 0]); exports++ }

  const waitType = types, wakeType = types + 1, entryType = types + 2, ownType = types + 3
  const typeSection = new Parts().push(encodeU32(ownType + own.length), rest(body(1), 'type_index'),
    [0x60, 2, I32, I64, 1, I32], [0x60, 2, I32, I32, 1, I32], [0x60, 0, 0], ...own.map(h => [0x60, h.params.length, ...h.params, ...(h.result === null ? [0] : [1, h.result])]))
  if (!side) imports.push(nameOf(EXT), nameOf('futex_wait'), [0, ...encodeU32(waitType)], nameOf(EXT), nameOf('futex_wake'), [0, ...encodeU32(wakeType)])
  for (const h of own) code.sized(new Parts().push([0], h.code, [0x0b]))
  for (const { calls } of entries) code.sized(new Parts().push([0, 0x10, ...encodeU32(start!), 0x10, ...encodeU32(calls), 0x0b]))

  const made = new Map<number, Parts>([
    [1, typeSection],
    [2, new Parts().push(encodeU32(kept + shift)).push(imports.bytes())],
    [3, new Parts().push(encodeU32(functions + own.length + entries.length), rest(body(3)), ...own.map((_, i) => encodeU32(ownType + i)), ...entries.map(() => encodeU32(entryType)))],
    ...(side ? [] : [[5, new Parts().push(memory!)]] as const),
    [7, new Parts().push(encodeU32(exports), exported.bytes())],
    [10, new Parts().push(encodeU32(functions + own.length + entries.length), code.bytes())],
  ])
  if (body(9) !== undefined) made.set(9, elements(body(9)!, moved))
  if (body(6) !== undefined) made.set(6, globals(body(6)!, moved))
  const out = new Parts().push([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
  // Names and other custom sections would speak of the functions by their old numbers
  for (const id of [1, 2, 3, 4, 5, 6, 7, 9, 12, 10, 11]) {
    const section = made.get(id) ?? (body(id) === undefined ? undefined : new Parts().push(body(id)!))
    if (section !== undefined) out.push([id]).sized(section)
  }
  const lowered = out.bytes()
  if (!WebAssembly.validate(lowered)) reject('threads_lowering_invalid')
  return lowered
}

/** The bytes from `start` to `end` of what `r` reads. */
const cut = (r: WasmReader, start: number, end: number): Uint8Array => r.bytes.subarray(start, end)
const nameOf = (name: string): number[] => { const b = utf8(name); return [...encodeU32(b.length), ...b] }
/** A section's entries, without their number. */
function rest(bytes: Uint8Array | undefined, missing?: string): Uint8Array {
  if (bytes === undefined) return missing === undefined ? new Uint8Array() : reject(missing)
  const r = new WasmReader(bytes)
  r.u32()
  return bytes.subarray(r.pos)
}

/** How many parameters the functions of each type have. */
function parameters(types: Uint8Array | undefined): number[] {
  const r = new WasmReader(types ?? new Uint8Array([0]))
  return Array.from({ length: r.u32() }, () => {
    if (r.byte() !== 0x60) reject('type_form')
    const n = r.u32()
    r.skip(n)
    r.skip(r.u32())
    return n
  })
}

/** Copies a constant expression with its functions `moved`. */
function constant(r: WasmReader, out: Parts, moved: (f: number) => number): void {
  for (;;) {
    const start = r.pos, op = r.byte()
    if (op === 0xd2) out.push([op, ...encodeU32(moved(r.u32()))])
    else {
      if (op === 0xfd) { if (r.u32() !== 12) reject('constant_opcode'); r.skip(16) } else skipImmediates(r, op, PLAIN)
      out.push(cut(r, start, r.pos))
    }
    if (op === 0x0b) return
  }
}

function globals(bytes: Uint8Array, moved: (f: number) => number): Parts {
  const r = new WasmReader(bytes), n = r.u32(), out = new Parts().push(encodeU32(n))
  for (let i = 0; i < n; i++) { out.push([r.byte(), r.byte()]); constant(r, out, moved) }
  return out
}

function elements(bytes: Uint8Array, moved: (f: number) => number): Parts {
  const r = new WasmReader(bytes), n = r.u32(), out = new Parts().push(encodeU32(n))
  for (let i = 0; i < n; i++) {
    const flags = r.u32()
    if (flags > 7) reject('element_flags')
    out.push(encodeU32(flags))
    if ((flags & 1) === 0) {
      if (flags & 2) out.push(encodeU32(r.u32()))
      constant(r, out, moved)
    }
    if (flags & 3) out.push([r.byte()])
    const items = r.u32()
    out.push(encodeU32(items))
    for (let k = 0; k < items; k++) if (flags & 4) constant(r, out, moved); else out.push(encodeU32(moved(r.u32())))
  }
  return out
}
