/**
 * Lower Wasm exception handling to plain Wasm (docs/WASI_PROCESSES.md, "Exceptions").
 *
 * A program built with `-fwasm-exceptions` carries both forms of the proposal: the standard one
 * (`try_table`, `throw`, `throw_ref`, `exnref`) and the legacy one (`try`, `catch`, `catch_all`,
 * `rethrow`, `delegate`); wasi-sdk 34 links legacy code from its C++ runtime with standard code from
 * its compiler. Binaryen's Asyncify cannot suspend either, and a host exception crossing a guest
 * `catch_all` would hand the guest an error that is not its own. This pass removes both forms, so
 * the program that is metered, suspended and checkpointed is ordinary Wasm:
 *
 * - The exception in flight is one mutable i64 global, `(tag + 1) << 32 | payload`, 0 when none.
 *   An `exnref` becomes an i64 of the same encoding, a null one 0. Only tags of the module with no
 *   payload or one i32 payload (C++'s `__cpp_exception`, setjmp's `__c_longjmp`) are admitted.
 * - `throw` sets the global and branches to the innermost handler of its function, or returns.
 *   After each call that may throw, a check continues that unwinding. A handler matches its
 *   clauses in order, clears the global and branches to the clause's label with the payload (and
 *   the handle, for `_ref` clauses). No match leaves the global set and unwinds further.
 * - Each exported function (and the start function) traps when an exception escapes it, as an
 *   uncaught exception does.
 *
 * The result has no tag section. Where a process stops, the exception in flight is that global
 * and the handles are i64 locals, so a checkpoint keeps them like any other state.
 */
import {
  encodeS64, encodeU32, skipImmediates, WasmModuleRejectedError, WasmReader, type InstrumentationPolicy,
} from './wasm-instrumentation.js'

const EH_POLICY: InstrumentationPolicy = { native: false, allowExceptions: true }
const EXNREF = 0x69
const NOEXN = 0x74
const I32 = 0x7f
const I64 = 0x7e
const F32 = 0x7d
const F64 = 0x7c
const reject = (reason: string): never => { throw new WasmModuleRejectedError(reason) }

interface FuncType { readonly params: number[]; readonly results: number[] }
interface Section { readonly id: number; readonly bytes: Uint8Array }

function sectionsOf(bytes: Uint8Array): Section[] {
  const r = new WasmReader(bytes)
  if (bytes.byteLength < 8) reject('unexpected_end')
  r.skip(8)
  const out: Section[] = []
  while (!r.done) {
    const id = r.byte()
    const size = r.u32()
    const start = r.pos
    r.skip(size)
    out.push({ id, bytes: bytes.subarray(start, r.pos) })
  }
  return out
}

function importsTag(bytes: Uint8Array): boolean {
  const r = new WasmReader(bytes)
  for (let n = r.u32(), i = 0; i < n; i++) {
    r.name(); r.name()
    const kind = r.byte()
    if (kind === 4) return true
    if (kind === 0) r.u32()
    else if (kind === 1) { r.byte(); if (r.byte() & 1) { r.u32(); r.u32() } else r.u32() }
    else if (kind === 2) { if (r.byte() & 1) { r.u32(); r.u32() } else r.u32() }
    else if (kind === 3) { r.byte(); r.byte() }
    else return false
  }
  return false
}

const valtype = (t: number): number => t === EXNREF ? I64 : t

function readValtype(r: WasmReader): number {
  const t = r.byte()
  if (t === I32 || t === I64 || t === F32 || t === F64 || t === 0x70 || t === 0x6f || t === EXNREF) return t
  return reject(`valtype_0x${t.toString(16)}`)
}

function vec(out: number[], items: readonly number[]): void {
  out.push(...encodeU32(items.length), ...items)
}

type Part = readonly number[] | Uint8Array

/** A growable byte buffer; a compiler-sized function as number[] would cost 8 bytes a byte. */
class Bytes {
  #buf = new Uint8Array(256)
  length = 0
  push(...bytes: number[]): void { this.append(bytes) }
  append(bytes: ArrayLike<number>): void {
    if (this.length + bytes.length > this.#buf.length) {
      const next = new Uint8Array(Math.max(this.#buf.length * 2, this.length + bytes.length))
      next.set(this.#buf.subarray(0, this.length))
      this.#buf = next
    }
    this.#buf.set(bytes, this.length)
    this.length += bytes.length
  }
  get bytes(): Uint8Array { return this.#buf.subarray(0, this.length) }
}

/** One section from parts, without spreading module-sized arrays into a call. */
function section(id: number, parts: readonly Part[]): Part[] {
  const size = parts.reduce((n, p) => n + p.length, 0)
  return [[id, ...encodeU32(size)], ...parts]
}

/** Lower every exception-handling instruction; a module without tags is returned unchanged. */
export function lowerWasmExceptions(bytes: Uint8Array): Uint8Array {
  const sections = sectionsOf(bytes)
  if (!sections.some(s => s.id === 13 || (s.id === 2 && importsTag(s.bytes)))) return bytes
  const types: FuncType[] = []
  const funcTypes: number[] = [] // type index of every function, imports first
  let importedFuncs = 0
  let importedGlobals = 0
  let definedGlobals = 0
  const tags: number[] = [] // payload arity (0 or 1 i32) of each tag
  for (const s of sections) {
    const r = new WasmReader(s.bytes)
    if (s.id === 1) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        if (r.byte() !== 0x60) reject('exception_type_form')
        const params = Array.from({ length: r.u32() }, () => readValtype(r))
        const results = Array.from({ length: r.u32() }, () => readValtype(r))
        types.push({ params, results })
      }
    } else if (s.id === 2) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        r.name(); r.name()
        const kind = r.byte()
        if (kind === 0) { funcTypes.push(r.u32()); importedFuncs++ }
        else if (kind === 1) { r.byte(); const flags = r.byte(); r.u32(); if (flags & 1) r.u32() }
        else if (kind === 2) { const flags = r.byte(); r.u32(); if (flags & 1) r.u32() }
        else if (kind === 3) { r.byte(); r.byte(); importedGlobals++ }
        else if (kind === 4) reject('exception_tag_import')
        else reject('import_kind')
      }
    } else if (s.id === 3) {
      for (let n = r.u32(), i = 0; i < n; i++) funcTypes.push(r.u32())
    } else if (s.id === 6) {
      definedGlobals = r.u32()
    } else if (s.id === 13) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        if (r.byte() !== 0) reject('exception_tag_attribute')
        const type = types[r.u32()] ?? reject('type_index')
        // A handle holds the tag and one i32, so only such payloads can be caught by reference.
        if (type.results.length !== 0 || type.params.length > 1 || (type.params.length === 1 && type.params[0] !== I32)) {
          reject('exception_tag_type')
        }
        tags.push(type.params.length)
      }
    }
  }
  const exnGlobal = importedGlobals + definedGlobals
  const codes = sections.find(s => s.id === 10)
  const bodies: Uint8Array[] = []
  if (codes !== undefined) {
    const r = new WasmReader(codes.bytes)
    for (let n = r.u32(), i = 0; i < n; i++) {
      const size = r.u32()
      const start = r.pos
      r.skip(size)
      bodies.push(codes.bytes.subarray(start, r.pos))
    }
  }
  if (bodies.length !== funcTypes.length - importedFuncs) reject('function_count')

  // Which functions may let an exception escape: those that throw or call indirectly, and
  // their callers. Calls to imports never raise a guest exception.
  const scans = bodies.map(scanBody)
  const callers = new Map<number, number[]>()
  const mayThrow = new Set<number>()
  const pending: number[] = []
  scans.forEach((scan, i) => {
    const f = importedFuncs + i
    for (const callee of scan.callees) {
      const list = callers.get(callee)
      if (list === undefined) callers.set(callee, [f])
      else list.push(f)
    }
    if (scan.throws || scan.indirect) { mayThrow.add(f); pending.push(f) }
  })
  for (let f = pending.pop(); f !== undefined; f = pending.pop()) {
    for (const caller of callers.get(f) ?? []) {
      if (!mayThrow.has(caller)) { mayThrow.add(caller); pending.push(caller) }
    }
  }

  const loweredBodies = bodies.map((body, i) => lowerBody(body, {
    type: types[funcTypes[importedFuncs + i]!] ?? reject('type_index'), types, tags, exnGlobal,
    tries: scans[i]!.tries, mayThrow: callee => mayThrow.has(callee),
  }))

  // Wrap exported functions and the start function: an exception that escapes them traps.
  const wrappers = new Map<number, number>()
  const wrapperOf = (f: number): number => {
    if (f < importedFuncs || !mayThrow.has(f)) return f
    let w = wrappers.get(f)
    if (w === undefined) {
      w = funcTypes.length + wrappers.size
      wrappers.set(f, w)
    }
    return w
  }
  const out: Part[] = [[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]]
  const rewritten = new Map<number, number[]>()
  for (const s of sections) {
    const r = new WasmReader(s.bytes)
    if (s.id === 1) {
      const body: number[] = [...encodeU32(types.length)]
      for (const t of types) {
        body.push(0x60)
        vec(body, t.params.map(valtype))
        vec(body, t.results.map(valtype))
      }
      rewritten.set(1, body)
    } else if (s.id === 6) {
      const n = r.u32()
      const body = [...encodeU32(n + 1), ...Array.from(s.bytes.subarray(r.pos)), I64, 0x01, 0x42, 0x00, 0x0b]
      rewritten.set(6, body)
    } else if (s.id === 7) {
      const entries: number[] = []
      let count = 0
      for (let n = r.u32(), i = 0; i < n; i++) {
        const start = r.pos
        r.name()
        const nameEnd = r.pos
        const kind = r.byte()
        const index = r.u32()
        if (kind === 4) continue
        count++
        entries.push(...s.bytes.subarray(start, nameEnd), kind, ...encodeU32(kind === 0 ? wrapperOf(index) : index))
      }
      rewritten.set(7, [...encodeU32(count), ...entries])
    } else if (s.id === 8) {
      rewritten.set(8, encodeU32(wrapperOf(r.u32())))
    }
  }
  if (!rewritten.has(6)) rewritten.set(6, [0x01, I64, 0x01, 0x42, 0x00, 0x0b])
  const wrapperList = [...wrappers.entries()].sort((a, b) => a[1] - b[1])
  const functionSection = (): number[] => {
    const defined = funcTypes.slice(importedFuncs)
    const all = [...defined, ...wrapperList.map(([f]) => funcTypes[f]!)]
    return [...encodeU32(all.length), ...all.flatMap(encodeU32)]
  }
  const codeSection = (): Part[] => {
    const all: Part[][] = [...loweredBodies]
    for (const [f] of wrapperList) {
      const type = types[funcTypes[f]!]!
      const code = [0x00]
      type.params.forEach((_, i) => code.push(0x20, ...encodeU32(i)))
      code.push(0x10, ...encodeU32(f), 0x23, ...encodeU32(exnGlobal), 0x42, 0x00, 0x52, 0x04, 0x40, 0x00, 0x0b, 0x0b)
      all.push([code])
    }
    const size = (c: Part[]): number => c.reduce((n, p) => n + p.length, 0)
    return [encodeU32(all.length), ...all.flatMap(c => [encodeU32(size(c)), ...c])]
  }
  // Standard section order, with the tag section dropped and a global section ensured.
  const order = [1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 10, 11]
  const emitted = new Set<number>()
  const emit = (id: number): void => {
    if (emitted.has(id)) return
    emitted.add(id)
    const original = sections.find(s => s.id === id)
    if (id === 3) out.push(...section(3, [functionSection()]))
    else if (id === 10) out.push(...section(10, codeSection()))
    else if (rewritten.has(id)) out.push(...section(id, [rewritten.get(id)!]))
    else if (original !== undefined) out.push(...section(id, [original.bytes]))
  }
  for (const s of sections) {
    if (s.id === 13) continue
    if (s.id === 0) { out.push(...section(0, [s.bytes])); continue }
    // Emit any missing earlier standard section (the new global section) before this one.
    for (const id of order) {
      if (id === s.id) break
      if (id === 6 && !emitted.has(6)) emit(6)
    }
    emit(s.id)
  }
  emit(6)
  const lowered = new Uint8Array(out.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of out) { lowered.set(p, at); at += p.length }
  if (!WebAssembly.validate(lowered)) reject('exception_lowering_invalid')
  return lowered
}

interface BodyScan {
  readonly throws: boolean
  readonly indirect: boolean
  readonly callees: number[]
  readonly tries: number
}

function readLocals(r: WasmReader): { groups: [number, number][] } {
  const groups: [number, number][] = []
  for (let n = r.u32(), i = 0; i < n; i++) groups.push([r.u32(), readValtype(r)])
  return { groups }
}

function skipBlockType(r: WasmReader): void {
  const b = r.peek()
  if (b === 0x40 || b === I32 || b === I64 || b === F32 || b === F64 || b === 0x70 || b === 0x6f || b === EXNREF) r.pos++
  else r.s33()
}

function scanBody(body: Uint8Array): BodyScan {
  const r = new WasmReader(body)
  readLocals(r)
  let throws = false, indirect = false, tries = 0
  const callees: number[] = []
  while (!r.done) {
    const op = r.byte()
    if (op === 0x02 || op === 0x03 || op === 0x04) skipBlockType(r)
    else if (op === 0x06) { skipBlockType(r); tries++ }
    else if (op === 0x1f) {
      skipBlockType(r); tries++
      for (let n = r.u32(), i = 0; i < n; i++) { const kind = r.byte(); if (kind < 2) r.u32(); r.u32() }
    } else if (op === 0x07) r.u32()
    else if (op === 0x08) { r.u32(); throws = true }
    else if (op === 0x09) { r.u32(); throws = true }
    else if (op === 0x0a) throws = true
    else if (op === 0x18) { r.u32(); throws = true }
    else if (op === 0x10) callees.push(r.u32())
    else if (op === 0x11) { r.u32(); r.u32(); indirect = true }
    else if (op === 0x12 || op === 0x13) reject('tail_call')
    else if (op === 0xd0) r.byte()
    else if (op === 0x1c) { for (let n = r.u32(), i = 0; i < n; i++) readValtype(r) }
    else if (op !== 0x05 && op !== 0x0b && op !== 0x19) skipImmediates(r, op, EH_POLICY, 2 ** 31, 2 ** 31)
  }
  return { throws, indirect, callees, tries }
}

type Unwind = { readonly out: number } | 'return'

interface Frame {
  readonly kind: 'func' | 'block' | 'try' | 'try_table'
  /** The output label a branch to this frame's label targets. */
  readonly target: number
  /** Where an exception raised directly inside this frame goes. */
  unwind: Unwind
  readonly outer?: Unwind
  readonly handle?: number
  phase?: 'body' | 'catch'
  clauseOpen?: boolean
  catchAll?: boolean
  readonly catches?: readonly { readonly kind: number; readonly tag: number; readonly target: number }[]
}

function lowerBody(body: Uint8Array, ctx: {
  readonly type: FuncType
  readonly types: readonly FuncType[]
  readonly tags: readonly number[]
  readonly exnGlobal: number
  readonly tries: number
  readonly mayThrow: (callee: number) => boolean
}): Part[] {
  const r = new WasmReader(body)
  const { groups } = readLocals(r)
  const localTypes = [...ctx.type.params]
  for (const [count, t] of groups) for (let i = 0; i < count; i++) localTypes.push(t)
  const firstHandle = localTypes.length
  const scratch = firstHandle + ctx.tries
  let nextHandle = firstHandle
  const out = new Bytes()
  const g = encodeU32(ctx.exnGlobal)
  let depth = 1 // output labels open; the function body is label 0
  const frames: Frame[] = [{ kind: 'func', target: 0, unwind: 'return' }]
  const top = (): Frame => frames[frames.length - 1]!
  const br = (op: number, target: number): void => { out.push(op, ...encodeU32(depth - 1 - target)) }
  const open = (bt: readonly number[]): number => { out.push(0x02, ...bt); return depth++ }
  const end = (): void => { out.push(0x0b); depth-- }
  const unwindTo = (u: Unwind): void => {
    if (u !== 'return') { br(0x0c, u.out); return }
    for (const t of ctx.type.results.map(valtype)) {
      if (t === I32) out.push(0x41, 0x00)
      else if (t === I64) out.push(0x42, 0x00)
      else if (t === F32) out.push(0x43, 0, 0, 0, 0)
      else if (t === F64) out.push(0x44, 0, 0, 0, 0, 0, 0, 0, 0)
      else out.push(0xd0, t)
    }
    out.push(0x0f)
  }
  // if (exception in flight) unwind
  const checkAfterCall = (): void => {
    out.push(0x23, ...g, 0x42, 0x00, 0x52, 0x04, 0x40)
    depth++
    unwindTo(top().unwind)
    end()
  }
  const tagOf = (handle: number, tag: number): void => {
    out.push(0x20, ...encodeU32(handle), 0x42, 0x20, 0x88, 0x42, ...encodeS64(BigInt(tag + 1)), 0x51)
  }
  const clear = (): void => { out.push(0x42, 0x00, 0x24, ...g) }
  const payload = (handle: number, tag: number): void => {
    if (ctx.tags[tag] === 1) out.push(0x20, ...encodeU32(handle), 0xa7)
  }
  // A block type: its bytes, with an exnref result as i64, and its type index if it has one.
  const blockType = (): { readonly bytes: number[]; readonly index?: number } => {
    const b = r.peek()
    if (b === EXNREF) { r.pos++; return { bytes: [I64] } }
    if (b === 0x40 || b === I32 || b === I64 || b === F32 || b === F64 || b === 0x70 || b === 0x6f) { r.pos++; return { bytes: [b] } }
    const start = r.pos
    const index = r.s33()
    return { bytes: Array.from(r.bytes.subarray(start, r.pos)), index }
  }
  // A try with parameters would need them kept across the unwind; compilers emit none.
  const noParams = (bt: { readonly index?: number }): void => {
    if (bt.index !== undefined && (ctx.types[bt.index] ?? reject('type_index')).params.length > 0) reject('exception_block_params')
  }
  const tag = (): number => {
    const t = r.u32()
    if (t >= ctx.tags.length) reject('tag_index')
    return t
  }
  const frameAt = (label: number): Frame => frames[frames.length - 1 - label] ?? reject('label_index')
  let lastLocalGet = -1
  while (!r.done) {
    const at = r.pos
    const op = r.byte()
    const wasLocalGet = lastLocalGet
    lastLocalGet = -1
    switch (op) {
      case 0x02: case 0x03: case 0x04: {
        out.push(op, ...blockType().bytes)
        frames.push({ kind: 'block', target: depth++, unwind: top().unwind })
        break
      }
      case 0x05: out.push(0x05); break
      case 0x0b: {
        const f = frames.pop() ?? reject('unbalanced_end')
        if (f.kind === 'func') { out.push(0x0b); break }
        if (f.kind === 'block') { end(); break }
        if (f.kind === 'try') {
          if (f.phase === 'body') {
            br(0x0c, f.target); end()
            out.push(0x23, ...g, 0x21, ...encodeU32(f.handle!))
            unwindTo(f.outer!)
          } else if (f.clauseOpen) {
            br(0x0c, f.target); end()
            unwindTo(f.outer!)
          } else if (!f.catchAll) unwindTo(f.outer!)
          end()
          break
        }
        // try_table: the body completed, or an exception reached the handler
        br(0x0c, f.target); end()
        out.push(0x23, ...g, 0x21, ...encodeU32(f.handle!))
        let caughtAll = false
        for (const c of f.catches!) {
          if (c.kind >= 2) {
            clear()
            if (c.kind === 3) out.push(0x20, ...encodeU32(f.handle!))
            br(0x0c, c.target)
            caughtAll = true
            break
          }
          tagOf(f.handle!, c.tag)
          out.push(0x04, 0x40); depth++
          clear()
          payload(f.handle!, c.tag)
          if (c.kind === 1) out.push(0x20, ...encodeU32(f.handle!))
          br(0x0c, c.target)
          end()
        }
        if (!caughtAll) unwindTo(f.outer!)
        end()
        break
      }
      case 0x06: {
        const bt = blockType()
        noParams(bt)
        const outer = top().unwind
        const done = open(bt.bytes)
        const land = open([0x40])
        frames.push({ kind: 'try', target: done, unwind: { out: land }, outer, handle: nextHandle++, phase: 'body' })
        break
      }
      case 0x07: case 0x19: {
        const f = top()
        if (f.kind !== 'try') reject('catch_outside_try')
        if (f.catchAll) reject('catch_after_catch_all')
        if (f.phase === 'body') {
          br(0x0c, f.target); end()
          out.push(0x23, ...g, 0x21, ...encodeU32(f.handle!))
          f.phase = 'catch'
          f.unwind = f.outer!
        } else if (f.clauseOpen) { br(0x0c, f.target); end() }
        if (op === 0x07) {
          const t = tag()
          tagOf(f.handle!, t)
          out.push(0x04, 0x40); depth++
          clear()
          payload(f.handle!, t)
          f.clauseOpen = true
        } else {
          clear()
          f.clauseOpen = false
          f.catchAll = true
        }
        break
      }
      case 0x09: {
        const f = frameAt(r.u32())
        if (f.kind !== 'try' || f.phase !== 'catch') reject('rethrow_target')
        out.push(0x20, ...encodeU32(f.handle!), 0x24, ...g)
        unwindTo(top().unwind)
        break
      }
      case 0x18: {
        const f = frames.pop()!
        if (f.kind !== 'try' || f.phase !== 'body') reject('delegate_target')
        const label = r.u32()
        const target = frames[frames.length - 1 - label] ?? reject('label_index')
        br(0x0c, f.target); end()
        unwindTo(target.unwind)
        end()
        break
      }
      case 0x1f: {
        const bt = blockType()
        noParams(bt)
        const catches: { kind: number; tag: number; target: number }[] = []
        for (let n = r.u32(), i = 0; i < n; i++) {
          const kind = r.byte()
          if (kind > 3) reject('try_table_catch')
          const t = kind < 2 ? tag() : -1
          catches.push({ kind, tag: t, target: frameAt(r.u32()).target })
        }
        const outer = top().unwind
        const done = open(bt.bytes)
        const land = open([0x40])
        frames.push({ kind: 'try_table', target: done, unwind: { out: land }, outer, handle: nextHandle++, catches })
        break
      }
      case 0x08: {
        const t = tag()
        if (ctx.tags[t] === 1) out.push(0xad)
        else out.push(0x42, 0x00)
        out.push(0x42, ...encodeS64(BigInt(t + 1) << 32n), 0x84, 0x24, ...g)
        unwindTo(top().unwind)
        break
      }
      case 0x0a: {
        // throw_ref of a null reference traps
        const s = encodeU32(scratch)
        out.push(0x22, ...s, 0x50, 0x04, 0x40, 0x00, 0x0b, 0x20, ...s, 0x24, ...g)
        unwindTo(top().unwind)
        break
      }
      case 0x0c: case 0x0d: br(op, frameAt(r.u32()).target); break
      case 0x0e: {
        const n = r.u32()
        const targets = Array.from({ length: n + 1 }, () => frameAt(r.u32()).target)
        out.push(0x0e, ...encodeU32(n), ...targets.flatMap(t => encodeU32(depth - 1 - t)))
        break
      }
      case 0x10: {
        const callee = r.u32()
        out.push(0x10, ...encodeU32(callee))
        if (ctx.mayThrow(callee)) checkAfterCall()
        break
      }
      case 0x11: {
        r.u32(); r.u32()
        out.append(r.bytes.subarray(at, r.pos))
        checkAfterCall()
        break
      }
      case 0x12: case 0x13: reject('tail_call'); break
      case 0xd0: {
        const ht = r.byte()
        if (ht === EXNREF || ht === NOEXN) out.push(0x42, 0x00)
        else out.push(0xd0, ht)
        break
      }
      case 0xd1: {
        if (wasLocalGet >= 0 && localTypes[wasLocalGet] === EXNREF) out.push(0x50)
        else out.push(0xd1)
        break
      }
      case 0x1c: {
        const n = r.u32()
        const ts = Array.from({ length: n }, () => valtype(readValtype(r)))
        out.push(0x1c, ...encodeU32(n), ...ts)
        break
      }
      case 0x20: {
        const index = r.u32()
        lastLocalGet = index
        out.push(0x20, ...encodeU32(index))
        break
      }
      default:
        skipImmediates(r, op, EH_POLICY, ctx.tags.length, 2 ** 31)
        out.append(r.bytes.subarray(at, r.pos))
    }
  }
  if (frames.length !== 0) reject('unbalanced_end')
  const locals: number[] = []
  const merged: [number, number][] = groups.map(([n, t]) => [n, valtype(t)])
  if (ctx.tries > 0) merged.push([ctx.tries, I64])
  merged.push([1, I64])
  locals.push(...encodeU32(merged.length))
  for (const [n, t] of merged) locals.push(...encodeU32(n), t)
  return [locals, out.bytes]
}
