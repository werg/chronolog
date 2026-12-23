/**
 * What the pausing pass (docs/OWN_PAUSING.md) has to know of a function before it emits it: which
 * operands lie on the stack at each place where a call may stop, which locals are read again after
 * it, and what each stretch of code is charged. One walk forward over the bytes and a few back over
 * the list of instructions; no tree of expressions.
 */
import { skipImmediates, WasmModuleRejectedError, WasmReader } from './wasm-instrumentation.js'

export const I32 = 0x7f, I64 = 0x7e, F32 = 0x7d, F64 = 0x7c
export type NumericType = typeof I32 | typeof I64 | typeof F32 | typeof F64

export interface FunctionType { readonly params: readonly NumericType[]; readonly results: readonly NumericType[] }

/** The parts of a module that the operand types of its instructions depend on. */
export interface WalkModule {
  readonly types: readonly FunctionType[]
  /** The type index of every function, imported ones first. */
  readonly functions: readonly number[]
  readonly globals: readonly NumericType[]
}

export const reject = (feature: string): never => { throw new WasmModuleRejectedError(feature) }

const NO_TYPES: readonly NumericType[] = []

/** Operands and result of the instructions 0x45 to 0xc4. */
function numericSignature(op: number): readonly [operands: number, operand: NumericType, result: NumericType] {
  if (op === 0x45) return [1, I32, I32]
  if (op <= 0x4f) return [2, I32, I32]
  if (op === 0x50) return [1, I64, I32]
  if (op <= 0x5a) return [2, I64, I32]
  if (op <= 0x60) return [2, F32, I32]
  if (op <= 0x66) return [2, F64, I32]
  if (op <= 0x69) return [1, I32, I32]
  if (op <= 0x78) return [2, I32, I32]
  if (op <= 0x7b) return [1, I64, I64]
  if (op <= 0x8a) return [2, I64, I64]
  if (op <= 0x91) return [1, F32, F32]
  if (op <= 0x98) return [2, F32, F32]
  if (op <= 0x9f) return [1, F64, F64]
  if (op <= 0xa6) return [2, F64, F64]
  switch (op) {
    case 0xa7: return [1, I64, I32]
    case 0xa8: case 0xa9: return [1, F32, I32]
    case 0xaa: case 0xab: return [1, F64, I32]
    case 0xac: case 0xad: return [1, I32, I64]
    case 0xae: case 0xaf: return [1, F32, I64]
    case 0xb0: case 0xb1: return [1, F64, I64]
    case 0xb2: case 0xb3: return [1, I32, F32]
    case 0xb4: case 0xb5: return [1, I64, F32]
    case 0xb6: return [1, F64, F32]
    case 0xb7: case 0xb8: return [1, I32, F64]
    case 0xb9: case 0xba: return [1, I64, F64]
    case 0xbb: return [1, F32, F64]
    case 0xbc: return [1, F32, I32]
    case 0xbd: return [1, F64, I64]
    case 0xbe: return [1, I32, F32]
    case 0xbf: return [1, I64, F64]
    case 0xc0: case 0xc1: return [1, I32, I32]
    default: return [1, I64, I64]
  }
}
const SIGNATURES = Array.from({ length: 0xc5 }, (_, op) => op < 0x45 ? null : numericSignature(op))

const loadType = (op: number): NumericType => op === 0x28 ? I32 : op === 0x29 ? I64 : op === 0x2a ? F32 : op === 0x2b ? F64 : op <= 0x2f ? I32 : I64

/** Instructions whose NaN results may differ between engines (as `instrumentWasmModule`). */
export const nanResult = (op: number): NumericType | 0 =>
  (op >= 0x8d && op <= 0x97) || op === 0xb6 ? F32 : (op >= 0x9b && op <= 0xa5) || op === 0xbb ? F64 : 0
/** Whether `op` does the same whatever the bits of a NaN it takes are, or gives another NaN such as it takes. */
const takesAnyNan = (op: number): boolean =>
  nanResult(op) !== 0 || (op >= 0x5b && op <= 0x66) || (op >= 0xa8 && op <= 0xab) || (op >= 0xae && op <= 0xb1) || op === 0xfc || op === 0x1a

/** Instructions that can trap by themselves. */
export const canTrap = (op: number, sub: number): boolean =>
  (op >= 0x28 && op <= 0x3e) || (op >= 0x6d && op <= 0x70) || (op >= 0x7f && op <= 0x82) || (op >= 0xa8 && op <= 0xab) ||
  (op >= 0xae && op <= 0xb1) || op === 0x00 || op === 0x11 || op === 0x40 || (op === 0xfc && sub >= 8)

/** A place where a function may be when the program stops. */
export interface StopSite {
  /** Its number: the entry is 0, then every loop and every call of the body, in the order of the code. */
  readonly number: number
  /** The instruction: the loop (the stop is at its head) or the call; -1 for the entry. */
  readonly at: number
  /** What the function waits for there: the results of its call. None at the entry and at a loop. */
  readonly results: readonly NumericType[]
  /** Types of the operands under the call and its arguments, from the bottom of the function's stack. */
  readonly operands: readonly NumericType[]
  /** Locals (parameters among them) that are read again after it, ascending. */
  live: readonly number[]
}

/** The body of a block, loop or arm of an `if`, and the function's own. */
export interface WalkRegion {
  /** The instruction it begins after: the opener or the `else`; -1 for the function's body. */
  readonly at: number
  /** What lies in it directly and has stops: a site of its own, or the opener of a region. In the order of the code. */
  readonly places: { readonly at: number; readonly site: StopSite | null; first: number; last: number }[]
  /** Height of the operand stack below it, and what it takes from there. */
  readonly base: number
  readonly params: readonly NumericType[]
}

export interface BodyWalk {
  readonly params: number
  /** Types of all locals, parameters first. */
  readonly locals: readonly NumericType[]
  readonly count: number
  /** By instruction: the opcode, the 0xfc one, where it begins (`start[count]` is the end), and its first immediate. */
  readonly ops: Uint8Array
  readonly subs: Uint8Array
  readonly start: Uint32Array
  readonly immediate: Int32Array
  /** 1 for instructions that no way leads to. */
  readonly dead: Uint8Array
  /** What is charged after an instruction, when it begins a stretch; `entryCharge` at the entry. */
  readonly charge: Uint32Array
  readonly entryCharge: number
  /** 1 where a NaN result has to be made the one NaN. Elsewhere only arithmetic sees it. */
  readonly canonical: Uint8Array
  /** Height of the stack below the results of an instruction, and which of these have to be in their slots. */
  readonly base: Uint32Array
  readonly kept: ReadonlyMap<number, readonly boolean[]>
  /** What the results are, for the instructions in `kept`. */
  readonly results: ReadonlyMap<number, readonly NumericType[]>
  /** Regions by the instruction they begin after. */
  readonly regions: ReadonlyMap<number, WalkRegion>
  readonly sites: readonly StopSite[]
  /** The `else` of an `if` that has one. */
  readonly elseOf: ReadonlyMap<number, number>
}

/** What a function has that decides where it may stop, read without its operand types. */
export interface BodySummary {
  readonly loops: boolean
  readonly indirect: boolean
  /** Functions it calls directly, one entry for each call. */
  readonly calls: readonly number[]
  readonly instructions: number
}

const POLICY = { native: false } as const

export function summarizeBody(body: Uint8Array): BodySummary {
  const r = new WasmReader(body)
  for (let groups = r.u32(); groups > 0; groups--) { r.u32(); r.byte() }
  let loops = false, indirect = false, instructions = 0
  const calls: number[] = []
  while (!r.done) {
    const op = r.byte()
    instructions++
    if (op === 0x10) { calls.push(r.u32()); continue }
    if (op === 0x03) loops = true
    else if (op === 0x11) indirect = true
    skipImmediates(r, op, POLICY)
  }
  return { loops, indirect, calls, instructions }
}

interface Frame {
  readonly at: number
  readonly op: number
  readonly base: number
  readonly params: readonly NumericType[]
  readonly results: readonly NumericType[]
  region: WalkRegion
}

const numeric = (type: number): NumericType => type === I32 || type === I64 || type === F32 || type === F64 ? type : reject('reference_or_vector_value')

/**
 * Walks one body. `stops(callee)` says whether a call of that function may stop (null: through the
 * table), `slices` whether the function itself has stops at its entry and its loops.
 */
export function walkBody(
  module: WalkModule, type: FunctionType, body: Uint8Array,
  stops: (callee: number | null) => boolean, slices: { readonly entry: boolean; readonly loops: boolean },
): BodyWalk {
  const r = new WasmReader(body)
  const locals: NumericType[] = [...type.params]
  for (let groups = r.u32(); groups > 0; groups--) {
    const n = r.u32(), t = numeric(r.byte())
    if (locals.length + n > 50_000) reject('too_many_locals')
    for (let i = 0; i < n; i++) locals.push(t)
  }
  const most = body.length - r.pos + 1
  const ops = new Uint8Array(most), subs = new Uint8Array(most), dead = new Uint8Array(most), canonical = new Uint8Array(most)
  const start = new Uint32Array(most + 1), charge = new Uint32Array(most), base = new Uint32Array(most), immediate = new Int32Array(most)
  const kept = new Map<number, boolean[]>(), resultsOf = new Map<number, readonly NumericType[]>()
  const regions = new Map<number, WalkRegion>(), elseOf = new Map<number, number>()
  const sites: StopSite[] = []

  // The operand stack: the type and the instruction each value comes from
  const types: NumericType[] = [], from: number[] = []
  /** Values below this height are marked as kept. */
  let marked = 0
  const push = (t: NumericType, at: number): void => { types.push(t); from.push(at) }
  const pop = (consumer: number): NumericType => {
    const producer = from.pop()!
    if (producer >= 0 && !takesAnyNan(consumer)) canonical[producer] = 1
    if (marked > from.length) marked = from.length
    return types.pop()!
  }
  const popMany = (n: number, consumer: number): void => { for (let i = 0; i < n; i++) pop(consumer) }
  const produce = (results: readonly NumericType[], at: number): void => {
    base[at] = types.length
    for (const t of results) push(t, at)
    if (results.length > 1) resultsOf.set(at, results)
  }
  /** The values below `height` have to be in their slots: something stops while they lie there. */
  const keep = (height: number): void => {
    for (; marked < height; marked++) {
      const at = from[marked]!
      if (at < 0) return void reject('operand_without_origin')
      canonical[at] = 1
      let flags = kept.get(at)
      if (flags === undefined) {
        kept.set(at, flags = Array.from({ length: resultsOf.get(at)?.length ?? 1 }, () => false))
        if (!resultsOf.has(at)) resultsOf.set(at, [types[marked]!])
      }
      flags[marked - base[at]!] = true
    }
  }

  const root: WalkRegion = { at: -1, places: [], base: 0, params: NO_TYPES }
  regions.set(-1, root)
  const frames: Frame[] = [{ at: -1, op: 0x02, base: 0, params: NO_TYPES, results: type.results, region: root }]
  /** Adds a site, and to each region around it the place that leads to it. */
  let nextSite = 1
  const addSite = (number: number, at: number, results: readonly NumericType[], height: number): void => {
    keep(height)
    const site: StopSite = { number, at, results, operands: types.slice(0, height), live: [] }
    sites.push(site)
    frames.forEach((frame, i) => {
      const inner = frames[i + 1]
      const { places } = frame.region, last = places.at(-1)
      if (inner === undefined) places.push({ at, site, first: number, last: number })
      else if (last !== undefined && last.at === inner.at) last.last = number
      else places.push({ at: inner.at, site: null, first: number, last: number })
    })
  }
  if (slices.entry) addSite(0, -1, NO_TYPES, 0)

  const blockType = (): FunctionType => {
    const b = r.peek()!
    if (b === 0x40) { r.pos++; return { params: NO_TYPES, results: NO_TYPES } }
    if (b === I32 || b === I64 || b === F32 || b === F64) { r.pos++; return { params: NO_TYPES, results: [b] } }
    if (b === 0x70 || b === 0x6f) reject('reference_or_vector_value')
    return module.types[r.s33()]!
  }
  /** Values a branch takes along stay on the stack of those that go on. */
  const branchValues = (label: number): void => {
    const frame = frames[frames.length - 1 - label]!
    const n = frame.op === 0x03 ? frame.params.length : frame.results.length
    for (let i = 0; i < n; i++) { const at = from[from.length - 1 - i]!; if (at >= 0) canonical[at] = 1 }
  }

  let i = 0, cost = 0, segment = -1, entryCharge = 0
  const closeSegment = (at: number): void => {
    if (segment < 0) entryCharge = cost
    else charge[segment] = cost
    segment = at
    cost = 0
  }
  /** Blocks opened inside code that no way leads to. */
  let deadDepth = 0, isDead = false
  for (; !r.done; i++) {
    if (frames.length === 0) reject('code_after_function_end')
    start[i] = r.pos
    const op = ops[i] = r.byte()
    cost++
    if (isDead) dead[i] = 1
    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const t = blockType()
      const number = op === 0x03 ? nextSite++ : -1
      if (op === 0x03) closeSegment(i)
      if (isDead) { deadDepth++; continue }
      if (op === 0x04) pop(op)
      const at = i, height = types.length - t.params.length
      if (op === 0x03) {
        // What comes round again is not what came in: the loop itself is where its parameters come from
        popMany(t.params.length, op)
        produce(t.params, at)
      }
      // The two arms of an `if` are regions of their own with one place in what is around them
      const region: WalkRegion = { at, places: [], base: height, params: t.params }
      regions.set(at, region)
      frames.push({ at, op, base: height, params: t.params, results: t.results, region })
      if (number >= 0 && slices.loops) addSite(number, at, NO_TYPES, types.length)
      continue
    }
    if (op === 0x05) {
      closeSegment(i)
      if (deadDepth > 0) continue
      const frame = frames.at(-1)!
      if (!isDead) popMany(frame.results.length, op)
      dead[i] = 0
      types.length = from.length = frame.base
      if (marked > frame.base) marked = frame.base
      produce(frame.params, i)
      const region: WalkRegion = { at: i, places: [], base: frame.base, params: frame.params }
      regions.set(i, region)
      elseOf.set(frame.at, i)
      frame.region = region
      isDead = false
      continue
    }
    if (op === 0x0b) {
      if (frames.length > 1 || deadDepth > 0) closeSegment(i)
      if (deadDepth > 0) { deadDepth--; continue }
      const frame = frames.pop()!
      if (!isDead) popMany(frame.results.length, op)
      dead[i] = 0
      types.length = from.length = frame.base
      if (marked > frame.base) marked = frame.base
      produce(frame.results, i)
      isDead = false
      continue
    }
    if (op === 0x10 || op === 0x11) {
      const index = r.u32()
      immediate[i] = index
      if (op === 0x11 && r.u32() !== 0) reject('several_tables')
      const number = nextSite++
      if (isDead) continue
      const callee = module.types[op === 0x10 ? module.functions[index]! : index]!
      if (op === 0x11) pop(op)
      const height = types.length - callee.params.length
      if (stops(op === 0x10 ? index : null)) addSite(number, i, callee.results, height)
      popMany(callee.params.length, op)
      produce(callee.results, i)
      continue
    }
    if (op === 0x0c || op === 0x0d) {
      const label = r.u32()
      immediate[i] = label
      if (isDead) continue
      if (op === 0x0d) pop(op)
      branchValues(label)
      if (op === 0x0c) isDead = true
      continue
    }
    if (op === 0x0e) {
      const n = r.u32()
      let label = 0
      for (let j = 0; j <= n; j++) label = r.u32()
      if (isDead) continue
      pop(op)
      branchValues(label)
      isDead = true
      continue
    }
    if (op >= 0x20 && op <= 0x24) {
      const index = r.u32()
      immediate[i] = index
      if (isDead) continue
      if (op === 0x20) produce([locals[index]!], i)
      else if (op === 0x21) pop(op)
      else if (op === 0x22) { pop(op); produce([locals[index]!], i) }
      else if (op === 0x23) produce([module.globals[index]!], i)
      else pop(op)
      continue
    }
    if (op === 0x1c) {
      const n = r.u32()
      if (n !== 1) reject('select_types')
      const t = numeric(r.byte())
      if (isDead) continue
      popMany(3, op)
      produce([t], i)
      continue
    }
    if (op === 0x25 || op === 0x26) reject('mutable_table_state')
    if (op === 0xd0 || op === 0xd1 || op === 0xd2) reject('reference_or_vector_value')
    const sub = skipImmediates(r, op, POLICY)
    if (sub >= 0) subs[i] = sub
    if (sub === 8 || sub === 9) reject('passive_segment_state')
    if (isDead) continue
    if (op >= 0x45 && op <= 0xc4) {
      const [n, , result] = SIGNATURES[op]!
      popMany(n, op)
      produce([result], i)
    } else if (op >= 0x28 && op <= 0x35) { pop(op); produce([loadType(op)], i) }
    else if (op >= 0x36 && op <= 0x3e) popMany(2, op)
    else if (op === 0x3f) produce([I32], i)
    else if (op === 0x40) { pop(op); produce([I32], i) }
    else if (op === 0x41) produce([I32], i)
    else if (op === 0x42) produce([I64], i)
    else if (op === 0x43) produce([F32], i)
    else if (op === 0x44) produce([F64], i)
    else if (op === 0xfc) {
      if (sub <= 7) { pop(op); produce([sub <= 3 ? I32 : I64], i) } else popMany(3, op)
    } else if (op === 0x1a) pop(op)
    else if (op === 0x1b) { pop(op); const t = pop(op); pop(op); produce([t], i) }
    else if (op === 0x0f) { popMany(type.results.length, op); isDead = true }
    else if (op === 0x00) isDead = true
    else if (op !== 0x01) reject(`opcode_0x${op.toString(16)}`)
  }
  if (frames.length > 0) reject('function_body_unterminated')
  closeSegment(i)
  start[i] = r.pos
  sites.sort((a, b) => a.number - b.number)
  const walk: BodyWalk = {
    params: type.params.length, locals, count: i, ops, subs, start, immediate, dead, charge, entryCharge, canonical, base, kept,
    results: resultsOf, regions, sites, elseOf,
  }
  if (sites.length > 0) findLive(walk, body)
  return walk
}

/** Sets which locals are read again after each site: a backward pass, again until the loops' heads stay the same. */
function findLive(walk: BodyWalk, body: Uint8Array): void {
  const { ops, dead, immediate, count, sites, locals, start } = walk
  const words = (locals.length + 31) >>> 5
  const at = new Map(sites.map(site => [site.at, site]))
  const heads = new Map<number, Uint32Array>()
  // The opener of each `end`
  const opener = new Int32Array(count).fill(-1)
  { const open: number[] = []
    for (let i = 0; i < count; i++) {
      const op = ops[i]!
      if (op === 0x02 || op === 0x03 || op === 0x04) open.push(i)
      else if (op === 0x0b && open.length > 0) opener[i] = open.pop()!
    }
  }
  const none = new Uint32Array(words)
  interface Label { readonly live: Uint32Array; readonly end: Uint32Array<ArrayBuffer>; other: Uint32Array | null }
  for (let again = true; again;) {
    again = false
    const labels: Label[] = [{ live: none, end: none, other: null }]
    const live = new Uint32Array(words)
    const add = (other: Uint32Array): void => { for (let w = 0; w < words; w++) live[w]! |= other[w]! }
    for (let i = count - 2; i >= 0; i--) {
      const op = ops[i]!
      if (dead[i] !== 0) continue
      switch (op) {
        case 0x0b: {
          const open = opener[i]!, end = live.slice()
          let label: Uint32Array = end
          if (ops[open] === 0x03) {
            let head = heads.get(open)
            if (head === undefined) heads.set(open, head = new Uint32Array(words))
            label = head
          }
          labels.push({ live: label, end, other: null })
          break
        }
        case 0x05: {
          const label = labels.at(-1)!
          label.other = live.slice()
          live.set(label.end)
          break
        }
        case 0x02: labels.pop(); break
        case 0x04: { const label = labels.pop()!; add(label.other ?? label.end); break }
        case 0x03: {
          const { live: head } = labels.pop()!
          for (let w = 0; w < words; w++) if (head[w] !== live[w]) { again = true; head[w] = live[w]! }
          break
        }
        case 0x0c: live.set(labels[labels.length - 1 - immediate[i]!]!.live); break
        case 0x0d: add(labels[labels.length - 1 - immediate[i]!]!.live); break
        case 0x0e: {
          live.fill(0)
          const r = new WasmReader(body)
          r.pos = start[i]! + 1
          for (let n = r.u32(); n >= 0; n--) add(labels[labels.length - 1 - r.u32()]!.live)
          break
        }
        case 0x0f: case 0x00: live.fill(0); break
        case 0x21: case 0x22: { const x = immediate[i]!; live[x >>> 5]! &= ~(1 << (x & 31)); break }
        case 0x20: { const x = immediate[i]!; live[x >>> 5]! |= 1 << (x & 31); break }
      }
      // A call: what is read after it (it reads no local itself). A loop: what its head needs.
      const site = at.get(i)
      if (site !== undefined) site.live = membersOf(live)
    }
    const entry = at.get(-1)
    if (entry !== undefined) entry.live = membersOf(live)
  }
}

function membersOf(set: Uint32Array): number[] {
  const out: number[] = []
  set.forEach((word, w) => { for (let bits = word; bits !== 0; bits &= bits - 1) out.push(w * 32 + 31 - Math.clz32(bits & -bits)) })
  return out
}
