/**
 * What the pausing pass (docs/OWN_PAUSING.md) has to know of a function before it emits it: which
 * operands lie on the stack at each place where a call may stop, which locals are read again after
 * it, and what each stretch of code is charged. One walk forward over the bytes and a few back over
 * the list of instructions; no tree of expressions.
 */
import { skipImmediates, WasmModuleRejectedError, WasmReader } from './wasm-instrumentation.js'
import { isSimdMemoryOp, isSimdStoreOp, opFuel, simdOpInfo, simdTakesAnyNan, WASM_STRETCH_OVERRUN } from './wasm-rules.js'

export const I32 = 0x7f, I64 = 0x7e, F32 = 0x7d, F64 = 0x7c, V128 = 0x7b
export type NumericType = typeof I32 | typeof I64 | typeof F32 | typeof F64 | typeof V128

/** NaN canonicalization lane format: 0=none, 1=f32, 2=f64, 3=f32x4, 4=f64x2. */
export const NAN_NONE = 0, NAN_F32 = 1, NAN_F64 = 2, NAN_F32X4 = 3, NAN_F64X2 = 4
export type NanKind = typeof NAN_NONE | typeof NAN_F32 | typeof NAN_F64 | typeof NAN_F32X4 | typeof NAN_F64X2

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
export function numericSignature(op: number): readonly [operands: number, operand: NumericType, result: NumericType] {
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

/** Instructions whose NaN results may differ between engines (`chronolog-wasm-rules/v3`). */
export const nanResult = (op: number): NumericType | 0 =>
  (op >= 0x8d && op <= 0x97) || op === 0xb6 ? F32 : (op >= 0x9b && op <= 0xa5) || op === 0xbb ? F64 : 0

export function nanKindOf(op: number, sub: number): NanKind {
  if (op === 0xfd) {
    const info = simdOpInfo(sub)
    return info?.nan === 'f32x4' ? NAN_F32X4 : info?.nan === 'f64x2' ? NAN_F64X2 : NAN_NONE
  }
  const s = nanResult(op)
  return s === F32 ? NAN_F32 : s === F64 ? NAN_F64 : NAN_NONE
}

/** Whether `consumerOp` (`consumerSub`) does not observe the payload bits of a NaN of `kind`. */
function takesAnyNanKind(consumerOp: number, consumerSub: number, kind: NanKind): boolean {
  if (kind === NAN_NONE) return true
  if (consumerOp === 0x1a) return true // drop
  if (kind === NAN_F32) {
    return nanResult(consumerOp) === F32 || consumerOp === 0xbb ||
      (consumerOp >= 0x5b && consumerOp <= 0x60) ||
      (consumerOp >= 0xa8 && consumerOp <= 0xa9) ||
      (consumerOp >= 0xae && consumerOp <= 0xaf) ||
      (consumerOp === 0xfc && (consumerSub === 0 || consumerSub === 1 || consumerSub === 4 || consumerSub === 5))
  }
  if (kind === NAN_F64) {
    return nanResult(consumerOp) === F64 || consumerOp === 0xb6 ||
      (consumerOp >= 0x61 && consumerOp <= 0x66) ||
      (consumerOp >= 0xaa && consumerOp <= 0xab) ||
      (consumerOp >= 0xb0 && consumerOp <= 0xb1) ||
      (consumerOp === 0xfc && (consumerSub === 2 || consumerSub === 3 || consumerSub === 6 || consumerSub === 7))
  }
  if (consumerOp !== 0xfd) return false
  return simdTakesAnyNan(consumerSub, kind === NAN_F32X4 ? 'f32x4' : 'f64x2')
}

/** Instructions that can trap by themselves. */
export const canTrap = (op: number, sub: number): boolean =>
  (op >= 0x28 && op <= 0x3e) || (op >= 0x6d && op <= 0x70) || (op >= 0x7f && op <= 0x82) || (op >= 0xa8 && op <= 0xab) ||
  (op >= 0xae && op <= 0xb1) || op === 0x00 || op === 0x11 || op === 0x40 || (op === 0xfc && sub >= 8) || (op === 0xfd && isSimdMemoryOp(sub))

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
  /** Those of them that may hold a NaN that is not canonical, with its kind: a frame needs it canonical. */
  unclean: readonly (readonly [local: number, kind: NanKind])[]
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
  /** Non-zero (`NanKind`) where an instruction's NaN result has to be canonicalized immediately. */
  readonly canonical: Uint8Array
  /** Non-zero (`NanKind`) where a `local.get`/`local.tee` of an arithmetic-only local is read as bits and must be canonicalized. */
  readonly cleanLocalGet: Uint8Array
  /** Height of the stack below the results of an instruction, and which of these have to be in their slots. */
  readonly base: Uint32Array
  readonly kept: ReadonlyMap<number, readonly boolean[]>
  /** What the results are, for the instructions in `kept`. */
  readonly results: ReadonlyMap<number, readonly NumericType[]>
  /** Regions by the instruction they begin after. */
  readonly regions: ReadonlyMap<number, WalkRegion>
  readonly sites: readonly StopSite[]
  /** Null when the program has no page checks. */
  readonly pages: PageChecks | null
  /** The `else` of an `if` that has one. */
  readonly elseOf: ReadonlyMap<number, number>
}

/** What is known of the pages of memory: `ordinary`, or `resumed` for the form that begins at a frame, which knows nothing after a site. */
export type PageKnowledge = 'ordinary' | 'resumed'

/** Where the address of an access is at hand when it is checked. */
export const PAGE_KNOWN = 1, PAGE_AT_LOCAL = 2, PAGE_ON_TOP = 3, PAGE_IN_SLOT = 4, PAGE_RANGE = 5, PAGE_PROVED = 8

/** How each access to memory is checked (0 for other instructions). */
export interface PageChecks {
  /** One of the numbers above; `PAGE_KNOWN` when none is needed. A build that proves this has there where the address is, plus `PAGE_PROVED`. */
  readonly how: Uint8Array
  /** For `PAGE_AT_LOCAL` the local, for `PAGE_IN_SLOT` the height of the operand. */
  readonly local: Int32Array
  /** What to add to it, to the value on top or to the one in the slot. */
  readonly offset: Int32Array
}

/** What a function has that decides where it may stop, read without its operand types. */
export interface BodySummary {
  /** Locals it declares, without its parameters (weighted: v128 counts as 4 scalar slots). */
  readonly locals: number
  readonly loops: boolean
  readonly indirect: boolean
  /** Functions it calls directly, one entry for each call. */
  readonly calls: readonly number[]
  readonly instructions: number
}

const POLICY = { native: false } as const

export function signed32(r: WasmReader): number {
  let value = 0, shift = 0, byte: number
  do { byte = r.byte(); value |= (byte & 0x7f) << shift; shift += 7 } while ((byte & 0x80) !== 0)
  return shift < 32 && (byte & 0x40) !== 0 ? value | (-1 << shift) : value
}

export function summarizeBody(body: Uint8Array): BodySummary {
  const r = new WasmReader(body)
  let locals = 0
  for (let groups = r.u32(); groups > 0; groups--) {
    const n = r.u32(), t = r.byte()
    locals += n * (t === V128 ? 4 : 1)
  }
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
  return { locals, loops, indirect, calls, instructions }
}

interface Frame {
  readonly at: number
  readonly op: number
  readonly base: number
  readonly params: readonly NumericType[]
  readonly results: readonly NumericType[]
  region: WalkRegion
}

const numeric = (type: number): NumericType => type === I32 || type === I64 || type === F32 || type === F64 || type === V128 ? type : reject('reference_or_vector_value')

/** Values times instructions up to which the values of a body's locals are told apart. */
const MOST_FLOAT_VALUES = 1 << 24

/**
 * Which values of the floating-point locals reach which reads. A compiler uses one local for several values, each of its own
 * origin: those that a read may take either of (and what they are joined from) make one set, and what is known is known of a set.
 */
class FloatValues {
  /** How many such locals there are; their place among them, or -1. */
  readonly count: number
  readonly #place: Int32Array
  /** The value each holds here. */
  held: Int32Array
  /** Of each value: the set it is in, what it may hold, and the ones it is joined from. */
  readonly #parent: number[] = []
  readonly #from: (number[] | undefined)[] = []
  kinds: number[] = []
  readonly #used: boolean[] = []
  readonly #apart: boolean
  /** The block that joined it, or 0. */
  readonly #owner: number[] = []
  #blocks = 1
  /** Around the code: what the locals hold where a branch goes to (null while none does), and did at an `if`. */
  readonly #labels: { readonly id: number; readonly loop: boolean; join: Int32Array | null; before: Int32Array | null }[]

  constructor(locals: readonly NumericType[], params: number, size: number) {
    this.#place = new Int32Array(locals.length).fill(-1)
    let count = 0
    locals.forEach((t, l) => { if (t === F32 || t === F64 || t === V128) this.#place[l] = count++ })
    this.count = count
    this.#apart = count * size <= MOST_FLOAT_VALUES
    this.held = new Int32Array(count)
    // A parameter holds bits of the caller's, any other local a zero
    locals.forEach((_, l) => { if (this.has(l)) this.held[this.#place[l]!] = this.#value(l < params ? -1 : 0) })
    this.#labels = [{ id: this.#blocks++, loop: false, join: null, before: null }]
  }

  has(local: number): boolean { return this.#place[local]! >= 0 }
  #value(kind: number, from?: number[], owner = 0): number { this.#parent.push(this.kinds.length); this.#from.push(from); this.#owner.push(owner); this.#used.push(false); return this.kinds.push(kind) - 1 }
  use(value: number): void { this.#used[value] = true }
  read(local: number): number { const value = this.held[this.#place[local]!]!; this.use(value); return value }
  write(local: number): number { return this.#apart ? this.held[this.#place[local]!] = this.#value(0) : this.held[this.#place[local]!]! }
  of(local: number, held: Int32Array): number { return held[this.#place[local]!]! }

  open(op: number): void {
    if (this.count === 0 || !this.#apart) return
    const id = this.#blocks++
    if (op === 0x03) this.held = this.held.map(value => this.#value(0, [value], id))
    this.#labels.push({ id, loop: op === 0x03, join: op === 0x03 ? this.held.slice() : null, before: op === 0x04 ? this.held.slice() : null })
  }
  #meet(label: { readonly id: number; join: Int32Array | null }, held: Int32Array): void {
    const { join, id } = label
    if (join === null) { label.join = held.slice(); return }
    for (let i = 0; i < join.length; i++) {
      const value = held[i]!, there = join[i]!
      if (value === there) continue
      if (this.#owner[there] === id) this.#from[there]!.push(value)
      else join[i] = this.#value(0, [there, value], id)
    }
  }
  branch(depth: number): void {
    if (this.count > 0 && this.#apart && depth < this.#labels.length) this.#meet(this.#labels[this.#labels.length - 1 - depth]!, this.held)
  }
  otherwise(dead: boolean): void {
    if (this.count === 0 || !this.#apart) return
    const label = this.#labels.at(-1)!
    if (!dead) this.#meet(label, this.held)
    this.held = label.before!
    label.before = null
  }
  close(dead: boolean): void {
    if (this.count === 0 || !this.#apart) return
    const label = this.#labels.pop()!
    // To the end of a loop leads its code alone, and past an `if` without `else` also the way around it
    if (label.loop) return
    if (!dead) this.#meet(label, this.held)
    if (label.before !== null) this.#meet(label, label.before)
    if (label.join !== null) this.held = label.join
  }

  root(value: number): number {
    const parent = this.#parent
    while (parent[value] !== value) value = parent[value] = parent[parent[value]!]!
    return value
  }
  #unite(a: number, b: number): void {
    const x = this.root(a), y = this.root(b)
    if (x === y) return
    this.#parent[y] = x
    this.kinds[x] = this.kinds[x] === -1 || this.kinds[y] === -1 ? -1 : 0
  }
  /** Makes the sets: a value that is read, or lives at a stop, is one with those it is joined from. */
  join(stops: readonly { readonly held: Int32Array; readonly live: readonly number[] }[]): void {
    if (!this.#apart) return
    for (const { held, live } of stops) for (const local of live) if (this.has(local)) this.use(this.of(local, held))
    const open: number[] = []
    this.#used.forEach((used, value) => { if (used) open.push(value) })
    while (open.length > 0) {
      const value = open.pop()!
      for (const from of this.#from[value] ?? []) {
        this.#unite(value, from)
        if (!this.#used[from]) { this.#used[from] = true; open.push(from) }
      }
    }
  }
}

/**
 * The arrays of a walk, by instruction. A program has as many instructions as bytes for several arrays each: who drops one walk
 * before the next (`next`) uses the same ones again.
 */
export class WalkArrays {
  ops = new Uint8Array(0)
  subs = new Uint8Array(0)
  dead = new Uint8Array(0)
  canonical = new Uint8Array(0)
  cleanLocalGet = new Uint8Array(0)
  how = new Uint8Array(0)
  start = new Uint32Array(0)
  charge = new Uint32Array(0)
  base = new Uint32Array(0)
  immediate = new Int32Array(0)
  valueAt = new Int32Array(0)
  local = new Int32Array(0)
  offset = new Int32Array(0)
  /** How much of them the walk before has written. */
  used = 0
  /** All zero, for up to `most` instructions. */
  next(most: number): this {
    if (this.ops.length <= most) {
      const n = most + 1 + (this.ops.length > 0 ? most >>> 1 : 0)
      for (const name of ['ops', 'subs', 'dead', 'canonical', 'cleanLocalGet', 'how'] as const) this[name] = new Uint8Array(n)
      for (const name of ['start', 'charge', 'base'] as const) this[name] = new Uint32Array(n)
      for (const name of ['immediate', 'valueAt', 'local', 'offset'] as const) this[name] = new Int32Array(n)
    } else for (const array of [this.ops, this.subs, this.dead, this.canonical, this.cleanLocalGet, this.how, this.start, this.charge, this.base, this.immediate, this.valueAt, this.local, this.offset]) array.fill(0, 0, this.used)
    this.used = most + 1
    return this
  }
}

/**
 * Walks one body. `stops(callee)` says whether a call of that function may stop (null: through the
 * table), `slices` whether the function itself has stops at its entry and its loops.
 */
export function walkBody(
  module: WalkModule, type: FunctionType, body: Uint8Array,
  stops: (callee: number | null) => boolean, slices: { readonly entry: boolean; readonly loops: boolean },
  checks: { readonly form: PageKnowledge; readonly prove: boolean } | null = null, arrays = new WalkArrays(),
): BodyWalk {
  const r = new WasmReader(body)
  const locals: NumericType[] = [...type.params]
  for (let groups = r.u32(); groups > 0; groups--) {
    const n = r.u32(), t = numeric(r.byte())
    if (locals.length + n > 50_000) reject('too_many_locals')
    for (let i = 0; i < n; i++) locals.push(t)
  }
  const most = body.length - r.pos + 1
  const { ops, subs, dead, canonical, cleanLocalGet, start, charge, base, immediate, valueAt } = arrays.next(most)
  const kept = new Map<number, boolean[]>(), resultsOf = new Map<number, readonly NumericType[]>()
  const regions = new Map<number, WalkRegion>(), elseOf = new Map<number, number>()
  const sites: StopSite[] = []

  const floats = new FloatValues(locals, type.params.length, body.length)
  // Every write of a floating-point local (the instruction its value comes from), and every use of what one is read for
  const localWrites: { readonly value: number; readonly producer: number }[] = []
  const localReads: { readonly at: number; readonly consumerOp: number; readonly consumerSub: number; readonly forceBits: boolean }[] = []
  const siteValues: { readonly site: StopSite; readonly held: Int32Array }[] = []

  const known = checks === null ? null : new KnownPages(body, locals, type.params.length, checks.form, checks.prove, arrays)

  // The operand stack: the type and the instruction each value comes from
  const types: NumericType[] = [], from: number[] = []
  /** Values below this height are marked as kept. */
  let marked = 0
  const push = (t: NumericType, at: number): void => { types.push(t); from.push(at); known?.push() }
  const consumeProducer = (producer: number, consumerOp: number, consumerSub: number, forceBits = false): void => {
    if (producer < 0) return
    const pOp = ops[producer]!
    if (pOp === 0x20 || pOp === 0x22) {
      if (floats.has(immediate[producer]!)) localReads.push({ at: producer, consumerOp, consumerSub, forceBits })
      return
    }
    const kind = nanKindOf(pOp, subs[producer]!)
    if (kind !== NAN_NONE && (forceBits || !takesAnyNanKind(consumerOp, consumerSub, kind))) {
      canonical[producer] = kind
    }
  }
  const pop = (consumer: number, consumerSub = 0): NumericType => {
    const producer = from.pop()!
    consumeProducer(producer, consumer, consumerSub)
    if (marked > from.length) marked = from.length
    known?.pop()
    return types.pop()!
  }
  const popRaw = (): { readonly type: NumericType; readonly producer: number } => {
    const producer = from.pop()!
    if (marked > from.length) marked = from.length
    known?.pop()
    return { type: types.pop()!, producer }
  }
  const popMany = (n: number, consumer: number, consumerSub = 0): void => { for (let i = 0; i < n; i++) pop(consumer, consumerSub) }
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
      consumeProducer(at, 0, 0, true)
      let flags = kept.get(at)
      if (flags === undefined) {
        kept.set(at, flags = Array.from({ length: resultsOf.get(at)?.length ?? 1 }, () => false))
        if (!resultsOf.has(at)) resultsOf.set(at, [types[marked]!])
      }
      flags[marked - base[at]!] = true
    }
  }

  /** The value at this height has to be in its slot, for a check made when others lie on it. */
  const keepOne = (height: number): void => {
    const at = from[height]!
    if (at < 0) return void reject('operand_without_origin')
    let flags = kept.get(at)
    if (flags === undefined) {
      kept.set(at, flags = Array.from({ length: resultsOf.get(at)?.length ?? 1 }, () => false))
      if (!resultsOf.has(at)) resultsOf.set(at, [types[height]!])
    }
    flags[height - base[at]!] = true
  }

  // `valueAt`, by instruction: which value of its local a `local.get` or `local.tee` of a floating-point one leaves
  const root: WalkRegion = { at: -1, places: [], base: 0, params: NO_TYPES }
  regions.set(-1, root)
  const frames: Frame[] = [{ at: -1, op: 0x02, base: 0, params: NO_TYPES, results: type.results, region: root }]
  /** Adds a site, and to each region around it the place that leads to it. */
  let nextSite = 1
  const addSite = (number: number, at: number, results: readonly NumericType[], height: number): void => {
    keep(height)
    const site: StopSite = { number, at, results, operands: types.slice(0, height), live: [], unclean: [] }
    sites.push(site)
    if (floats.count > 0) siteValues.push({ site, held: floats.held.slice() })
    frames.forEach((frame, i) => {
      const inner = frames[i + 1]
      const { places } = frame.region, last = places.at(-1)
      if (inner === undefined) places.push({ at, site, first: number, last: number })
      else if (last !== undefined && last.at === inner.at) last.last = number
      else places.push({ at: inner.at, site: null, first: number, last: number })
    })
  }
  if (slices.entry) addSite(0, -1, NO_TYPES, 0)
  known?.open(0x02)

  const blockType = (): FunctionType => {
    const b = r.peek()!
    if (b === 0x40) { r.pos++; return { params: NO_TYPES, results: NO_TYPES } }
    if (b === I32 || b === I64 || b === F32 || b === F64 || b === V128) { r.pos++; return { params: NO_TYPES, results: [b] } }
    if (b === 0x70 || b === 0x6f) reject('reference_or_vector_value')
    return module.types[r.s33()]!
  }
  /** Values a branch takes along stay on the stack of those that go on. */
  const branchValues = (label: number): void => {
    const frame = frames[frames.length - 1 - label]!
    const n = frame.op === 0x03 ? frame.params.length : frame.results.length
    for (let i = 0; i < n; i++) { const at = from[from.length - 1 - i]!; if (at >= 0) consumeProducer(at, 0, 0, true) }
  }

  // A stretch is one piece, or several with a `br_if` or an `if` between them: `cost` is of the piece being read, which began at `piece`,
  // `charged` of those before it, `overrun` of those but the first (WASM_STRETCH_OVERRUN)
  let i = 0, cost = 0, charged = 0, overrun = -1, piece = -1, segment = -1, entryCharge = 0
  const closeStretch = (at: number): void => {
    if (segment < 0) entryCharge = charged
    else charge[segment] = charged
    segment = at
  }
  const closePiece = (at: number): void => {
    if (overrun < 0) { charged = cost; overrun = 0 }
    else if (overrun + cost <= WASM_STRETCH_OVERRUN) { charged += cost; overrun += cost }
    else { closeStretch(piece); charged = cost; overrun = 0 }
    piece = at
    cost = 0
  }
  const closeSegment = (at: number): void => {
    closePiece(at)
    closeStretch(at)
    overrun = -1
  }
  /** Blocks opened inside code that no way leads to. */
  let deadDepth = 0, isDead = false
  for (; !r.done; i++) {
    if (frames.length === 0) reject('code_after_function_end')
    start[i] = r.pos
    const op = ops[i] = r.byte()
    cost += opFuel(op)
    if (isDead) dead[i] = 1
    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const t = blockType()
      const number = op === 0x03 ? nextSite++ : -1
      if (op === 0x03) closeSegment(i)
      else if (op === 0x04) closePiece(i)
      if (isDead) { deadDepth++; known?.skipLoop(op); continue }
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
      floats.open(op)
      known?.open(op)
      if (number >= 0 && slices.loops) { addSite(number, at, NO_TYPES, types.length); known?.site() }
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
      floats.otherwise(isDead)
      known?.otherwise(isDead, frame.base)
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
      floats.close(isDead)
      known?.close(isDead, frame.base)
      produce(frame.results, i)
      isDead = false
      continue
    }
    if (op === 0x10 || op === 0x11) {
      const index = r.u32()
      immediate[i] = index
      if (op === 0x11 && r.u32() !== 0) reject('several_tables')
      const number = nextSite++
      known?.control()
      if (isDead) continue
      const callee = module.types[op === 0x10 ? module.functions[index]! : index]!
      if (op === 0x11) pop(op)
      const height = types.length - callee.params.length
      const pauses = stops(op === 0x10 ? index : null)
      if (pauses) addSite(number, i, callee.results, height)
      popMany(callee.params.length, op)
      if (pauses) known?.site()
      produce(callee.results, i)
      continue
    }
    if (op === 0x0c || op === 0x0d) {
      if (op === 0x0d) closePiece(i)
      const label = r.u32()
      immediate[i] = label
      if (isDead) continue
      if (op === 0x0d) pop(op)
      branchValues(label)
      floats.branch(label)
      known?.branch(label)
      if (op === 0x0c) isDead = true
      continue
    }
    if (op === 0x0e) {
      const n = r.u32()
      let label = 0
      const targets = new Set<number>()
      for (let j = 0; j <= n; j++) targets.add(label = r.u32())
      if (isDead) continue
      for (const target of targets) { floats.branch(target); known?.branch(target) }
      pop(op)
      branchValues(label)
      isDead = true
      continue
    }
    if (op >= 0x20 && op <= 0x24) {
      const index = r.u32()
      immediate[i] = index
      if (isDead) continue
      if (op === 0x20) {
        if (floats.has(index)) valueAt[i] = floats.read(index)
        produce([locals[index]!], i)
        known?.read(index)
      } else if (op === 0x21 || op === 0x22) {
        known?.write(index)
        const { producer } = popRaw()
        if (floats.has(index)) {
          const value = floats.write(index)
          localWrites.push({ value, producer })
          if (op === 0x22) { valueAt[i] = value; floats.use(value) }
        }
        if (op === 0x21) continue
        produce([locals[index]!], i)
        known?.read(index)
      } else if (op === 0x23) produce([module.globals[index]!], i)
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
    const constant = known !== null && op === 0x41 ? signed32(r) : null, access = known !== null && op >= 0x28 && op <= 0x3e
    let offset = 0
    if (access) { r.u32(); offset = r.u32() }
    if (op === 0xfd) {
      const subStart = r.pos
      const sub = skipImmediates(r, op, POLICY)
      subs[i] = sub
      const info = simdOpInfo(sub)!
      // SIMD fuel weight above 1 adds (fuel - 1) on top of the base +1 already counted above.
      if (info.fuel > 1) cost += info.fuel - 1
      if (info.memBytes > 0 && known !== null) {
        const mr = new WasmReader(body)
        mr.pos = subStart
        mr.u32() // sub
        mr.u32() // align
        offset = mr.u32()
      }
      if (isDead) continue
      if (info.memBytes > 0 && known !== null) {
        const isStoreOrLaneLoad = isSimdStoreOp(sub) || (sub >= 0x54 && sub <= 0x57)
        if (known.access(i, isStoreOrLaneLoad ? 1 : 0, offset, info.memBytes)) keepOne(types.length - 2)
      }
      popMany(info.params.length, op, sub)
      produce(info.results, i)
      continue
    }
    const sub = constant !== null || access ? -1 : skipImmediates(r, op, POLICY)
    if (sub >= 0) subs[i] = sub
    if (sub === 9) reject('passive_segment_state')
    if (isDead) continue
    if (op >= 0x45 && op <= 0xc4) {
      const [n, , result] = SIGNATURES[op]!
      if (known !== null && (op === 0x6a || op === 0x6b)) {
        const sum = known.sum(op === 0x6b)
        popMany(n, op)
        produce([result], i)
        known.is(sum)
        continue
      }
      popMany(n, op)
      produce([result], i)
    } else if (op >= 0x28 && op <= 0x35) { known?.access(i, 0, offset, ACCESS[op]!); pop(op); produce([loadType(op)], i) }
    else if (op >= 0x36 && op <= 0x3e) {
      if (known !== null && known.access(i, 1, offset, ACCESS[op]!)) keepOne(types.length - 2)
      popMany(2, op)
    }
    else if (op === 0x3f) produce([I32], i)
    else if (op === 0x40) { pop(op); produce([I32], i) }
    else if (op === 0x41) { produce([I32], i); if (constant !== null) known!.constant(constant) }
    else if (op === 0x42) produce([I64], i)
    else if (op === 0x43) produce([F32], i)
    else if (op === 0x44) produce([F64], i)
    else if (op === 0xfc) {
      if (sub <= 7) { pop(op, sub); produce([sub <= 3 ? I32 : I64], i) } else { known?.range(i, sub === 10); popMany(3, op, sub) }
    } else if (op === 0x1a) pop(op)
    else if (op === 0x1b) { pop(op); const t = pop(op); pop(op); produce([t], i) }
    else if (op === 0x0f) { popMany(type.results.length, op); isDead = true }
    else if (op === 0x00) isDead = true
    else if (op !== 0x01) reject(`opcode_0x${op.toString(16)}`)
  }
  if (frames.length > 0) reject('function_body_unterminated')
  closeSegment(i)
  start[i] = r.pos
  arrays.used = i + 1
  sites.sort((a, b) => a.number - b.number)

  // Helper: producers that never yield a NaN (so writing them into an arithmetic-only local cannot
  // introduce a bit-sensitive NaN payload that deferred canonicalization would alter).
  const bodyView = new DataView(body.buffer, body.byteOffset, body.byteLength)
  const isNonNanProducer = (producer: number): boolean => {
    const pOp = ops[producer]!
    if (pOp === 0x43) return !Number.isNaN(bodyView.getFloat32(start[producer]! + 1, true))
    if (pOp === 0x44) return !Number.isNaN(bodyView.getFloat64(start[producer]! + 1, true))
    if ((pOp >= 0xb2 && pOp <= 0xb5) || (pOp >= 0xb7 && pOp <= 0xba)) return true
    if (pOp === 0xfd) {
      const sub = subs[producer]!
      if (sub === 0xfa || sub === 0xfb || sub === 0xfe || sub === 0xff) return true
      if (sub === 0x0c) {
        const cr = new WasmReader(body)
        cr.pos = start[producer]! + 1
        cr.u32() // sub
        const at = cr.pos
        for (let k = 0; k < 4; k++) if (Number.isNaN(bodyView.getFloat32(at + k * 4, true))) return false
        for (let k = 0; k < 2; k++) if (Number.isNaN(bodyView.getFloat64(at + k * 8, true))) return false
        return true
      }
    }
    return false
  }

  const walk: BodyWalk = {
    params: type.params.length, locals, count: i, ops, subs, start, immediate, dead, charge, entryCharge, canonical, cleanLocalGet, base, kept,
    results: resultsOf, regions, sites, elseOf, pages: known,
  }
  if (sites.length > 0) findLive(walk, body)
  if (floats.count === 0) return walk

  // What each set of values may hold: 0 zeros and other numbers, 1..4 results of arithmetic of that `NanKind`, -1 bits from elsewhere
  floats.join(siteValues.map(({ site, held }) => ({ held, live: site.live })))
  const { kinds } = floats
  for (let changed = true; changed;) {
    changed = false
    for (const { value, producer } of localWrites) {
      const to = floats.root(value)
      if (kinds[to] === -1) continue
      let kind = -1
      if (producer >= 0) {
        const pOp = ops[producer]!
        kind = pOp === 0x20 || pOp === 0x22 ? kinds[floats.root(valueAt[producer]!)]! : isNonNanProducer(producer) ? 0 : nanKindOf(pOp, subs[producer]!) || -1
      }
      if (kind === 0 || kind === kinds[to]) continue
      kinds[to] = kinds[to] === 0 ? kind : -1
      changed = true
    }
  }
  // Written where bits from elsewhere may lie too, a result is made canonical at once (theirs stay as they are); else where its bits are read
  for (const { value, producer } of localWrites) {
    if (producer < 0 || kinds[floats.root(value)] !== -1) continue
    const pOp = ops[producer]!
    if (pOp === 0x20 || pOp === 0x22) {
      const kind = kinds[floats.root(valueAt[producer]!)]!
      if (kind > 0) cleanLocalGet[producer] = kind
    } else canonical[producer] = nanKindOf(pOp, subs[producer]!)
  }
  for (const { at, consumerOp, consumerSub, forceBits } of localReads) {
    const kind = kinds[floats.root(valueAt[at]!)]!
    if (kind > 0 && (forceBits || !takesAnyNanKind(consumerOp, consumerSub, kind as NanKind))) cleanLocalGet[at] = kind
  }
  for (const { site, held } of siteValues) site.unclean = site.live.flatMap(local => {
    const kind = floats.has(local) ? kinds[floats.root(floats.of(local, held))]! : 0
    return kind > 0 ? [[local, kind as NanKind] as const] : []
  })
  return walk
}

/** Bytes each load and store reaches. */
export const ACCESS: Readonly<Record<number, number>> = {
  0x28: 4, 0x29: 8, 0x2a: 4, 0x2b: 8, 0x2c: 1, 0x2d: 1, 0x2e: 2, 0x2f: 2, 0x30: 1, 0x31: 1, 0x32: 2, 0x33: 2, 0x34: 4, 0x35: 4,
  0x36: 4, 0x37: 8, 0x38: 4, 0x39: 8, 0x3a: 1, 0x3b: 2, 0x3c: 1, 0x3d: 2, 0x3e: 4,
}
/** A check of an address covers the rest of its page and the whole next one: at the least this many bytes from it. */
const COVERED = 4097
/** Beyond this the sums of offsets are not followed. */
const FAR = 1 << 30
/** Values something is known of, at one place in the code, and stretches known of each. */
const MOST_FACTS = 64, MOST_STRETCHES = 4

/** Bytes `lo` to `hi` from a value lie on pages that are resident. `at`: the one check it comes from, while that can still be moved. */
interface Stretch { readonly lo: number; readonly hi: number; readonly at: number; readonly epoch: number; readonly end: number }
type Facts = ReadonlyMap<number, readonly Stretch[]>
const NO_FACTS: Facts = new Map()
/** `own`: nothing else has these facts, so they may be written. */
interface KnownState { readonly value: Int32Array; readonly plus: Int32Array; facts: Facts; own: boolean }

/**
 * Follows which addresses have been checked. Every `i32` is a value (a number) plus an offset; what is known of a value
 * stays true for as long as the instance lives, since no page goes away, so at a join what all ways in know is known.
 * A sum may wrap round: its low 32 bits still lie as far from the checked address as the offsets say, and an access whose
 * own address goes past the end of the address space traps. (The map has the first page as the one after the last.)
 */
class KnownPages implements PageChecks {
  readonly how: Uint8Array
  readonly local: Int32Array
  readonly offset: Int32Array
  /** The operands, four numbers each: value and offset, and the local it was read from while that has not been written since (its version), or -1. */
  #stack = new Int32Array(256)
  /** Where the next one goes. */
  #top = 0
  readonly #versions: Int32Array
  readonly #isWord: Uint8Array
  readonly #labels: { readonly op: number; state: KnownState | null; before: KnownState | null }[] = []
  readonly #body: Uint8Array
  #written: readonly (readonly number[])[] | null = null
  #loop = 0
  /** Value 0 is zero: a constant is an offset to it. */
  #next = 1
  #epoch = 0
  #now: KnownState
  /** States that nothing has any more. */
  readonly #free: KnownState[] = []

  constructor(body: Uint8Array, locals: readonly NumericType[], params: number, readonly form: PageKnowledge, readonly prove: boolean, { how, local, offset }: WalkArrays) {
    this.how = how
    this.local = local
    this.offset = offset
    this.#body = body
    this.#versions = new Int32Array(locals.length)
    this.#isWord = Uint8Array.from(locals, t => t === I32 ? 1 : 0)
    const value = new Int32Array(locals.length)
    for (let i = 0; i < params; i++) value[i] = this.#next++
    this.#now = { value, plus: new Int32Array(locals.length), facts: NO_FACTS, own: false }
  }

  // ---- operands
  push(): void {
    const at = this.#top
    if (at + 4 > this.#stack.length) { const more = new Int32Array(this.#stack.length * 2); more.set(this.#stack); this.#stack = more }
    const stack = this.#stack
    stack[at] = this.#next++
    stack[at + 1] = 0
    stack[at + 2] = -1
    stack[at + 3] = 0
    this.#top = at + 4
  }
  pop(): void { this.#top -= 4 }
  #cut(height: number): void { this.#top = height * 4 }
  read(local: number): void {
    if (this.#isWord[local] === 0) return
    const top = this.#top - 4, stack = this.#stack, { value, plus } = this.#now
    stack[top] = value[local]!
    stack[top + 1] = plus[local]!
    stack[top + 2] = local
    stack[top + 3] = this.#versions[local]!
  }
  /** The top operand goes to this local. */
  write(local: number): void {
    this.#versions[local]!++
    if (this.#isWord[local] === 0) return
    const top = this.#top - 4, stack = this.#stack, { value, plus } = this.#now
    value[local] = stack[top]!
    plus[local] = stack[top + 1]!
  }
  constant(n: number): void { this.#stack[this.#top - 4] = 0; this.#stack[this.#top - 3] = n }
  is(of: { readonly value: number; readonly plus: number } | null): void {
    if (of === null) return
    this.#stack[this.#top - 4] = of.value
    this.#stack[this.#top - 3] = of.plus
  }
  /** What the two operands on top add up to, when one is a constant. */
  sum(minus: boolean): { readonly value: number; readonly plus: number } | null {
    const stack = this.#stack, b = this.#top - 4, a = b - 4
    if (stack[b] === 0) return { value: stack[a]!, plus: (minus ? stack[a + 1]! - stack[b + 1]! : stack[a + 1]! + stack[b + 1]!) | 0 }
    return !minus && stack[a] === 0 ? { value: stack[b]!, plus: (stack[a + 1]! + stack[b + 1]!) | 0 } : null
  }

  // ---- checks
  /** An access through the operand `under` the top. Returns whether that has to be in its slot. */
  access(i: number, under: number, offset: number, size: number): boolean {
    const stack = this.#stack, slot = this.#top - 4 - 4 * under, at = slot >>> 2, value = stack[slot]!, from = stack[slot + 1]! + offset
    const covered = offset < FAR && this.#covers(i, value, from, from + size)
    if (covered && !this.prove) { this.how[i] = PAGE_KNOWN; return false }
    if (!covered && offset < FAR) this.#learn(value, { lo: from, hi: from + COVERED, at: i, epoch: this.#epoch, end: from + size })
    const holder = stack[slot + 2]!, held = holder >= 0 && this.#versions[holder] === stack[slot + 3]
    // The holder has the operand itself, whatever is known of the two
    this.how[i] = (held ? PAGE_AT_LOCAL : under === 0 ? PAGE_ON_TOP : PAGE_IN_SLOT) + (covered ? PAGE_PROVED : 0)
    this.local[i] = held ? holder : at
    this.offset[i] = offset | 0
    return !held && under > 0
  }
  /** `memory.copy`, `memory.fill` or `memory.init`: known when all of it is. */
  range(i: number, copy: boolean): void {
    const stack = this.#stack, n = this.#top, size = stack[n - 4] === 0 ? stack[n - 3]! : -1
    this.how[i] = PAGE_RANGE
    if (size <= 0 || size >= FAR) return
    const starts = copy ? [n - 12, n - 8] : [n - 12]
    if (starts.every(at => this.#covers(-1, stack[at]!, stack[at + 1]!, stack[at + 1]! + size))) { this.how[i] = this.prove ? PAGE_RANGE + PAGE_PROVED : PAGE_KNOWN; return }
    for (const at of starts) this.#learn(stack[at]!, { lo: stack[at + 1]!, hi: stack[at + 1]! + size, at: -1, epoch: 0, end: 0 })
  }
  /** The facts here, to be written. */
  #facts(): Map<number, readonly Stretch[]> {
    const now = this.#now
    if (!now.own) { now.facts = new Map(now.facts); now.own = true }
    return now.facts as Map<number, readonly Stretch[]>
  }
  #covers(i: number, value: number, lo: number, hi: number): boolean {
    const list = this.#now.facts.get(value)
    if (list === undefined) return false
    for (let j = 0; j < list.length; j++) {
      const s = list[j]!
      if (lo >= s.lo && hi <= s.hi) {
        if (hi > s.end && s.at >= 0) this.#facts().set(value, list.with(j, { ...s, end: hi }))
        return true
      }
      // An earlier check in the same straight stretch of code can begin where this one would, if that still covers what it has to
      if (i >= 0 && s.at >= 0 && s.epoch === this.#epoch && lo < s.lo && Math.max(s.end, hi) <= lo + COVERED) {
        this.offset[s.at]! += lo - s.lo
        this.#facts().set(value, list.with(j, { ...s, lo, hi: lo + COVERED, end: Math.max(s.end, hi) }))
        return true
      }
    }
    return false
  }
  #learn(value: number, stretch: Stretch): void {
    const facts = this.#facts(), list = facts.get(value)
    if (list !== undefined) facts.delete(value)
    facts.set(value, list === undefined ? [stretch] : [stretch, ...list.filter(s => s.lo < stretch.lo || s.hi > stretch.hi)].slice(0, MOST_STRETCHES))
    if (facts.size > MOST_FACTS) facts.delete(facts.keys().next().value!)
  }

  // ---- ways through the code
  control(): void { this.#epoch++ }
  /** After a place where a resumed function goes on: nothing has been checked, and a local that is not read again has lost its value. */
  site(): void {
    this.#epoch++
    if (this.form !== 'resumed') return
    this.#now.facts = NO_FACTS
    this.#now.own = false
    for (let at = 2; at < this.#top; at += 4) this.#stack[at] = -1
  }
  /** The state here once more. The two have the same facts until one learns more. */
  #copy(): KnownState {
    const now = this.#now, { value, plus, facts } = now, n = value.length, free = this.#free.pop()
    now.own = false
    if (free === undefined) return { value: value.slice(), plus: plus.slice(), facts, own: false }
    if (n > 32) { free.value.set(value); free.plus.set(plus) } else for (let i = 0; i < n; i++) { free.value[i] = value[i]!; free.plus[i] = plus[i]! }
    free.facts = facts
    free.own = false
    return free
  }
  /** Goes on with `state`: nothing else has the one that was here. */
  #goOn(state: KnownState): void { this.#free.push(this.#now); this.#now = state }
  open(op: number): void {
    this.#epoch++
    if (op === 0x03) for (const local of (this.#written ??= writtenInLoops(this.#body))[this.#loop++]!) { this.#now.value[local] = this.#next++; this.#now.plus[local] = 0 }
    this.#labels.push({ op, state: null, before: op === 0x04 ? this.#copy() : null })
  }
  /** A block in code that no way leads to. */
  skipLoop(op: number): void { if (op === 0x03) this.#loop++ }
  branch(label: number): void {
    this.#epoch++
    const target = this.#labels[this.#labels.length - 1 - label]!
    if (target.op === 0x03) return
    if (target.state === null) target.state = this.#copy(); else this.#join(target.state)
  }
  otherwise(isDead: boolean, height: number): void {
    this.#epoch++
    const label = this.#labels.at(-1)!, before = label.before!
    label.before = null
    if (!isDead && label.state === null) { label.state = this.#now; this.#now = before } else {
      if (!isDead) this.#join(label.state!)
      this.#goOn(before)
    }
    this.#cut(height)
  }
  close(isDead: boolean, height: number): void {
    this.#epoch++
    const label = this.#labels.pop()!
    let { state } = label
    if (label.before !== null) {
      // An `if` without an `else` goes on from before it, too
      const after = this.#now
      this.#now = label.before
      if (state === null) state = label.before; else { this.#join(state); this.#free.push(label.before) }
      this.#now = after
    }
    if (state !== null) { if (!isDead) this.#join(state); this.#goOn(state) }
    this.#cut(height)
  }
  /** `state` with the way that is here now as one more. */
  #join(state: KnownState): void {
    const now = this.#now, { facts: there, own } = state, { facts: here } = now, { value: a, plus: p } = state, { value: b, plus: q } = now
    // Most often what is known is the same: then the facts stay as they are
    let facts: Map<number, readonly Stretch[]> | null = null, same = 0
    if (here.size === 0) { if (there.size > 0) facts = new Map() } else for (const [value, list] of there) {
      const both = overlap(list, 0, here.get(value), 0)
      if (both === list && facts === null) { same++; continue }
      if (facts === null) { facts = new Map(); for (const [v, l] of there) { if (same-- === 0) break; facts.set(v, l) } }
      if (both.length > 0) facts.set(value, both)
    }
    for (let i = 0; i < a.length; i++) {
      if ((a[i] === b[i] && p[i] === q[i]) || this.#isWord[i] === 0) continue
      const value = this.#next++, both = overlap(there.get(a[i]!), p[i]!, here.get(b[i]!), q[i]!)
      if (both.length > 0) (facts ??= new Map(there)).set(value, both)
      a[i] = value
      p[i] = 0
    }
    state.own = facts !== null || own
    if (facts !== null) state.facts = facts
  }
}

const NO_STRETCHES: readonly Stretch[] = []
/** What both lists cover, from `p` and from `q` on. */
function overlap(a: readonly Stretch[] | undefined, p: number, b: readonly Stretch[] | undefined, q: number): readonly Stretch[] {
  if (a === undefined || b === undefined) return NO_STRETCHES
  if (a.length === 1 && b.length === 1) {
    const s = a[0]!, t = b[0]!, lo = Math.max(s.lo - p, t.lo - q), hi = Math.min(s.hi - p, t.hi - q)
    return lo >= hi ? NO_STRETCHES : lo === s.lo && hi === s.hi && s.at === -1 && s.epoch === 0 && s.end === 0 ? a : [{ lo, hi, at: -1, epoch: 0, end: 0 }]
  }
  const out: Stretch[] = []
  for (const s of a) for (const t of b) {
    const lo = Math.max(s.lo - p, t.lo - q), hi = Math.min(s.hi - p, t.hi - q)
    if (lo < hi && out.length < MOST_STRETCHES) out.push({ lo, hi, at: -1, epoch: 0, end: 0 })
  }
  return out
}

/** For each loop of a body, in the order of the code, the locals that something in it writes. */
function writtenInLoops(body: Uint8Array): readonly (readonly number[])[] {
  const r = new WasmReader(body), loops: number[][] = [], open: (Set<number> | null)[] = [], order: number[] = []
  for (let groups = r.u32(); groups > 0; groups--) { r.u32(); r.byte() }
  while (!r.done) {
    const op = r.byte()
    if (op === 0x21 || op === 0x22) { const local = r.u32(); open.findLast(s => s !== null)?.add(local); continue }
    if (op === 0x02 || op === 0x04) open.push(null)
    else if (op === 0x03) { order.push(loops.push([]) - 1); open.push(new Set()) }
    else if (op === 0x0b) {
      const written = open.pop()
      if (written instanceof Set) {
        loops[order.pop()!] = [...written]
        const around = open.findLast(s => s !== null)
        if (around instanceof Set) for (const local of written) around.add(local)
      }
    }
    skipImmediates(r, op, POLICY)
  }
  return loops
}

/** Sets which locals are read again after each site: a backward pass, again until the loops' heads stay the same. */
function findLive(walk: BodyWalk, body: Uint8Array): void {
  const { ops, dead, immediate, count, sites, locals, start } = walk
  const words = (locals.length + 31) >>> 5
  // The loops by their numbers, which their `end`s come to first, and how deep the blocks lie
  let loops = 0, depth = 0, deepest = 0
  for (let i = 0; i < count; i++) {
    const op = ops[i]!
    if (dead[i] !== 0) continue
    if (op === 0x02 || op === 0x03 || op === 0x04) { if (op === 0x03) loops++; deepest = Math.max(deepest, ++depth) } else if (op === 0x0b) depth--
  }
  const heads = new Uint32Array(loops * words)
  /** Around the code, what is live at the end of each block, and at the `else` of an `if`. Lowest a function's own end. */
  const ends = new Uint32Array((deepest + 2) * words), others = new Uint32Array((deepest + 2) * words)
  const hasElse = new Uint8Array(deepest + 2), loopAt = new Int32Array(deepest + 2)
  const live = new Uint32Array(words)
  const opener = openersOf(walk)
  for (let again = true; again;) {
    again = false
    let loop = 0, top = 0, next = sites.length - 1
    live.fill(0)
    loopAt[0] = -1
    /** Where a branch over so many blocks goes to. */
    const add = (label: number): void => {
      const at = loopAt[top - label]!, from = at < 0 ? ends : heads, base = (at < 0 ? top - label : at) * words
      for (let w = 0; w < words; w++) live[w]! |= from[base + w]!
    }
    for (let i = count - 2; i >= 0; i--) {
      const op = ops[i]!
      if (dead[i] !== 0) continue
      switch (op) {
        case 0x0b: {
          const base = ++top * words
          for (let w = 0; w < words; w++) ends[base + w] = live[w]!
          loopAt[top] = ops[opener[i]!] === 0x03 ? loop++ : -1
          hasElse[top] = 0
          break
        }
        case 0x05: {
          const base = top * words
          for (let w = 0; w < words; w++) { others[base + w] = live[w]!; live[w] = ends[base + w]! }
          hasElse[top] = 1
          break
        }
        case 0x02: top--; break
        case 0x04: {
          const from = hasElse[top] !== 0 ? others : ends, base = top-- * words
          for (let w = 0; w < words; w++) live[w]! |= from[base + w]!
          break
        }
        case 0x03: {
          const base = loopAt[top--]! * words
          for (let w = 0; w < words; w++) if (heads[base + w] !== live[w]) { again = true; heads[base + w] = live[w]! }
          break
        }
        case 0x0c: live.fill(0); add(immediate[i]!); break
        case 0x0d: add(immediate[i]!); break
        case 0x0e: {
          live.fill(0)
          const r = new WasmReader(body)
          r.pos = start[i]! + 1
          for (let n = r.u32(); n >= 0; n--) add(r.u32())
          break
        }
        case 0x0f: case 0x00: live.fill(0); break
        case 0x21: case 0x22: { const x = immediate[i]!; live[x >>> 5]! &= ~(1 << (x & 31)); break }
        case 0x20: { const x = immediate[i]!; live[x >>> 5]! |= 1 << (x & 31); break }
      }
      // A call: what is read after it (it reads no local itself). A loop: what its head needs.
      if (next >= 0 && sites[next]!.at === i) sites[next--]!.live = membersOf(live)
    }
    if (next >= 0) sites[next]!.live = membersOf(live)
  }
}

/** Of each `end`: the instruction that opened its block. */
function openersOf({ ops, count }: BodyWalk): Int32Array {
  const opener = new Int32Array(count).fill(-1), open: number[] = []
  for (let i = 0; i < count; i++) {
    const op = ops[i]!
    if (op === 0x02 || op === 0x03 || op === 0x04) open.push(i)
    else if (op === 0x0b && open.length > 0) opener[i] = open.pop()!
  }
  return opener
}

function membersOf(set: Uint32Array): number[] {
  const out: number[] = []
  for (let w = 0; w < set.length; w++) for (let bits = set[w]!; bits !== 0; bits &= bits - 1) out.push(w * 32 + 31 - Math.clz32(bits & -bits))
  return out
}
