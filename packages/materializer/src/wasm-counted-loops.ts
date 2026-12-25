/**
 * Loops that are known on entry to come round a certain number of times. The pausing form pays for them at once and leaves
 * their code as it is (docs/OWN_PAUSING.md, section 1).
 *
 * Such a loop is one straight piece of code that ends with its only `br_if`, and what decides that branch compares a local
 * that each round adds a power of two to with a value that the loop does not change.
 */
import { WasmReader } from './wasm-reader.js'
import { simdOpInfo } from './wasm-rules.js'
import { numericSignature, signed32, type BodyWalk } from './wasm-body-walk.js'

/** `local + add`, or `add` alone where `local` is -1, in 32 bits. */
export interface Term { readonly local: number; readonly add: number }

export interface CountedLoop {
  /** The `end` of the loop, and its `br_if` right before it. */
  readonly end: number
  /** What is compared, as it is in the first round. */
  readonly from: Term
  readonly to: Term
  /** What a round adds to `from`: `step` is a power of two, `down` when it is taken away. */
  readonly step: number
  readonly down: boolean
  /** The loop goes on while `from` is not `to`; or while it has not come past it, also when `inclusive` and they are the same. */
  readonly until: 'equal' | 'past'
  readonly inclusive: boolean
  readonly signed: boolean
}

/** Longer ones gain nothing that could be measured, and are there twice. */
const MOST_INSTRUCTIONS = 1024

const plus = ({ local, add }: Term, n: number): Term => ({ local, add: add + n | 0 })

/** The loop at instruction `at`, if it is one of these. */
export function countedLoop({ ops, subs, start, immediate, count }: BodyWalk, body: Uint8Array, at: number): CountedLoop | null {
  type Compared = { readonly op: number; readonly a: Term; readonly b: Term }
  const stack: (Term | Compared | null)[] = [], locals = new Map<number, Term | null>()
  const read = (local: number): Term | null => { const t = locals.get(local); return t === undefined ? { local, add: 0 } : t }
  const term = (t: Term | Compared | null | undefined): Term | null => t === undefined || t === null || 'op' in t ? null : t
  const take = (n: number): void => { stack.length = Math.max(0, stack.length - n) }
  let i = at + 1
  for (; ; i++) {
    if (i >= count || i - at > MOST_INSTRUCTIONS) return null
    const op = ops[i]!
    if (op === 0x0d) break
    if (op < 0x1a && op !== 0x01 || op === 0x40) return null // Blocks, branches, calls; `memory.grow`
    if (op === 0x01) continue
    if (op === 0x1a) take(1)
    else if (op === 0x1b || op === 0x1c) { take(3); stack.push(null) }
    else if (op === 0x20) stack.push(read(immediate[i]!))
    else if (op === 0x21) { locals.set(immediate[i]!, term(stack.at(-1))); take(1) }
    else if (op === 0x22) { const t = term(stack.at(-1)); locals.set(immediate[i]!, t) }
    else if (op === 0x23) stack.push(null)
    else if (op === 0x24) take(1)
    else if (op === 0x41) {
      const r = new WasmReader(body)
      r.pos = start[i]! + 1
      stack.push({ local: -1, add: signed32(r) })
    }
    else if (op >= 0x42 && op <= 0x44) stack.push(null)
    else if (op >= 0x28 && op <= 0x35) { take(1); stack.push(null) }
    else if (op >= 0x36 && op <= 0x3e) take(2)
    else if (op === 0x3f) stack.push(null)
    else if (op >= 0x45 && op <= 0xc4) {
      const [n] = numericSignature(op)
      const b = term(stack.at(-1)), a = term(stack.at(-2))
      take(n)
      if (op >= 0x47 && op <= 0x4f) stack.push(a !== null && b !== null ? { op, a, b } : null)
      else if (op === 0x6a && a !== null && b !== null && (a.local < 0 || b.local < 0)) stack.push(a.local < 0 ? plus(b, a.add) : plus(a, b.add))
      else if (op === 0x6b && a !== null && b !== null && b.local < 0) stack.push(plus(a, -b.add))
      else stack.push(null)
    }
    else if (op === 0xfd) {
      const info = simdOpInfo(subs[i]!)
      if (info === undefined) return null
      take(info.params.length)
      for (let j = 0; j < info.results.length; j++) stack.push(null)
    }
    else if (op === 0xfc && subs[i]! <= 7) { take(1); stack.push(null) }
    else return null
  }
  if (immediate[i] !== 0 || ops[i + 1] !== 0x0b) return null
  const last = stack.at(-1)
  if (last === undefined || last === null) return null
  // As a comparison with `!=`, `<` or `<=` (0x48..0x4f: lt_s lt_u gt_s gt_u le_s le_u ge_s ge_u)
  const { op, a, b } = 'op' in last ? last : { op: 0x47, a: last, b: { local: -1, add: 0 } }
  /** What each round adds to it, or null. */
  const change = ({ local }: Term): number | null => {
    if (local < 0 || !locals.has(local)) return 0
    const after = locals.get(local)
    return after === null || after === undefined || after.local !== local ? null : after.add
  }
  const ofA = change(a), ofB = change(b)
  if (ofA === null || ofB === null || (ofA === 0) === (ofB === 0)) return null
  const swapped = ofA === 0, by = swapped ? ofB : ofA, step = Math.abs(by), down = by < 0
  if (step >= 2 ** 30 || (step & step - 1) !== 0) return null
  const [from, to] = swapped ? [b, a] : [a, b], found = { end: i + 1, from, to, step, down }
  if (op === 0x47) return { ...found, until: 'equal', inclusive: false, signed: false }
  const greater = [0x4a, 0x4b, 0x4e, 0x4f].includes(op) !== swapped
  // `from < to` ends a loop that counts up, `from > to` one that counts down; the other way round it ends by coming round zero
  if (greater !== down) return null
  return { ...found, until: 'past', inclusive: op >= 0x4c, signed: (op & 1) === 0 }
}
