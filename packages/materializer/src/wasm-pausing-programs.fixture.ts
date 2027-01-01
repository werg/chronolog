/** Random modules, written byte by byte, for the tests of the pausing pass: operands that lie under calls and loops, blocks with parameters, traps, dead code. */
import { VAL_F32 as F32, VAL_F64 as F64, VAL_I32 as I32, VAL_I64 as I64, type FunctionType, type NumericType } from './wasm-rules.js'
import { encodeU32 } from './wasm-instrumentation.js'

function encodeS64(n: bigint): number[] {
  const out: number[] = []
  for (let v = n; ;) {
    const b = Number(v & 0x7fn)
    v >>= 7n
    if ((v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0)) return [...out, b]
    out.push(b | 0x80)
  }
}

const TYPES = [I32, I64, F32, F64] as const
const bytesOf = (value: number, wide: boolean): number[] => { const b = new Uint8Array(8); if (wide) new DataView(b.buffer).setFloat64(0, value, true); else new DataView(b.buffer).setFloat32(0, value, true); return [...b.subarray(0, wide ? 8 : 4)] }

/** [opcodes, operands, result] */
const NUMERIC: readonly (readonly [from: number, to: number, operands: readonly NumericType[], result: NumericType])[] = [
  [0x45, 0x45, [I32], I32], [0x46, 0x4f, [I32, I32], I32], [0x50, 0x50, [I64], I32], [0x51, 0x5a, [I64, I64], I32], [0x5b, 0x60, [F32, F32], I32], [0x61, 0x66, [F64, F64], I32],
  [0x67, 0x69, [I32], I32], [0x6a, 0x78, [I32, I32], I32], [0x79, 0x7b, [I64], I64], [0x7c, 0x8a, [I64, I64], I64], [0x8b, 0x91, [F32], F32], [0x92, 0x98, [F32, F32], F32],
  [0x99, 0x9f, [F64], F64], [0xa0, 0xa6, [F64, F64], F64], [0xa7, 0xa7, [I64], I32], [0xa8, 0xa9, [F32], I32], [0xaa, 0xab, [F64], I32], [0xac, 0xad, [I32], I64], [0xae, 0xaf, [F32], I64],
  [0xb0, 0xb1, [F64], I64], [0xb2, 0xb3, [I32], F32], [0xb4, 0xb5, [I64], F32], [0xb6, 0xb6, [F64], F32], [0xb7, 0xb8, [I32], F64], [0xb9, 0xba, [I64], F64], [0xbb, 0xbb, [F32], F64],
  [0xbc, 0xbc, [F32], I32], [0xbd, 0xbd, [F64], I64], [0xbe, 0xbe, [I32], F32], [0xbf, 0xbf, [I64], F64], [0xc0, 0xc1, [I32], I32], [0xc2, 0xc4, [I64], I64],
]

export interface RandomModule {
  readonly bytes: Uint8Array<ArrayBuffer>
  readonly entry: string
  readonly args: readonly (number | bigint)[]
}

export function randomModule(seed: number): RandomModule {
  let state = Math.imul(seed + 1, 0x9e37_79b1) >>> 0
  const next = (n: number): number => {
    state = (state + 0x6d2b_79f5) >>> 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) % n
  }
  const pick = <T>(list: readonly T[]): T => list[next(list.length)]!
  const some = (most: number): NumericType[] => Array.from({ length: next(most + 1) }, () => pick(TYPES))
  const types: FunctionType[] = [{ params: [I32], results: [I32] }]
  const typeIndex = (params: readonly NumericType[], results: readonly NumericType[]): number => {
    const i = types.findIndex(t => t.params.join() === params.join() && t.results.join() === results.join())
    return i >= 0 ? i : types.push({ params, results }) - 1
  }
  const functions = Array.from({ length: 2 + next(4) }, () => ({ params: some(3), results: some(2) }))
  /** Traps are rare enough that most programs get somewhere, and common enough that many end in one. */
  const wild = next(3) === 0 ? 60 : 1_000_000
  // Globals: the budget that ends loops and recursion, then one of each type
  const globals: readonly NumericType[] = [I32, ...TYPES]
  const table = [0, ...functions.map((_, i) => i + 1)]

  const constant = (t: NumericType): number[] => {
    if (t === I32) return [0x41, ...encodeS64(BigInt(pick([0, 1, -1, 7, 64, 1000, 0x7fff_ffff, -0x8000_0000, next(1 << 16)])))]
    if (t === I64) return [0x42, ...encodeS64(pick([0n, 1n, -1n, 9_007_199_254_740_993n, -(1n << 63n), BigInt(next(1 << 20))]))]
    const values = [0, -0, 1, 0.5, -3.25, Infinity, -Infinity, 1e10, next(1000) / 7]
    return t === F32 ? [0x43, ...(next(8) === 0 ? [0x45, 0x23, 0xc1, 0x7f] : bytesOf(pick(values), false))] : [0x44, ...(next(8) === 0 ? [0x78, 0x56, 0x34, 0x12, 0, 0, 0xf8, 0xff] : bytesOf(pick(values), true))]
  }

  const body = (f: { readonly params: readonly NumericType[]; readonly results: readonly NumericType[] }): number[] => {
    const locals = [...f.params, ...Array.from({ length: 1 + next(6) }, () => pick(TYPES))]
    const out: number[] = []
    interface Label { readonly takes: readonly NumericType[]; readonly loop: boolean }
    const labels: Label[] = [{ takes: f.results, loop: false }]
    let size = 0
    const emit = (...b: number[]): void => { out.push(...b); size++ }
    const value = (t: NumericType): void => {
      const usable = locals.flatMap((l, i) => l === t ? [i] : [])
      const kind = next(5)
      if (kind < 3 && usable.length > 0) emit(0x20, ...encodeU32(pick(usable)))
      else if (kind === 3) emit(0x23, 1 + TYPES.indexOf(t as 0x7f | 0x7e | 0x7d | 0x7c))
      else emit(...constant(t))
    }
    /** Makes the top of `stack` (above `floor`) these types. */
    const need = (stack: NumericType[], floor: number, wanted: readonly NumericType[]): void => {
      let have = Math.min(wanted.length, stack.length - floor)
      while (have > 0 && !stack.slice(stack.length - have).every((t, i) => t === wanted[i])) have--
      for (const t of wanted.slice(have)) { value(t); stack.push(t) }
    }
    const take = (stack: NumericType[], n: number): void => { stack.length -= n }
    const address = (): void => { if (next(wild) !== 0) emit(0x41, ...encodeS64(0xfff8n), 0x71) }
    const countdown = (): void => { emit(0x23, 0, 0x41, 1, 0x6b, 0x24, 0); emit(0x23, 0, 0x41, 0, 0x4a) }
    /** Instructions on a stack whose part above `floor` is this block's; returns whether its end is reached. */
    const sequence = (stack: NumericType[], floor: number, nesting: number, steps: number): boolean => {
      for (let step = 0; step < steps && size < 400; step++) {
        const kind = next(27)
        if (kind < 3) { const t = pick(TYPES); value(t); stack.push(t) }
        else if (kind < 9) {
          const [from, to, operands, result] = pick(NUMERIC), op = from + next(to - from + 1)
          const traps = (op >= 0x6d && op <= 0x70) || (op >= 0x7f && op <= 0x82) || (op >= 0xa8 && op <= 0xab) || (op >= 0xae && op <= 0xb1)
          if (traps && next(wild) !== 0 && next(4) !== 0) continue
          need(stack, floor, operands)
          emit(op)
          take(stack, operands.length)
          stack.push(result)
        } else if (kind === 9) {
          need(stack, floor, [I32]); address()
          const op = 0x28 + next(14)
          emit(op, 0, next(6))
          take(stack, 1)
          stack.push(op === 0x28 || (op >= 0x2c && op <= 0x2f) ? I32 : op === 0x2a ? F32 : op === 0x2b ? F64 : I64)
        } else if (kind === 10) {
          const op = 0x36 + next(9), t = op === 0x36 || op === 0x3a || op === 0x3b ? I32 : op === 0x38 ? F32 : op === 0x39 ? F64 : I64
          need(stack, floor, [I32]); address(); value(t)
          emit(op, 0, next(6))
          take(stack, 1)
        } else if (kind === 11) {
          const i = next(locals.length)
          need(stack, floor, [locals[i]!])
          if (next(2) === 0) emit(0x22, i)
          else { emit(0x21, i); take(stack, 1) }
        } else if (kind === 12) { const i = next(4); need(stack, floor, [TYPES[i]!]); emit(0x24, 1 + i); take(stack, 1) }
        else if (kind === 13) { if (stack.length > floor && next(3) === 0) { emit(0x1a); take(stack, 1) } }
        else if (kind === 14) { const t = pick(TYPES); need(stack, floor, [t, t, I32]); emit(0x1b); take(stack, 2) }
        else if (kind === 15) {
          const which = next(4)
          if (which === 0) { emit(0x3f, 0); stack.push(I32) }
          else if (which === 1) { value(I32); emit(0x41, 1, 0x71); emit(0x40, 0); stack.push(I32) }
          else { emit(0x41, ...encodeS64(BigInt(next(4096)))); emit(0x41, ...encodeS64(BigInt(next(4096)))); emit(0x41, ...encodeS64(BigInt(next(300)))); if (which === 2) emit(0xfc, 10, 0, 0); else emit(0xfc, 11, 0) }
        } else if (kind <= 18) {
          if (next(5) === 0) { need(stack, floor, [I32]); emit(0x10, 0); continue }
          const target = next(functions.length), g = functions[target]!
          if (next(3) === 0) { need(stack, floor, g.params); emit(0x41, ...encodeS64(BigInt(next(wild) === 0 ? next(table.length + 1) : target + 1))); emit(0x11, ...encodeU32(typeIndex(g.params, g.results)), 0) }
          else { need(stack, floor, g.params); emit(0x10, ...encodeU32(target + 1)) }
          take(stack, g.params.length)
          stack.push(...g.results)
        } else if (kind <= 21 && nesting < 5) {
          const which = next(3), params = next(3) === 0 ? stack.slice(Math.max(floor, stack.length - 2)) : [], results = some(2)
          const type = params.length === 0 && results.length === 0 ? [0x40] : params.length === 0 && results.length === 1 ? [results[0]!] : encodeS64(BigInt(typeIndex(params, results)))
          if (which === 2) { if (stack.at(-1) === I32 && params.length === 0 && stack.length > floor) take(stack, 1); else value(I32) }
          emit(0x02 + which, ...type)
          const below = stack.length - params.length
          const inside = (more: number): void => {
            labels.push({ takes: which === 1 ? params : results, loop: which === 1 })
            const inner = [...stack.slice(0, below), ...params]
            if (sequence(inner, below, nesting + 1, more)) finish(inner, below, results)
            if (which === 1 && next(8) !== 0) loopBack(inner, params)
            labels.pop()
          }
          /** Round again while the budget lasts: the results are on the stack, so in a block of its own. */
          const loopBack = (_: NumericType[], again: readonly NumericType[]): void => {
            emit(0x02, 0x40)
            countdown()
            emit(0x45, 0x0d, 0)
            for (const t of again) value(t)
            emit(0x0c, 1)
            emit(0x0b)
          }
          inside(2 + next(7))
          if (which === 2 && (next(2) === 0 || params.join() !== results.join())) { emit(0x05); inside(1 + next(6)) }
          emit(0x0b)
          stack.length = below
          stack.push(...results)
        } else if (kind === 22) {
          const label = next(labels.length), target = labels[labels.length - 1 - label]!
          need(stack, floor, target.takes)
          if (target.loop) countdown(); else value(I32)
          emit(0x0d, label)
        } else if (kind >= 24) {
          // Fields around one address, some a page away, as the code moves on from it
          const words = locals.flatMap((t, i) => t === I32 ? [i] : [])
          if (words.length === 0) continue
          const p = pick(words)
          if (next(2) === 0) { value(I32); emit(0x41, ...encodeS64(BigInt(next(wild) === 0 ? 0x4ffff : 0x3cff8)), 0x71); emit(0x21, p) }
          const move = (q: number): void => { emit(0x20, q); emit(0x41, ...encodeS64(BigInt(pick([4, 8, 64, -8, 4096, 12_288, 40_000, -20_000])))); emit(0x6a); if (next(3) !== 0) emit(0x41, ...encodeS64(0x3cff8n), 0x71); emit(0x21, q) }
          const touch = (keeps = false): void => {
            const q = next(4) === 0 ? pick(words) : p
            const offset = pick([0, 4, 8, 12, 100, 4088, 4093, 4096, 4097, 8000, next(9000)])
            const address = (): void => {
              emit(0x20, q)
              if (next(3) === 0) emit(0x41, ...encodeS64(BigInt(pick([4, 16, 4096, next(5000), -4, -16]))), next(4) === 0 ? 0x6b : 0x6a)
              if (next(12) === 0 && wild > 60) emit(0x41, ...encodeS64(0xcff8n), 0x71)
            }
            if (next(2) === 0) {
              const op = 0x28 + next(14)
              address()
              emit(op, 0, ...encodeU32(offset))
              const t = op === 0x28 || (op >= 0x2c && op <= 0x2f) ? I32 : op === 0x2a ? F32 : op === 0x2b ? F64 : I64
              if (keeps && t === I32 && next(4) === 0) stack.push(I32)
              else emit(0x1a)
            } else {
              const op = 0x36 + next(9), t = op === 0x36 || op === 0x3a || op === 0x3b ? I32 : op === 0x38 ? F32 : op === 0x39 ? F64 : I64
              address()
              // `x += y`, or a value that is made while the address waits
              if (t === I32 && next(2) === 0) { emit(0x20, q); emit(0x28, 0, ...encodeU32(offset)); value(I32); emit(0x6a) }
              else if (next(4) === 0) { value(I32); emit(0x10, 0); emit(0x1a); value(t) }
              else value(t)
              emit(op, 0, ...encodeU32(offset))
            }
          }
          for (let n = 1 + next(5); n > 0; n--) {
            const way = next(12)
            if (way === 0) move(p)
            else if (way === 1) { value(I32); emit(0x04, 0x40); if (next(2) === 0) move(p); else touch(); if (next(2) === 0) { emit(0x05); if (next(2) === 0) move(p); else touch() } emit(0x0b) }
            else if (way === 2) { emit(0x03, 0x40); touch(); move(p); if (next(2) === 0) touch(); countdown(); emit(0x0d, 0, 0x0b) }
            else if (way === 3) { emit(0x02, 0x40); touch(); value(I32); emit(0x0d, 0); if (next(2) === 0) move(p); touch(); emit(0x0b) }
            else touch(true)
          }
        } else if (kind === 23 && nesting > 0 && next(3) === 0) {
          const outer = labels.map((l, i) => ({ l, label: labels.length - 1 - i })).filter(({ l }) => !l.loop)
          const { l, label } = pick(outer)
          need(stack, floor, l.takes)
          const which = next(4)
          if (which === 0) { need(stack, floor, f.results); emit(0x0f) }
          else if (which === 1) {
            const same = outer.filter(o => o.l.takes.join() === l.takes.join())
            value(I32)
            emit(0x0e, 2, pick(same).label, pick(same).label, label)
          } else if (which === 2 && next(wild) === 0) emit(0x00)
          else emit(0x0c, label)
          // What no way leads to
          if (next(2) === 0) { emit(0x10, 0); emit(0x03, 0x40); emit(0x0c, 0); emit(0x0b); emit(0x1a) }
          return false
        }
      }
      return true
    }
    /** Leaves exactly `results` above `floor`. */
    const finish = (stack: NumericType[], floor: number, results: readonly NumericType[]): void => {
      need(stack, floor, results)
      if (stack.length - floor === results.length) return
      const kept = results.map(t => { const i = locals.push(t) - 1; return i })
      for (let i = results.length - 1; i >= 0; i--) emit(0x21, ...encodeU32(kept[i]!))
      for (let i = stack.length - floor - results.length; i > 0; i--) emit(0x1a)
      for (const i of kept) emit(0x20, ...encodeU32(i))
      stack.length = floor
      stack.push(...results)
    }
    countdown()
    emit(0x45, 0x04, 0x40)
    for (const t of f.results) emit(...constant(t))
    emit(0x0f, 0x0b)
    const stack: NumericType[] = []
    if (sequence(stack, 0, 0, 12 + next(20))) finish(stack, 0, f.results)
    emit(0x0b)
    const declared = locals.slice(f.params.length)
    const code = [...encodeU32(declared.length), ...declared.flatMap(t => [1, t]), ...out]
    return [...encodeU32(code.length), ...code]
  }

  const bodies = functions.map(body)
  const functionTypes = functions.map(f => typeIndex(f.params, f.results))
  const text = (s: string): number[] => [s.length, ...new TextEncoder().encode(s)]
  const list = (items: readonly (readonly number[])[]): number[] => [...encodeU32(items.length), ...items.flat()]
  const section = (id: number, content: readonly number[]): number[] => [id, ...encodeU32(content.length), ...content]
  const init = (t: NumericType): number[] => t === I32 ? [0x41, 0] : t === I64 ? [0x42, 0] : t === F32 ? [0x43, 0, 0, 0, 0] : [0x44, 0, 0, 0, 0, 0, 0, 0, 0]
  const entry = next(functions.length)
  return {
    bytes: new Uint8Array([
      0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
      ...section(1, list(types.map(t => [0x60, t.params.length, ...t.params, t.results.length, ...t.results]))),
      // Of every second program the host's function is one where it may have to wait
      ...section(2, list([seed % 2 === 0 ? [...text('wasi_snapshot_preview1'), ...text('host'), 0, 0] : [...text('chronolog_proc'), ...text('await_input'), 0, 0]])),
      ...section(3, list(functionTypes.map(t => encodeU32(t)))),
      ...section(4, list([[0x70, 1, table.length + 1, table.length + 1]])),
      ...section(5, list([[1, 4, 8]])),
      ...section(6, list(globals.map((t, i) => [t, 1, ...(i === 0 ? [0x41, ...encodeS64(BigInt(5 + next(60)))] : init(t)), 0x0b]))),
      ...section(7, list([[...text('memory'), 2, 0], ...functions.map((_, i) => [...text(`f${i}`), 0, ...encodeU32(i + 1)])])),
      ...section(9, list([[0, 0x41, 0, 0x0b, ...list(table.map(f => encodeU32(f)))]])),
      ...section(10, list(bodies)),
      ...section(11, list([[0, 0x41, 8, 0x0b, 4, 1, 2, 3, 4]])),
    ]),
    entry: `f${entry}`,
    args: functions[entry]!.params.map(t => t === I64 ? BigInt(next(1000)) - 500n : t === I32 ? next(1000) - 500 : next(1000) / 8),
  }
}

/** `run(x)`: a `switch` of `cases` that fall through, so as many blocks one in the other, and in each a call that may stop. */
export function nestedModule(cases: number): Uint8Array<ArrayBuffer> {
  const u = (n: number): number[] => [...encodeU32(n)], sized = (body: readonly number[]): number[] => u(body.length).concat(body)
  const section = (id: number, body: readonly number[]): number[] => [id].concat(sized(body))
  // work(n): goes round n + 1 times
  const work = [1, 1, I32, 0x03, 0x40, 0x20, 1, 0x41, 3, 0x6a, 0x21, 1, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x41, 0x7f, 0x47, 0x0d, 0, 0x0b, 0x20, 1, 0x0b]
  const run = [1, 1, I32]
  for (let i = 0; i < cases; i++) run.push(0x02, 0x40)
  run.push(0x20, 0, 0x0e, ...u(cases - 1))
  for (let i = 0; i < cases; i++) run.push(...u(i))
  for (let i = 0; i < cases; i++) run.push(0x0b, 0x20, 1, 0x41, i & 3, 0x10, 0, 0x6a, 0x21, 1)
  run.push(0x20, 1, 0x0b)
  return new Uint8Array([
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, [1, 0x60, 1, I32, 1, I32]), ...section(3, [2, 0, 0]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, 3, 0x72, 0x75, 0x6e, 0, 1, 6, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 2, 0]),
  ].concat(section(10, [2].concat(sized(work), sized(run)))))
}

/**
 * `run(x)`: `groups` blocks, loops and `if`s, some in others, with more than 30 calls each that may stop. Values wait under
 * calls and under whole blocks, some of the `locals` are used in one block only and some in all, and there are ways out of several at once.
 */
export function manyStopsWat(groups: number, locals: number): string {
  let turn = 0
  const local = (n: number): string => `(local.get $v${n % locals})`
  const calls = (n: number): string => Array.from({ length: n }, () => {
    const i = turn++
    return `(local.set $v${i % 5} (i32.add (i32.mul ${local(i * 7)} (i32.const 3)) (i32.xor ${local(i % 3)} (call $work (i32.and ${local(i + 1)} (i32.const 1))))))`
  }).join('\n')
  const group = (depth: number): string => {
    const i = turn++, inner = depth === 0 ? '' : group(depth - 1), out = `(br_if $out (i32.eq ${local(i)} (i32.const ${i})))`
    switch (i % 4) {
      case 0: return `(local.set $v${i % locals} (i32.sub ${local(i + 2)} (block $b (result i32) ${calls(34)} (drop (br_if $b ${local(i)} (i32.and ${local(1)} (i32.const 8)))) ${inner} ${calls(3)} ${out} ${local(2)})))`
      case 1: return `(local.set $n${depth} (i32.const 0)) (loop $l ${calls(20)} ${inner} ${out} ${calls(20)} (br_if $l (i32.lt_u (local.tee $n${depth} (i32.add (local.get $n${depth}) (i32.const 1))) (i32.const 2))))`
      case 2: return `(if (i32.and ${local(3)} (i32.const 1)) (then ${calls(40)} ${inner}) (else ${inner === '' ? calls(35) : `(block ${calls(33)} ${out})`}))`
      default: return `(local.set $v${i % locals} (i32.add ${local(i)} (loop $l (result i32) ${calls(33)} ${inner} ${local(i + 3)})))`
    }
  }
  const body = Array.from({ length: groups }, (_, i) => group(i % 4)).join('\n')
  return `(module (memory (export "memory") 1 1)
    (func $work (param $n i32) (result i32) (loop $l (br_if $l (i32.ne (local.tee $n (i32.sub (local.get $n) (i32.const 1))) (i32.const -1)))) (i32.const 5))
    (func (export "run") (param $x i32) (result i32) (local $n0 i32) (local $n1 i32) (local $n2 i32) (local $n3 i32) ${Array.from({ length: locals }, (_, i) => `(local $v${i} i32)`).join(' ')}
      ${Array.from({ length: locals }, (_, i) => `(local.set $v${i} (i32.mul (local.get $x) (i32.const ${2 * i + 1})))`).join(' ')}
      (block $out ${body})
      ${Array.from({ length: locals }, (_, i) => `(i32.xor (local.get $v${i})`).join(' ')} (local.get $x) ${')'.repeat(locals)}))`
}
