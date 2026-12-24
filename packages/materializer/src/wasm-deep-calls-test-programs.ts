/** Programs that nest their calls, for the tests of what lets them nest deeply. */
import binaryen from 'binaryen'

export const assemble = (text: string): Uint8Array => {
  const module = binaryen.parseText(text)
  try {
    module.setFeatures(binaryen.Features.All)
    if (!module.validate()) throw new Error(text)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** Direct, mutual and table recursion over all four types, a function without a result, and one that calls at the bottom of its stack. */
export const PROGRAM = `(module (memory (export "memory") 1 10) (table 3 3 funcref) (elem (i32.const 0) $even $odd $other)
 (type $t (func (param i64 i32) (result i32)))
 (func $other (param i64 i32) (result i32) (local.get 1))
 (func $sum (export "sum") (param i32) (result i64) (if (result i64) (local.get 0) (then (i64.add (i64.extend_i32_u (local.get 0)) (call $sum (i32.sub (local.get 0) (i32.const 1))))) (else (i64.const 0))))
 (func $fib (export "fib") (param i32) (result i32) (if (result i32) (i32.lt_u (local.get 0) (i32.const 2)) (then (local.get 0)) (else (i32.add (call $fib (i32.sub (local.get 0) (i32.const 1))) (call $fib (i32.sub (local.get 0) (i32.const 2)))))))
 (func $even (param i64 i32) (result i32) (if (result i32) (i64.eqz (local.get 0)) (then (i32.const 1)) (else (call_indirect (type $t) (i64.sub (local.get 0) (i64.const 1)) (local.get 1) (i32.const 1)))))
 (func $odd (param i64 i32) (result i32) (if (result i32) (i64.eqz (local.get 0)) (then (i32.const 0)) (else (call_indirect (type $t) (i64.sub (local.get 0) (i64.const 1)) (local.get 1) (i32.const 0)))))
 (func (export "even") (param i64) (result i32) (call_indirect (type $t) (local.get 0) (i32.const 0) (i32.const 0)))
 (func (export "table") (param i32) (result i32) (call_indirect (type $t) (i64.const 2) (i32.const 5) (local.get 0)))
 (func $ping (export "ping") (param i32 f64 f32) (result f64) (local $x f64) (if (i32.eqz (local.get 0)) (then (return (local.get 1))))
   (local.set $x (f64.mul (local.get 1) (f64.const 1.0000001))) (f64.add (local.get $x) (call $pong (f32.add (local.get 2) (f32.const 0.5)) (i32.sub (local.get 0) (i32.const 1)))))
 (func $pong (param f32 i32) (result f64) (f64.add (f64.promote_f32 (local.get 0)) (call $ping (local.get 1) (f64.const 0.25) (local.get 0))))
 (func $edge (export "edge") (param i32 i32) (result i32) (local $n i32) (local $a i32) (if (local.get 0) (then (return (call $edge (i32.sub (local.get 0) (i32.const 1)) (local.get 1)))))
   (loop $l (local.set $a (i32.add (local.get $a) (call $fib (i32.const 3)))) (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (local.get 1)))) (local.get $a))
 (func $mark (param i32) (if (local.get 0) (then (i32.store (i32.const 128) (i32.add (i32.load (i32.const 128)) (local.get 0))) (call $mark (i32.sub (local.get 0) (i32.const 1))) (i32.store (i32.const 132) (i32.xor (i32.load (i32.const 132)) (local.get 0))))))
 (func (export "mark") (param i32) (result i32) (i32.store (i32.const 128) (i32.const 0)) (i32.store (i32.const 132) (i32.const 0)) (call $mark (local.get 0)) (i32.add (i32.load (i32.const 128)) (i32.load (i32.const 132))))
 (func $crash (export "crash") (param i32) (result i32) (if (i32.eqz (local.get 0)) (then (unreachable))) (i32.add (i32.const 1) (call $crash (i32.sub (local.get 0) (i32.const 1)))))
 (func (export "size") (result i32) (memory.size)) (func (export "grow") (result i32) (memory.grow (i32.const 2))))`

/** Functions that call each other at random, directly and by the table, with loops, memory and all four types. */
export function randomProgram(seed: number): { readonly text: string; readonly call: (depth: number) => { readonly name: string; readonly args: (number | bigint)[] } } {
  let state = seed
  const next = (n: number): number => (state = (Math.imul(state, 1_103_515_245) + 12_345) >>> 0, (state >>> 8) % n)
  const TYPES = ['i32', 'i64', 'f64', 'f32'] as const
  type T = typeof TYPES[number]
  const FROM: Record<T, string> = { i32: '', i64: 'i64.extend_i32_s', f64: 'f64.convert_i32_s', f32: 'f32.convert_i32_s' }
  const TO: Record<T, string> = { i32: '', i64: 'i32.wrap_i64', f64: 'i32.trunc_sat_f64_s', f32: 'i32.trunc_sat_f32_s' }
  const convert = (from: T, to: T, value: string): string => {
    if (from === to) return value
    const word = from === 'i32' ? value : `(${TO[from]} ${value})`
    return to === 'i32' ? word : `(${FROM[to]} ${word})`
  }
  interface F { readonly params: readonly T[]; readonly result: T }
  const functions: F[] = Array.from({ length: 2 + next(5) }, () => ({ params: Array.from({ length: next(4) }, () => TYPES[next(4)]!), result: TYPES[next(4)]! }))
  const type = (f: F): string => `$t_${f.params.join('')}_${f.result}`
  const value = (f: F, t: T, depth: number): string => {
    const kind = next(depth <= 0 ? 2 : 9)
    if (kind === 0) return `(${t}.const ${next(100)})`
    if (kind === 1) {
      const i = next(f.params.length + 2)
      return i === 0 ? convert('i32', t, '(local.get 0)') : i <= f.params.length ? convert(f.params[i - 1]!, t, `(local.get ${i})`) : convert('i32', t, `(i32.load (i32.const ${next(8) * 4}))`)
    }
    if (kind === 2) return `(if (result ${t}) ${value(f, 'i32', depth - 1)} (then ${value(f, t, depth - 1)}) (else ${value(f, t, depth - 1)}))`
    if (kind <= 4) return `(${t}.${['add', 'mul', 'sub'][next(3)]!} ${value(f, t, depth - 1)} ${value(f, t, depth - 1)})`
    if (kind === 5) return `(block (result ${t}) (i32.store (i32.const ${next(8) * 4}) ${value(f, 'i32', depth - 1)}) ${value(f, t, depth - 1)})`
    const target = next(functions.length), g = functions[target]!
    const args = [`(i32.sub (local.get 0) (i32.const ${1 + next(3)}))`, ...g.params.map(p => value(f, p, depth - 2))].join(' ')
    return convert(g.result, t, kind === 6 ? `(call_indirect (type ${type(g)}) ${args} (i32.const ${target}))` : `(call $f${target} ${args})`)
  }
  const bodies = functions.map((f, i) => `(func $f${i} (export "f${i}") (param i32 ${f.params.join(' ')}) (result ${f.result}) (local $n i32) (local $x ${f.result})
   (global.set $fuel (i32.sub (global.get $fuel) (i32.const 1)))
   (if (i32.or (i32.lt_s (local.get 0) (i32.const 1)) (i32.lt_s (global.get $fuel) (i32.const 0))) (then (return (${f.result}.const ${i}))))
   (loop $l (local.set $x (${f.result}.add (local.get $x) ${value(f, f.result, 4)})) (br_if $l (i32.lt_s (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const ${1 + next(3)}))))
   (local.get $x))`)
  const types = [...new Map(functions.map(f => [type(f), `(type ${type(f)} (func (param i32 ${f.params.join(' ')}) (result ${f.result})))`])).values()]
  return {
    text: `(module ${types.join('\n')} (memory (export "memory") 1 1) (global $fuel (mut i32) (i32.const 0)) (table ${functions.length} ${functions.length} funcref)
     (elem (i32.const 0) ${functions.map((_, i) => `$f${i}`).join(' ')}) (func (export "fuel") (param i32) (global.set $fuel (local.get 0))) ${bodies.join('\n')})`,
    call: depth => {
      const i = next(functions.length)
      return { name: `f${i}`, args: [depth, ...functions[i]!.params.map(t => t === 'i64' ? BigInt(next(50)) : next(50))] }
    },
  }
}
