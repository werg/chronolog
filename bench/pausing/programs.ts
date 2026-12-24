/** The programs that `pass.ts` measures in Node and `browsers.ts` in the browsers. Each exports `run`. */
export const PAGES = 4, OPTIONS = { memoryMaxBytes: PAGES << 16 }, FUEL = 1n << 50n
const loop = (rounds: number, body: string, locals = ''): string => `(func (export "run") (local $i i32) (local $s i32) (local $a i32) ${locals}
  (loop $l ${body} (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${rounds})))) (i32.store (i32.const 0) (local.get $s)))`
const ADDRESS = '(local.set $a (i32.and (i32.mul (local.get $i) (i32.const 68)) (i32.const 262140)))'
const ADD = '(i32.store (local.get $a) (i32.add (i32.load (local.get $a)) (local.get $i)))'
export const PROGRAMS: Record<string, string> = {
  calls: `(module (memory (export "memory") ${PAGES} ${PAGES}) (func $fib (param i32) (result i32) (if (result i32) (i32.lt_s (local.get 0) (i32.const 2)) (then (local.get 0))
    (else (i32.add (call $fib (i32.sub (local.get 0) (i32.const 1))) (call $fib (i32.sub (local.get 0) (i32.const 2))))))) (func (export "run") (i32.store (i32.const 0) (call $fib (i32.const 32)))))`,
  loop: `(module (memory (export "memory") ${PAGES} ${PAGES}) ${loop(60_000_000, '(local.set $s (i32.add (i32.mul (local.get $s) (i32.const 31)) (local.get $i)))')})`,
  memory: `(module (memory (export "memory") ${PAGES} ${PAGES}) ${loop(30_000_000, ADDRESS + ADD)})`,
  indirect: `(module (memory (export "memory") ${PAGES} ${PAGES}) (type $op (func (param i32 i32) (result i32))) (table 2 2 funcref) (elem (i32.const 0) $add $xor)
    (func $add (type $op) (i32.add (local.get 0) (i32.const 3))) (func $xor (type $op) (i32.store (i32.const 64) (local.get 0)) (i32.xor (local.get 0) (i32.const 5)))
    ${loop(30_000_000, `${ADDRESS}${ADD}(local.set $s (call_indirect (type $op) (local.get $s) (i32.const 1) (i32.and (local.get $i) (i32.const 1))))`)})`,
}
