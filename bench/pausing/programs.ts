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
  // Parts A+B: scalar vs 128-bit SIMD f32 dot product (4,096 floats x 2,000 rounds = 8.19M f32 FMAs)
  dotScalar: `(module (memory (export "memory") ${PAGES} ${PAGES})
    (func (export "run") (local $i i32) (local $r i32) (local $acc f32) (local $total f32)
      (loop $init
        (f32.store (i32.add (i32.const 4096) (i32.shl (local.get $i) (i32.const 2))) (f32.convert_i32_u (i32.and (local.get $i) (i32.const 15))))
        (f32.store (i32.add (i32.const 20480) (i32.shl (local.get $i) (i32.const 2))) (f32.const 0.25))
        (br_if $init (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 4096))))
      (loop $outer
        (local.set $i (i32.const 0))
        (local.set $acc (f32.const 0))
        (loop $inner
          (local.set $acc (f32.add (local.get $acc)
            (f32.mul
              (f32.load (i32.add (i32.const 4096) (local.get $i)))
              (f32.load (i32.add (i32.const 20480) (local.get $i))))))
          (br_if $inner (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 4))) (i32.const 16384))))
        (local.set $total (f32.add (local.get $total) (local.get $acc)))
        (br_if $outer (i32.lt_u (local.tee $r (i32.add (local.get $r) (i32.const 1))) (i32.const 2000))))
      (i32.store (i32.const 0) (i32.trunc_sat_f32_u (local.get $total)))))`,
  dotSimd: `(module (memory (export "memory") ${PAGES} ${PAGES})
    (func (export "run") (local $i i32) (local $r i32) (local $acc v128) (local $total f32)
      (loop $init
        (f32.store (i32.add (i32.const 4096) (i32.shl (local.get $i) (i32.const 2))) (f32.convert_i32_u (i32.and (local.get $i) (i32.const 15))))
        (f32.store (i32.add (i32.const 20480) (i32.shl (local.get $i) (i32.const 2))) (f32.const 0.25))
        (br_if $init (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 4096))))
      (loop $outer
        (local.set $i (i32.const 0))
        (local.set $acc (v128.const f32x4 0 0 0 0))
        (loop $inner
          (local.set $acc (f32x4.add (local.get $acc)
            (f32x4.mul
              (v128.load (i32.add (i32.const 4096) (local.get $i)))
              (v128.load (i32.add (i32.const 20480) (local.get $i))))))
          (br_if $inner (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 16))) (i32.const 16384))))
        (local.set $total (f32.add (local.get $total)
          (f32.add
            (f32.add (f32x4.extract_lane 0 (local.get $acc)) (f32x4.extract_lane 1 (local.get $acc)))
            (f32.add (f32x4.extract_lane 2 (local.get $acc)) (f32x4.extract_lane 3 (local.get $acc))))))
        (br_if $outer (i32.lt_u (local.tee $r (i32.add (local.get $r) (i32.const 1))) (i32.const 2000))))
      (i32.store (i32.const 0) (i32.trunc_sat_f32_u (local.get $total)))))`,
  // Parts A+B: scalar vs 128-bit SIMD newline byte scan (64 KiB x 400 rounds = 26.2M bytes)
  scanScalar: `(module (memory (export "memory") ${PAGES} ${PAGES})
    (func (export "run") (local $i i32) (local $r i32) (local $count i32)
      (loop $init
        (i32.store8 (i32.add (i32.const 4096) (local.get $i))
          (select (i32.const 10) (i32.const 65) (i32.eqz (i32.and (local.get $i) (i32.const 31)))))
        (br_if $init (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 65536))))
      (loop $outer
        (local.set $i (i32.const 0))
        (loop $inner
          (local.set $count (i32.add (local.get $count)
            (i32.eq (i32.load8_u (i32.add (i32.const 4096) (local.get $i))) (i32.const 10))))
          (br_if $inner (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 65536))))
        (br_if $outer (i32.lt_u (local.tee $r (i32.add (local.get $r) (i32.const 1))) (i32.const 400))))
      (i32.store (i32.const 0) (local.get $count))))`,
  scanSimd: `(module (memory (export "memory") ${PAGES} ${PAGES})
    (func (export "run") (local $i i32) (local $r i32) (local $count i32) (local $nl v128)
      (local.set $nl (i8x16.splat (i32.const 10)))
      (loop $init
        (i32.store8 (i32.add (i32.const 4096) (local.get $i))
          (select (i32.const 10) (i32.const 65) (i32.eqz (i32.and (local.get $i) (i32.const 31)))))
        (br_if $init (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 65536))))
      (loop $outer
        (local.set $i (i32.const 0))
        (loop $inner
          (local.set $count (i32.add (local.get $count)
            (i32.popcnt (i8x16.bitmask (i8x16.eq (v128.load (i32.add (i32.const 4096) (local.get $i))) (local.get $nl))))))
          (br_if $inner (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 16))) (i32.const 65536))))
        (br_if $outer (i32.lt_u (local.tee $r (i32.add (local.get $r) (i32.const 1))) (i32.const 400))))
      (i32.store (i32.const 0) (local.get $count))))`,
}
