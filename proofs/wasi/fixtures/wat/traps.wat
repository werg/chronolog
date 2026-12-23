;; Crashes in the way its number of arguments says (one for the first, and so on); with more it exits with 1.
(module
  (type $none (func))
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 1)
  (data $d "x")
  (table $t 3 3 funcref)
  (elem (table $t) (i32.const 0) func $other)
  (elem (table $t) (i32.const 2) func $number)
  (func $other)
  (func $number (param i32) (result i32) (local.get 0))
  (func $is (param $n i32) (result i32) (i32.eq (i32.load (i32.const 0)) (local.get $n)))
  (func (export "_start")
    (drop (call $sizes (i32.const 0) (i32.const 4)))
    (if (call $is (i32.const 1)) (then (drop (i32.div_s (i32.const 0x80000000) (i32.const -1))))) ;; div-overflow
    (if (call $is (i32.const 2)) (then (drop (i32.rem_u (i32.const 1) (i32.const 0))))) ;; rem-zero
    (if (call $is (i32.const 3)) (then (drop (i64.div_s (i64.const 1) (i64.const 0))))) ;; div64-zero
    (if (call $is (i32.const 4)) (then (drop (i64.div_s (i64.const 0x8000000000000000) (i64.const -1))))) ;; div64-overflow
    (if (call $is (i32.const 5)) (then (drop (i32.trunc_f64_s (f64.const nan))))) ;; trunc-nan
    (if (call $is (i32.const 6)) (then (drop (i64.trunc_f32_u (f32.const 18446744073709551616))))) ;; trunc-large
    (if (call $is (i32.const 7)) (then (drop (i32.trunc_f64_u (f64.const -1))))) ;; trunc-negative
    (if (call $is (i32.const 8)) (then (drop (i32.load (i32.const 65533))))) ;; load-end
    (if (call $is (i32.const 9)) (then (drop (i32.load8_u offset=4294967295 (i32.const 1))))) ;; load-offset
    (if (call $is (i32.const 10)) (then (i64.store (i32.const 65529) (i64.const 1)))) ;; store-end
    (if (call $is (i32.const 11)) (then (call_indirect (type $none) (i32.const 1)))) ;; call-null
    (if (call $is (i32.const 12)) (then (call_indirect (type $none) (i32.const 3)))) ;; call-outside
    (if (call $is (i32.const 13)) (then (call_indirect (type $none) (i32.const 2)))) ;; call-type
    (if (call $is (i32.const 14)) (then (unreachable))) ;; unreachable
    (if (call $is (i32.const 15)) (then (memory.fill (i32.const 65535) (i32.const 1) (i32.const 2)))) ;; fill-end
    (if (call $is (i32.const 16)) (then (memory.copy (i32.const 0) (i32.const 65535) (i32.const 2)))) ;; copy-end
    (if (call $is (i32.const 17)) (then (data.drop $d) (memory.init $d (i32.const 0) (i32.const 0) (i32.const 1)))) ;; init-dropped
    (if (call $is (i32.const 18)) (then (drop (table.get $t (i32.const 3))))) ;; table-get
    (call $exit (i32.const 1))))
