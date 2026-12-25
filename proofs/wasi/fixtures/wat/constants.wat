;; Constant expressions with sums and products (the extended-const proposal): in globals of both integer types and
;; in the places of a data and an element segment. It prints "sums" and exits with
;; 42 when every one is as it should be.
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  (memory (export "memory") 1)
  (table 8 funcref)
  (global $forty i32 (i32.sub (i32.mul (i32.const 6) (i32.const 8)) (i32.add (i32.const 5) (i32.const 3))))
  (global $wide i64 (i64.add (i64.mul (i64.const 4294967296) (i64.const 4294967296)) (i64.sub (i64.const 3) (i64.const 5))))
  (global $round i32 (i32.add (i32.const 2147483647) (i32.const 1)))
  (elem (i32.sub (i32.const 10) (i32.const 3)) $two)
  (data (i32.add (i32.const 16) (i32.mul (i32.const 2) (i32.const 8))) "sums\n")
  (func $two (result i32) (i32.const 2))
  (func (export "_start")
    (if (i64.ne (global.get $wide) (i64.const -2)) (then (unreachable)))
    (if (i32.ne (global.get $round) (i32.const -2147483648)) (then (unreachable)))
    (i32.store (i32.const 0) (i32.const 32))
    (i32.store (i32.const 4) (i32.const 5))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $proc_exit (i32.add (global.get $forty) (call_indirect (result i32) (i32.const 7))))))
