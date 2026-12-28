;; Writes a file of its package out, a few bytes at a time and with waits that last some slices: the file stays open between them.
(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 16) "pkg/data/note")
  (global $sum (mut i64) (i64.const 1))
  (func $wait (local $i i32)
    (local.set $i (i32.const 1000))
    (loop $l
      (global.set $sum (i64.mul (global.get $sum) (i64.const 31)))
      (br_if $l (local.tee $i (i32.sub (local.get $i) (i32.const 1))))))
  (func (export "_start") (local $fd i32) (local $n i32)
    (if (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 13) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)) (then (call $exit (i32.const 9))))
    (local.set $fd (i32.load (i32.const 0)))
    (loop $l
      (i32.store (i32.const 4) (i32.const 64)) (i32.store (i32.const 8) (i32.const 8))
      (if (call $read (local.get $fd) (i32.const 4) (i32.const 1) (i32.const 12)) (then (call $exit (i32.const 8))))
      (if (local.tee $n (i32.load (i32.const 12))) (then
        (i32.store (i32.const 8) (local.get $n))
        (if (call $write (i32.const 1) (i32.const 4) (i32.const 1) (i32.const 12)) (then (call $exit (i32.const 7))))
        (call $wait)
        (br $l))))
    (call $exit (i32.const 0)))
  ;; As every C program with signals exports it: the runtime calls it where one is queued, and without processes none ever is
  (func (export "raise") (param i32) (result i32)
    (i32.const 0)))
