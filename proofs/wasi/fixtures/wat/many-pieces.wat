;; Writes 40 pieces of a byte, reads into 20, asks for 1,024 random bytes, and writes a list of 30 whose
;; last piece lies outside the memory: that one costs its list and writes nothing.
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (func $ok (param i32) (if (local.get 0) (then (unreachable))))
  (func (export "_start") (local $i i32)
    (loop $l
      (i32.store8 (i32.add (i32.const 64) (local.get $i)) (i32.add (i32.const 65) (local.get $i)))
      (i32.store (i32.add (i32.const 1024) (i32.mul (local.get $i) (i32.const 8))) (i32.add (i32.const 64) (local.get $i)))
      (i32.store (i32.add (i32.const 1028) (i32.mul (local.get $i) (i32.const 8))) (i32.const 1))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 40))))
    (call $ok (call $write (i32.const 1) (i32.const 1024) (i32.const 40) (i32.const 0)))
    (call $ok (call $read (i32.const 0) (i32.const 1024) (i32.const 20) (i32.const 0)))
    (call $ok (call $write (i32.const 1) (i32.const 1024) (i32.const 20) (i32.const 0)))
    (call $ok (call $random (i32.const 4096) (i32.const 1024)))
    (i32.store (i32.const 1256) (i32.const 65536))
    (if (i32.ne (call $write (i32.const 1) (i32.const 1024) (i32.const 30) (i32.const 0)) (i32.const 21)) (then (unreachable)))))
