;; Creates an empty file in the drive for each byte of its input: /mnt/00, /mnt/01 and on.
(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 64) "mnt/00")
  (func $ok (param i32) (if (local.get 0) (then (unreachable))))
  (func (export "_start") (local $i i32)
    (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 1024))
    (call $ok (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (block $done (loop $next
      (br_if $done (i32.ge_u (local.get $i) (i32.load (i32.const 8))))
      (i32.store8 (i32.const 68) (i32.add (i32.const 48) (i32.div_u (local.get $i) (i32.const 10))))
      (i32.store8 (i32.const 69) (i32.add (i32.const 48) (i32.rem_u (local.get $i) (i32.const 10))))
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 32)))
      (call $ok (call $close (i32.load (i32.const 32))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $next)))))
