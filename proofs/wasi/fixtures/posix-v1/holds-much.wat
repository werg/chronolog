;; Writes a byte at the end of a page 17,000 times. The runtime has one page of it. A proof takes each for a new one, more
;; than 1 GiB together, from where on the runtime would count what a run holds
(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_pwrite" (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "tmp/f")
  (data (i32.const 16) "\00\00\00\00\01\00\00\00")
  (func (export "_start") (local $i i32)
    (if (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 5) (i32.const 1) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 32))
      (then (call $exit (i32.const 1))))
    (loop $again
      (if (call $pwrite (i32.load (i32.const 32)) (i32.const 16) (i32.const 1) (i64.const 65535) (i32.const 36)) (then (call $exit (i32.const 2))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $again (i32.lt_u (local.get $i) (i32.const 17000))))))
