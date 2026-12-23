;; Its memory has no pages: a call that writes there answers FAULT (21), and the memory grows by the one page it may.
;; Exits with the answer + 32 * (what growing by two and by one answered, + 1) + the byte read at the end of the page.
(module
  (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 0 1)
  (func (export "_start") (local $n i32)
    (local.set $n (call $random (i32.const 0) (i32.const 1)))
    (local.set $n (i32.add (local.get $n) (i32.mul (i32.const 32) (i32.add (i32.const 1) (memory.grow (i32.const 2))))))
    (local.set $n (i32.add (local.get $n) (i32.mul (i32.const 32) (i32.add (i32.const 1) (memory.grow (i32.const 1))))))
    (call $exit (i32.add (local.get $n) (i32.load8_u (i32.const 65535))))))
