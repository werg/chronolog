;; memory.grow past the declared maximum returns -1 and leaves the size; within it succeeds.
;; Exits with (first grow result + 1) * 16 + second grow result + size in pages.
(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 3)
  (func (export "_start") (local $a i32) (local $b i32)
    (local.set $a (memory.grow (i32.const 5)))
    (local.set $b (memory.grow (i32.const 2)))
    (i32.store (i32.const 196604) (i32.const 7))
    (call $exit (i32.add (i32.add (i32.mul (i32.add (local.get $a) (i32.const 1)) (i32.const 16)) (local.get $b)) (memory.size)))))
