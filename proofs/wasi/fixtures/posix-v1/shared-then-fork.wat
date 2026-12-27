;; A child has what its parent saw in shared memory, also what another child had written there before
(module
  (import "wasi_ext" "map_shared" (func $map_shared (param i32 i32 i32 i32 i64) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 4)
  ;; What a child of its own answers, which counts one on in the shared memory
  (func $child (result i32)
    (if (call $fork (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 100))))
    (if (i32.eqz (i32.load (i32.const 200))) (then
      (i32.store (i32.const 65536) (i32.add (i32.load (i32.const 65536)) (i32.const 1)))
      (call $exit (i32.load (i32.const 65536)))))
    (if (call $waitpid (i32.load (i32.const 200)) (i32.const 208) (i32.const 0)) (then (call $exit (i32.const 101))))
    (i32.shr_u (i32.load (i32.const 208)) (i32.const 8)))
  (func (export "_start")
    (local $sum i32)
    (if (call $map_shared (i32.const 65536) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0)) (then (call $exit (i32.const 102))))
    ;; 1, 2, 3 and 3
    (local.set $sum (call $child))
    (local.set $sum (i32.add (i32.mul (local.get $sum) (i32.const 4)) (call $child)))
    (local.set $sum (i32.add (i32.mul (local.get $sum) (i32.const 4)) (call $child)))
    (call $exit (i32.add (i32.mul (local.get $sum) (i32.const 4)) (i32.load (i32.const 65536))))))
