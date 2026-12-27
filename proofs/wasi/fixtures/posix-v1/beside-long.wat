;; Starts a program and does not wait for it
(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 16) "/pkg/never-stopsx\00")
  (func (export "_start")
    (if (call $spawn (i32.const 16) (i32.const 16) (i32.const 32) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 1))))
    (loop $wait
      (drop (call $yield))
      (br_if $wait (call $waitpid (i32.const -1) (i32.const 208) (i32.const 1))))))
