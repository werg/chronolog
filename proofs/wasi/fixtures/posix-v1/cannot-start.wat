;; Who starts a program without `_start` hears NOEXEC, pays nothing for it, and goes on
(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "/pkg/nostart")
  (func (export "_start")
    (if (i32.ne (call $spawn (i32.const 0) (i32.const 12) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 64)) (i32.const 45))
      (then (call $exit (i32.const 1))))))
