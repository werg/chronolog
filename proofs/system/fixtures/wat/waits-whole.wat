;; Waits for itself, but cannot stop: it uses a segment while it runs, which the pausing pass refuses.
(module
  (import "wasi_ext" "pipe" (func $now_pipe (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data $later "\40\00\00\00\01\00\00\00")
  (func (export "_start")
    (memory.init $later (i32.const 0) (i32.const 0) (i32.const 8))
    (drop (call $pipe (i32.const 16)))
    (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8))))
  ;; With 0 for the flags that these calls also take
  (func $pipe (param i32) (result i32) (call $now_pipe (local.get 0) (i32.const 0))))
