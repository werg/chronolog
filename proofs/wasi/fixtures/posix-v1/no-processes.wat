;; matches ENOSYS for path_chmod and proc_kill when posix-processes-v1 is not enabled
(module
  (import "wasi_ext" "path_chmod" (func $path_chmod (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_kill" (func $proc_kill (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 100) "tmp/x")
  (func (export "_start")
    (if (i32.ne (call $path_chmod (i32.const 3) (i32.const 100) (i32.const 5) (i32.const 420)) (i32.const 52))
      (then (call $exit (i32.const 1))))
    (if (i32.ne (call $proc_kill (i32.const 1) (i32.const 0)) (i32.const 52))
      (then (call $exit (i32.const 2))))
  )
)
