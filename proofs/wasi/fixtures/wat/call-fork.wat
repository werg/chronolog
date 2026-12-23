;; Calls fork, which answers ENOSYS where the run's processes do not fork.
(module
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 1)
  (func (export "_start") (call $exit (call $fork (i32.const 0) (i32.const 16)))))
