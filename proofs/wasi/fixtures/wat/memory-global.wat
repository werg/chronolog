;; Exports a number called memory, not its memory, and exits with 6 without using it.
(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory 1 1)
  (global (export "memory") i32 (i32.const 5))
  (func (export "_start") (call $exit (i32.const 6))))
