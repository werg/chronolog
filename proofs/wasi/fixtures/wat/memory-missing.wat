;; Passes a call an address, but exports no memory for it.
(module
  (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory 1 1)
  (func (export "_start") (call $exit (call $random (i32.const 0) (i32.const 8)))))
