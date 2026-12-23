;; Imports a call with another type than its host's, and does not make it.
(module
  (import "wasi_snapshot_preview1" "fd_close" (func (param i64) (result i32)))
  (memory (export "memory") 1 1)
  (func (export "_start")))
