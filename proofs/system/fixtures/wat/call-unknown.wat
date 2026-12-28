;; Imports a WASI call no host has, and does not make it.
(module
  (import "wasi_snapshot_preview1" "fd_nothing" (func (param i32) (result i32)))
  (memory (export "memory") 1 1)
  (func (export "_start")))
