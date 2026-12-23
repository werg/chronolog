;; Imports calls the guest does not carry out, makes none, and starts with a number.
(module
  (import "wasi_ext" "fd_stat" (func (param i32 i32) (result i32)))
  (import "wasi_ext" "path_stat" (func (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func (param i32 i32) (result i32)))
  (import "wasi_ext" "path_chmod" (func (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "fd_chmod" (func (param i32 i32) (result i32)))
  (import "chronolog_proc" "cas_get" (func (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 1)
  (func (export "_start") (param $n i32) (call $exit (i32.add (local.get $n) (i32.const 5)))))
