;; Asks a topic with room for the answer that ends outside of memory. The call fails, and the answer is kept: it exits with its length,
;; plus 100 if the call said that it failed.
(module
  (import "chronolog_proc" "log_query" (func $ask (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "last_out_len" (func $length (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 0) "tasks")
  (func (export "_start") (local $told i32)
    (local.set $told (call $ask (i32.const 0) (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 65532) (i32.const 64)))
    (call $exit (i32.add (call $length) (i32.mul (i32.const 100) (i32.lt_s (local.get $told) (i32.const 0)))))))
