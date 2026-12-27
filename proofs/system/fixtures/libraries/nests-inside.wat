;; Calls nest in its `aligned_alloc`, which the host calls for the text of `dlerror`: just as deep as there is room for, and one deeper with an argument
(module
  (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
  (import "env" "dlerror" (func $dlerror (result i32)))
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $args (param i32 i32) (result i32)))
  (memory (export "memory") 1 4)
  (table (export "__indirect_function_table") 1 funcref)
  (data (i32.const 64) "/none.so\00")
  (func $nest (param $more i32) (if (local.get $more) (then (call $nest (i32.sub (local.get $more) (i32.const 1))))))
  ;; 504: itself, 502 that call another, and the last
  (func (export "aligned_alloc") (param i32 i32) (result i32)
    (call $nest (i32.add (i32.const 501) (i32.load (i32.const 32))))
    (i32.const 4096))
  (func (export "_start")
    (drop (call $args (i32.const 32) (i32.const 36)))
    (drop (call $dlopen (i32.const 64) (i32.const 2)))
    (drop (call $dlerror))))
