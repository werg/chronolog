;; A program whose `aligned_alloc` throws. Nobody catches it, since the host has called it for the library `/mnt/throws.so`
(module
  (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
  (tag $shared (export "__cpp_exception") (param i32))
  (memory (export "memory") 1 4)
  (table (export "__indirect_function_table") 1 funcref)
  (data (i32.const 64) "/mnt/throws.so\00")
  (func (export "aligned_alloc") (param i32 i32) (result i32) (throw $shared (local.get 1)))
  (func (export "limit") (param i32) (result i32) (local.get 0))
  (func (export "_start") (drop (call $dlopen (i32.const 64) (i32.const 2)))))
