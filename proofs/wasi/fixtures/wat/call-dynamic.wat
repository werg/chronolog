;; Imports dlopen: a program that may open libraries.
(module
  (import "env" "dlopen" (func (param i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (table (export "__indirect_function_table") 1 funcref)
  (global (export "__stack_pointer") (mut i32) (i32.const 1024))
  (func (export "_start")))
