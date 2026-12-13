;; Calls a runtime import outside the stdio/v1 profile: not provable.
(module
  (import "chronolog_proc" "cas_get" (func $g (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start") (drop (call $g (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))))
