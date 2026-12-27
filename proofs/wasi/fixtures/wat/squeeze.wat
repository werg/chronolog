;; Imports and calls `chronolog_proc.deflate_raw`, which no proof system takes.
(module
  (import "chronolog_proc" "deflate_raw" (func $deflate (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start") (drop (call $deflate (i32.const 0) (i32.const 8) (i32.const 64) (i32.const 64)))))
