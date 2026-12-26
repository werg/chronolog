;; A job inside a call, which a run with POSIX processes may start and nobody proves
(module
  (import "chronolog_proc" "spawn" (func $spawn (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{\"package\":\"none\"}")
  (func (export "_start") (drop (call $spawn (i32.const 0) (i32.const 18) (i32.const 1024) (i32.const 1024)))))
