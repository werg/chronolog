;; Exports a number called _start, which is no function to start.
(module
  (memory (export "memory") 1 1)
  (global (export "_start") i32 (i32.const 1)))
