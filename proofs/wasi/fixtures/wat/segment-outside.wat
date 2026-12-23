;; Its data ends one byte past its memory: it crashes as it starts.
(module
  (memory (export "memory") 1 1)
  (data (i32.const 65533) "past")
  (func (export "_start")))
