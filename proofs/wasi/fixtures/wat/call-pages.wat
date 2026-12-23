;; Imports a call of chronolog_pages, which a run does not have.
(module
  (import "chronolog_pages" "size" (func (param i32) (result i32)))
  (memory (export "memory") 1 1)
  (func (export "_start")))
