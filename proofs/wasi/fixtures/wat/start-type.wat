;; Its _start takes an i64, which a host has no value for.
(module
  (memory (export "memory") 1 1)
  (func (export "_start") (param i64)))
