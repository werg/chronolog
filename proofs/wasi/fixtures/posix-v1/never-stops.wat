;; Computes for longer than a turn, and has two tables, so the runtime may have no form of it that stops
(module
  (memory (export "memory") 1)
  (table 1 funcref) (table 1 funcref)
  (func (export "_start") (local $n i32)
    (local.set $n (i32.const 20000000))
    (loop $on (br_if $on (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))
