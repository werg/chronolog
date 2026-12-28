;; Its _start takes two integers and returns three values: it stops at unreachable unless both are 0,
;; and what it returns is nobody's.
(module
  (memory (export "memory") 1 1)
  (func (export "_start") (param $a i32) (param $b i32) (result i32 i64 f64)
    (if (i32.or (local.get $a) (local.get $b)) (then (unreachable)))
    (i32.const 9) (i64.const 8) (f64.const nan)))
