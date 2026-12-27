;; A library that wakes others by itself, not with a call of the C library
(module
  (import "env" "memory" (memory 0))
  (import "env" "__memory_base" (global $at i32))
  (data (global.get $at) "\07\00\00\00")
  (func (export "add") (param $a i32) (param $b i32) (result i32)
    (memory.atomic.notify (global.get $at) (i32.const 1))))
