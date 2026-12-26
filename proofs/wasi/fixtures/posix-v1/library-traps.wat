;; A library whose constructor traps
(module
  (import "env" "memory" (memory 0))
  (import "env" "__memory_base" (global $at i32))
  (func (export "__wasm_call_ctors") (unreachable))
  (data (global.get $at) "\07\00\00\00")
  (func (export "add") (param $a i32) (param $b i32) (result i32)
    (i32.add (i32.add (local.get $a) (local.get $b)) (i32.load (global.get $at)))))
