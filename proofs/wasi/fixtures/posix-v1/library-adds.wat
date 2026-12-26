;; A library for libraries.wat, whose constructor counts up what it adds
(module
  (import "env" "memory" (memory 0))
  (import "env" "__memory_base" (global $at i32))
  (func (export "__wasm_call_ctors") (i32.store (global.get $at) (i32.add (i32.load (global.get $at)) (i32.const 1))))
  (data (global.get $at) "\07\00\00\00")
  (func (export "add") (param $a i32) (param $b i32) (result i32)
    (i32.add (i32.add (local.get $a) (local.get $b)) (i32.load (global.get $at)))))
