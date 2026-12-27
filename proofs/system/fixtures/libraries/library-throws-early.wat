;; A library whose constructor throws. Nobody catches it, since the host has called it
(module
  (import "env" "limit" (func $limit (param i32) (result i32)))
  (func (export "__wasm_call_ctors") (drop (call $limit (i32.const 90)))))
