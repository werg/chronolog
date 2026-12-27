;; Throws for catches.wat, and catches what that throws: once with the older instructions, once with the newer ones
(module
  (import "env" "__cpp_exception" (tag $shared (param i32)))
  (import "env" "limit" (func $limit (param i32) (result i32)))
  (func (export "throws") (param $n i32) (result i32) (throw $shared (local.get $n)))
  ;; Two more than it catches
  (func (export "catches") (param $n i32) (result i32)
    (try (result i32)
      (do (call $limit (local.get $n)))
      (catch $shared (i32.add (pop i32) (i32.const 2)))))
  ;; Throws again what it has caught, by its reference
  (func (export "again") (param $n i32) (result i32)
    (local $caught exnref)
    (block $here (result i32 exnref)
      (return (try_table (result i32) (catch_ref $shared $here) (call $limit (local.get $n)))))
    (local.set $caught)
    (drop)
    (throw_ref (local.get $caught))))
