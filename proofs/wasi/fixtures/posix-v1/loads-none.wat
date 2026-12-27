;; A program that could load libraries and loads none, like Python at its start: it asks how many parameters the functions in its table have. Of its own ones the linker says nothing (255).
;; Prints how many there are from the third on, what it was told of two of them and the byte after those, and how many there are where there is no room for the answer.
(module
  (import "env" "dl_param_counts" (func $counts (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (table (export "__indirect_function_table") 7 funcref)
  (elem (i32.const 3) $say)
  ;; Three digits and a space
  (func $say (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 100))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $n) (i32.const 10)) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 515) (i32.const 32))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 4))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func (export "_start")
    (call $say (call $counts (i32.const 2) (i32.const 2) (i32.const 100)))
    (call $say (i32.load8_u (i32.const 100))) (call $say (i32.load8_u (i32.const 101))) (call $say (i32.load8_u (i32.const 102)))
    (call $say (call $counts (i32.const 0) (i32.const -1) (i32.const 65530)))
    (call $say (call $counts (i32.const 0) (i32.const -1) (i32.const 65529)))
    (call $say (call $counts (i32.const 9) (i32.const 1) (i32.const 0)))))
