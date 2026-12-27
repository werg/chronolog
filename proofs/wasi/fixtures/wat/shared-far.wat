;; A file and new memory, mapped from 4 GiB on, where neither has anything. A guest's own numbers for places in memory end there.
(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_ext" "map_shared" (func $map (param i32 i32 i32 i32 i64) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (memory (export "memory") 2 2)
  (data (i32.const 64) "mnt/f") (data (i32.const 80) "parent") (data (i32.const 96) "child ") (data (i32.const 112) "\n")
  (data (i32.const 65536) "before") (data (i32.const 73728) "before")
  (func $ok (param i32) (if (local.get 0) (then (unreachable))))
  ;; six bytes, each a digit: is there anything?
  (func $show (param $at i32) (local $i i32)
    (loop $next
      (i32.store8 (i32.add (i32.const 120) (local.get $i)) (select (i32.load8_u (i32.add (local.get $at) (local.get $i))) (i32.const 48) (i32.load8_u (i32.add (local.get $at) (local.get $i)))))
      (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 6))))
    (i32.store8 (i32.const 126) (i32.const 10))
    (i32.store (i32.const 8) (i32.const 120)) (i32.store (i32.const 12) (i32.const 7))
    (call $ok (call $fd_write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
  (func (export "_start")
    (call $ok (call $path_open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 5) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 0)))
    ;; The file's six bytes aren't there
    (call $ok (call $map (i32.const 65536) (i32.const 4096) (i32.const 1) (i32.load (i32.const 0)) (i64.const 0x100000000)))
    (call $show (i32.const 65536))
    ;; Nor is its second page
    (call $ok (call $map (i32.const 73728) (i32.const 4096) (i32.const 1) (i32.load (i32.const 0)) (i64.const 0x100001000)))
    (call $show (i32.const 73728))
    ;; What a child writes past the end of new memory reaches nobody
    (call $ok (call $map (i32.const 69632) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0x100000000)))
    (memory.copy (i32.const 69632) (i32.const 80) (i32.const 6))
    (call $ok (call $fork (i32.const 0) (i32.const 40)))
    (if (i32.eqz (i32.load (i32.const 40))) (then
      (memory.copy (i32.const 69632) (i32.const 96) (i32.const 6))
      (call $exit (i32.const 0))))
    (call $ok (call $waitpid (i32.load (i32.const 40)) (i32.const 44) (i32.const 0)))
    (call $show (i32.const 69632))))
