;; Descriptor 3 is the root directory, by which a libc reaches every path, and a program does not know that. It closes the
;; number, puts a file there or starts another with it: paths are found all the same. A directory of its own is what it is.
(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_prestat_get" (func $prestat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_prestat_dir_name" (func $name (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_ext" "dup2" (func $now_dup2 (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 64) "mnt/f") (data (i32.const 72) "mnt/d") (data (i32.const 80) "f")
  (func $ok (param i32) (if (local.get 0) (then (unreachable))))
  (func $write (param $at i32) (param $length i32)
    (i32.store (i32.const 8) (local.get $at))
    (i32.store (i32.const 12) (local.get $length))
    (call $ok (call $fd_write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
  ;; a number of up to two digits
  (func $say (param $n i32)
    (i32.store8 (i32.const 32) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 33) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 34) (i32.const 10))
    (call $write (i32.const 32) (i32.const 3)))
  ;; what is at a path from descriptor 3, and whether that is the root to a libc
  (func $look (param $at i32) (param $length i32) (local $rc i32)
    (local.set $rc (call $path_open (i32.const 3) (i32.const 0) (local.get $at) (local.get $length) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 0)))
    (call $say (local.get $rc))
    (if (i32.eqz (local.get $rc)) (then
      (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.const 1024))
      (call $ok (call $fd_read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
      (call $write (i32.const 1024) (i32.load (i32.const 16)))
      ;; not the number itself, where it came to lie
      (if (i32.ne (i32.load (i32.const 0)) (i32.const 3)) (then (call $ok (call $close (i32.load (i32.const 0))))))))
    (local.set $rc (call $prestat (i32.const 3) (i32.const 48)))
    (call $say (local.get $rc))
    (if (i32.eqz (local.get $rc)) (then
      (call $ok (call $name (i32.const 3) (i32.const 56) (i32.load (i32.const 52))))
      (i32.store8 (i32.const 57) (i32.const 10))
      (call $write (i32.const 56) (i32.const 2)))))
  (func (export "_start")
    (call $look (i32.const 64) (i32.const 5))
    ;; Closed, once: then the number is nobody's, and the next file lies there
    (call $ok (call $close (i32.const 3)))
    (call $say (call $close (i32.const 3)))
    (call $look (i32.const 64) (i32.const 5))
    (call $look (i32.const 64) (i32.const 5))
    ;; Standard output there, for a child too
    (call $ok (call $dup2 (i32.const 1) (i32.const 3)))
    (call $ok (call $fork (i32.const 0) (i32.const 40)))
    (call $look (i32.const 64) (i32.const 5))
    (if (i32.eqz (i32.load (i32.const 40))) (then (call $exit (i32.const 0))))
    (call $ok (call $waitpid (i32.load (i32.const 40)) (i32.const 44) (i32.const 0)))
    ;; A directory of the program's: a path begins there, and it is no root
    (call $ok (call $path_open (i32.const 3) (i32.const 0) (i32.const 72) (i32.const 5) (i32.const 2) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 0)))
    (call $ok (call $dup2 (i32.load (i32.const 0)) (i32.const 3)))
    (call $look (i32.const 80) (i32.const 1))
    ;; Any other number that is not open has none
    (call $say (call $path_open (i32.const 9) (i32.const 0) (i32.const 64) (i32.const 5) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 0)))
    (call $say (call $prestat (i32.const 9) (i32.const 48))))
  ;; With 0 for the flags that these calls also take
  (func $dup2 (param i32 i32) (result i32) (call $now_dup2 (local.get 0) (local.get 1) (i32.const 0))))
