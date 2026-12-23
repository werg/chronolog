;; Changes a drive file of 40,000 bytes: sets the size it has, writes a byte, writes another, cuts it.
;; The change that finds the file as it was pays for what stays of it.
(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $size (param i32 i64) (result i32)))
  (import "wasi_snapshot_preview1" "fd_pwrite" (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $stat (param i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 64) "mnt/f") (data (i32.const 32) "\40\00\00\00\01\00\00\00")
  (func $ok (param i32) (if (local.get 0) (then (unreachable))))
  (func (export "_start")
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 5) (i32.const 0) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 0)))
    (call $ok (call $size (i32.load (i32.const 0)) (i64.const 40000)))
    ;; opened anew, it is still the file that was found
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 5) (i32.const 0) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 4)))
    (call $ok (call $pwrite (i32.load (i32.const 4)) (i32.const 32) (i32.const 1) (i64.const 7) (i32.const 8)))
    (call $ok (call $pwrite (i32.load (i32.const 4)) (i32.const 32) (i32.const 1) (i64.const 9) (i32.const 8)))
    (call $ok (call $size (i32.load (i32.const 4)) (i64.const 100)))))
