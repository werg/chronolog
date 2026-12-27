;; What a killed process had is free as the call returns: its socket's address and its lock on a file
(module
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $now_pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_open" (func $socket (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_bind" (func $bind (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "fd_lock" (func $lock (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "tmp/lock")
  (data (i32.const 16) "\28\00\00\00\01\00\00\00")
  (func $ok (param $rc i32) (param $code i32) (if (local.get $rc) (then (call $exit (local.get $code)))))
  ;; Binds a new socket to the name `t` and locks the file. Answers what the two calls did
  (func $take (result i32)
    (call $ok (call $socket (i32.const 1) (i32.const 1) (i32.const 64)) (i32.const 1))
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 8) (i32.const 1) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 68)) (i32.const 2))
    (i32.add
      (call $bind (i32.load (i32.const 64)) (i32.const 0) (i32.const 1))
      (i32.mul (i32.const 256) (call $lock (i32.load (i32.const 68)) (i32.const 2)))))
  (func (export "_start")
    (call $ok (call $pipe (i32.const 32)) (i32.const 3))
    (call $ok (call $pipe (i32.const 72)) (i32.const 11))
    (call $ok (call $fork (i32.const 0) (i32.const 48)) (i32.const 4))
    (if (i32.eqz (i32.load (i32.const 48))) (then
      (call $ok (call $take) (i32.const 5))
      (call $ok (call $write (i32.load (i32.const 36)) (i32.const 16) (i32.const 1) (i32.const 52)) (i32.const 6))
      ;; Nobody writes here: it waits until it is killed
      (loop $wait (drop (call $read (i32.load (i32.const 72)) (i32.const 16) (i32.const 1) (i32.const 52))) (br $wait))))
    (call $ok (call $read (i32.load (i32.const 32)) (i32.const 16) (i32.const 1) (i32.const 52)) (i32.const 7))
    ;; ADDRINUSE and AGAIN
    (if (i32.ne (call $take) (i32.const 0x603)) (then (call $exit (i32.const 8))))
    (call $ok (call $kill (i32.load (i32.const 48)) (i32.const 9)) (i32.const 9))
    (call $ok (call $take) (i32.const 10)))
  ;; With 0 for the flags that these calls also take
  (func $pipe (param i32) (result i32) (call $now_pipe (local.get 0) (i32.const 0))))
