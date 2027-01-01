;; `dup2` with the flag 2: only onto a number that no descriptor has. Each call's errno, and last whether the copy closes with another program.
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_ext" "dup2" (func $dup2 (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "fd_flags" (func $flags (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (func $num (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func (export "_start")
    (call $num (call $dup2 (i32.const 1) (i32.const 9) (i32.const 2)))
    ;; Taken, by another and by itself
    (call $num (call $dup2 (i32.const 0) (i32.const 9) (i32.const 2)))
    (call $num (call $dup2 (i32.const 9) (i32.const 9) (i32.const 2)))
    ;; None to copy, no such number, a flag that there is not
    (call $num (call $dup2 (i32.const 77) (i32.const 9) (i32.const 2)))
    (call $num (call $dup2 (i32.const 1) (i32.const 1024) (i32.const 2)))
    (call $num (call $dup2 (i32.const 1) (i32.const 10) (i32.const 4)))
    ;; The root directory's number stays its own when it is closed
    (call $num (call $close (i32.const 3)))
    (call $num (call $dup2 (i32.const 1) (i32.const 3) (i32.const 2)))
    ;; Free again, and with both flags
    (call $num (call $close (i32.const 9)))
    (call $num (call $dup2 (i32.const 1) (i32.const 9) (i32.const 0x80002)))
    (call $num (call $flags (i32.const 9) (i32.const -1) (i32.const 32)))
    (call $num (i32.load (i32.const 32)))))
