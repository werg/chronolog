;; `own-pipe.wat` in the form that stops: it has a call to start another, which it never makes.
(module
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $args (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_fdstat_set_flags" (func $flags (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_pair" (func $pair (param i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func (param i32 i32) (result i32)))
  (memory (export "memory") 3 3)
  (func $ok (param i32) (if (local.get 0) (then (unreachable))))
  ;; a call's errno and how much it moved, in nine digits
  (func $say (param $rc i32) (local $n i32) (local $at i32)
    (local.set $n (i32.add (i32.mul (local.get $rc) (i32.const 10000000)) (i32.load (i32.const 16))))
    (local.set $at (i32.const 40))
    (loop $next
      (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (local.set $n (i32.div_u (local.get $n) (i32.const 10)))
      (br_if $next (i32.ge_u (local.tee $at (i32.sub (local.get $at) (i32.const 1))) (i32.const 32))))
    (i32.store8 (i32.const 41) (i32.const 10))
    (i32.store (i32.const 8) (i32.const 32)) (i32.store (i32.const 12) (i32.const 10))
    (call $ok (call $fd_write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 20)))
    (i32.store (i32.const 16) (i32.const 0)))
  (func $some (param $length i32)
    (i32.store (i32.const 8) (i32.const 0x10000)) (i32.store (i32.const 12) (local.get $length)))
  (func (export "_start") (local $a i32) (local $b i32) (local $i i32)
    (call $ok (call $pair (i32.const 1) (i32.const 24)))
    (local.set $a (i32.load (i32.const 24))) (local.set $b (i32.load (i32.const 28)))
    ;; Without waiting: what fits, and then nothing (EAGAIN)
    (call $ok (call $flags (local.get $a) (i32.const 4)))
    (call $some (i32.const 70000)) (call $say (call $fd_write (local.get $a) (i32.const 8) (i32.const 1) (i32.const 16)))
    (call $some (i32.const 1)) (call $say (call $fd_write (local.get $a) (i32.const 8) (i32.const 1) (i32.const 16)))
    (call $some (i32.const 70000)) (call $say (call $fd_read (local.get $b) (i32.const 8) (i32.const 1) (i32.const 16)))
    ;; Waiting, in turns with who reads: more than a pipe holds goes through it
    (call $ok (call $flags (local.get $a) (i32.const 0)))
    (loop $next
      (call $some (i32.const 65536)) (call $say (call $fd_write (local.get $a) (i32.const 8) (i32.const 1) (i32.const 16)))
      (call $some (i32.const 70000)) (call $say (call $fd_read (local.get $b) (i32.const 8) (i32.const 1) (i32.const 16)))
      (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 3))))
    ;; With an argument it waits for room that nobody makes
    (call $ok (call $args (i32.const 0) (i32.const 4)))
    (if (i32.gt_u (i32.load (i32.const 0)) (i32.const 1)) (then
      (call $some (i32.const 65537)) (call $say (call $fd_write (local.get $a) (i32.const 8) (i32.const 1) (i32.const 16)))))))
