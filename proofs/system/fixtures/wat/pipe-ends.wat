;; What a poll hears of a pipe's end when it asks for what the other end is for: nothing, until nobody has that end any
;; more. It exits with 0, or with the number of the first check that fails.
(module
  (import "wasi_ext" "pipe" (func $now_pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll_oneoff (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  (memory (export "memory") 1)
  (func $check (param $number i32) (param $holds i32)
    (if (i32.eqz (local.get $holds)) (then (call $proc_exit (local.get $number)))))
  ;; Asks of `$fd` for reading (1) or writing (2), for a millisecond or without a limit: the type of what it hears first, and
  ;; its error in the bits from 8
  (func $asks (param $fd i32) (param $type i32) (param $subscriptions i32) (result i32)
    (memory.fill (i32.const 64) (i32.const 0) (i32.const 96))
    (i32.store8 (i32.const 72) (local.get $type))
    (i32.store (i32.const 80) (local.get $fd))
    (i32.store (i32.const 128) (i32.const 1))
    (i64.store (i32.const 136) (i64.const 1000000))
    (drop (call $poll_oneoff (i32.const 64) (i32.const 256) (local.get $subscriptions) (i32.const 192)))
    (i32.or (i32.load8_u (i32.const 266)) (i32.shl (i32.load16_u (i32.const 264)) (i32.const 8))))
  (func (export "_start") (local $r i32) (local $w i32)
    (drop (call $pipe (i32.const 0)))
    (local.set $r (i32.load (i32.const 0)))
    (local.set $w (i32.load (i32.const 4)))
    ;; Both are there: the time runs out
    (call $check (i32.const 1) (i32.eqz (call $asks (local.get $w) (i32.const 1) (i32.const 2))))
    (call $check (i32.const 2) (i32.eqz (call $asks (local.get $r) (i32.const 2) (i32.const 2))))
    ;; A child has the only end for reading, for a while
    (drop (call $fork (i32.const 0) (i32.const 8)))
    (if (i32.eqz (i32.load (i32.const 8))) (then
      (drop (call $close (local.get $w)))
      (drop (call $asks (local.get $r) (i32.const 2) (i32.const 2)))
      (call $proc_exit (i32.const 0))))
    (drop (call $close (local.get $r)))
    ;; EPIPE, 64, of the type that was asked for
    (call $check (i32.const 3) (i32.eq (call $asks (local.get $w) (i32.const 1) (i32.const 1)) (i32.const 0x4001)))
    (drop (call $pipe (i32.const 0)))
    (drop (call $close (i32.load (i32.const 4))))
    (call $check (i32.const 4) (i32.eq (call $asks (i32.load (i32.const 0)) (i32.const 2) (i32.const 1)) (i32.const 0x4002))))
  ;; With 0 for the flags that these calls also take
  (func $pipe (param i32) (result i32) (call $now_pipe (local.get 0) (i32.const 0))))
