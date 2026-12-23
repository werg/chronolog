;; Hands each line of its input to chronolog_proc.spawn and prints the answers, each on a line: what
;; the call wrote, or the digit of a negative result (2 for -2).
(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "spawn" (func $spawn (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (func $print (param $at i32) (param $n i32)
    (i32.store8 (i32.add (local.get $at) (local.get $n)) (i32.const 10))
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (i32.add (local.get $n) (i32.const 1)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func (export "_start") (local $i i32) (local $from i32) (local $end i32) (local $n i32)
    (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 8192))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (local.set $i (i32.const 1024)) (local.set $from (i32.const 1024))
    (local.set $end (i32.add (i32.const 1024) (i32.load (i32.const 8))))
    (block $done (loop $next
      (br_if $done (i32.ge_u (local.get $i) (local.get $end)))
      (if (i32.eq (i32.load8_u (local.get $i)) (i32.const 10)) (then
        (local.set $n (call $spawn (local.get $from) (i32.sub (local.get $i) (local.get $from)) (i32.const 16384) (i32.const 4096)))
        (if (i32.lt_s (local.get $n) (i32.const 0))
          (then (i32.store8 (i32.const 16384) (i32.sub (i32.const 48) (local.get $n))) (local.set $n (i32.const 1))))
        (call $print (i32.const 16384) (local.get $n))
        (local.set $from (i32.add (local.get $i) (i32.const 1)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $next)))))
