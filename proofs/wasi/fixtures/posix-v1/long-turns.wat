;; Who computes for longer than a turn makes way where the runtime can stop it, and no sooner. Two children count rounds in
;; memory that all three share, one in a loop and one in calls of itself, and the first process says how far they are whenever it is asked.
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
  (import "wasi_ext" "map_shared" (func $map_shared (param i32 i32 i32 i32 i64) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 4)
  (func $say (param $n i32) (param $end i32)
    (local $at i32)
    (local.set $at (i32.const 128))
    (i32.store8 (i32.const 128) (local.get $end))
    (loop $more
      (local.set $at (i32.sub (local.get $at) (i32.const 1)))
      (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (local.set $n (i32.div_u (local.get $n) (i32.const 10)))
      (br_if $more (local.get $n)))
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (i32.sub (i32.const 129) (local.get $at)))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $count (param $at i32) (param $rounds i32)
    (loop $round
      (i32.store (local.get $at) (i32.add (i32.load (local.get $at)) (i32.const 1)))
      (br_if $round (local.tee $rounds (i32.sub (local.get $rounds) (i32.const 1))))))
  ;; Fibonacci numbers by calls of itself: one more for each call
  (func $calls (param $at i32) (param $n i32)
    (i32.store (local.get $at) (i32.add (i32.load (local.get $at)) (i32.const 1)))
    (if (i32.gt_u (local.get $n) (i32.const 1)) (then
      (call $calls (local.get $at) (i32.sub (local.get $n) (i32.const 1)))
      (call $calls (local.get $at) (i32.sub (local.get $n) (i32.const 2))))))
  (func (export "_start")
    (local $living i32) (local $turns i32)
    ;; One that shares nothing: how often it made way
    (if (call $fork (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 4))))
    (if (i32.eqz (i32.load (i32.const 200))) (then (call $count (i32.const 65536) (i32.const 9200000)) (call $exit (i32.const 0))))
    (loop $wait
      (local.set $turns (i32.add (local.get $turns) (i32.const 1)))
      (drop (call $yield))
      (br_if $wait (call $waitpid (i32.const -1) (i32.const 208) (i32.const 1))))
    (call $say (local.get $turns) (i32.const 10))
    (if (call $map_shared (i32.const 65536) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0)) (then (call $exit (i32.const 1))))
    (if (call $fork (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 2))))
    (if (i32.eqz (i32.load (i32.const 200))) (then
      ;; Its own child begins between two rounds, after two turns that others wrote in
      (call $count (i32.const 65536) (i32.const 20000000))
      (if (call $fork (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 5))))
      (if (i32.eqz (i32.load (i32.const 200))) (then
        (call $say (i32.load (i32.const 65540)) (i32.const 33))
        (i32.store (i32.const 65536) (i32.add (i32.load (i32.const 65536)) (i32.const 1)))))
      (call $exit (i32.const 0))))
    (if (call $fork (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 3))))
    (if (i32.eqz (i32.load (i32.const 200))) (then (call $calls (i32.const 65540) (i32.const 32)) (call $exit (i32.const 0))))
    (local.set $living (i32.const 2))
    (loop $wait
      (call $say (i32.load (i32.const 65536)) (i32.const 32))
      (call $say (i32.load (i32.const 65540)) (i32.const 10))
      ;; 0 if one has ended. It doesn't wait: 1 is WNOHANG
      (if (i32.eqz (call $waitpid (i32.const -1) (i32.const 208) (i32.const 1))) (then (local.set $living (i32.sub (local.get $living) (i32.const 1)))))
      (drop (call $yield))
      (br_if $wait (local.get $living)))))
