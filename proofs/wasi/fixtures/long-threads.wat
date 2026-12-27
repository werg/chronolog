;; Threads that compute for longer than a turn make way for each other where the runtime can stop them, and a copy of the process has
;; what each had done until then. `node --import tsx tools/wasi-process-proof.ts fixtures` lowers it to long-threads.wasm
(module
  (import "env" "memory" (memory 1 1 shared))
  (import "wasi" "thread-spawn" (func $start (param i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  ;; The number at `of`, and `end` behind it
  (func $say (param $of i32) (param $end i32)
    (local $at i32) (local $n i32)
    (local.set $n (i32.load (local.get $of)))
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
  (func (export "wasi_thread_start") (param $id i32) (param $at i32)
    (call $count (local.get $at) (i32.const 9500000))
    ;; The second makes a copy after its cut, while the first is in its own second turn or through
    (if (i32.eq (local.get $at) (i32.const 260)) (then
      (drop (call $fork (i32.const 0) (i32.const 300)))
      (if (i32.eqz (i32.load (i32.const 300))) (then (call $say (i32.const 256) (i32.const 32)) (call $say (i32.const 260) (i32.const 33)) (call $exit (i32.const 0))))))
    (drop (i32.atomic.rmw.add (i32.const 264) (i32.const 1))))
  (func (export "_start")
    (drop (call $start (i32.const 256)))
    (drop (call $start (i32.const 260)))
    (loop $wait
      (drop (call $yield))
      (call $say (i32.const 256) (i32.const 32))
      (call $say (i32.const 260) (i32.const 10))
      (br_if $wait (i32.lt_u (i32.load (i32.const 264)) (i32.const 2))))))
