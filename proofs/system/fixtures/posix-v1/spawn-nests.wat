;; Starts itself (the package n) inside its own call, again and again, until the runtime refuses. Exits with how many jobs are
;; inside one another below it. With an argument each makes its call from 101 frames deeper, so that the frames and not the jobs
;; are the most that there may be.
(module
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "chronolog_proc" "spawn" (func $spawn (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 16) "{\"package\":\"n\"}")
  (data (i32.const 48) "{\"package\":\"n\",\"args\":[\"n\",\"deep\"]}")
  (func $ask (param $request i32) (param $len i32) (local $at i32) (local $digit i32) (local $jobs i32)
    (drop (call $spawn (local.get $request) (local.get $len) (i32.const 1024) (i32.const 1024)))
    ;; {"ok":true,"exitCode":9,
    (if (i32.eq (i32.load8_u (i32.const 1030)) (i32.const 116)) (then
      (local.set $at (i32.const 1046))
      (block $read (loop $next
        (local.set $digit (i32.sub (i32.load8_u (local.get $at)) (i32.const 48)))
        (br_if $read (i32.ge_u (local.get $digit) (i32.const 10)))
        (local.set $jobs (i32.add (i32.mul (local.get $jobs) (i32.const 10)) (local.get $digit)))
        (local.set $at (i32.add (local.get $at) (i32.const 1)))
        (br $next)))
      (local.set $jobs (i32.add (local.get $jobs) (i32.const 1)))))
    (call $exit (local.get $jobs)))
  (func $deep (param $left i32)
    (if (i32.eqz (local.get $left)) (then (call $ask (i32.const 48) (i32.const 35))))
    (call $deep (i32.sub (local.get $left) (i32.const 1))))
  (func (export "_start")
    (drop (call $sizes (i32.const 0) (i32.const 4)))
    (if (i32.gt_u (i32.load (i32.const 0)) (i32.const 1)) (then (call $deep (i32.const 100))))
    (call $ask (i32.const 16) (i32.const 15))))
