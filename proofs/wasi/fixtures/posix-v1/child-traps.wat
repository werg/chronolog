;; proves child Wasm trap -> SIGILL (4) and child stack exhaustion -> SIGSEGV (11) under posix-processes-v1
(module
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)

  (func $recurse (param $n i32)
    (call $recurse (i32.add (local.get $n) (i32.const 1)))
  )

  (func (export "_start")
    (local $pid i32) (local $st i32)

    ;; 1. Child executes unreachable -> SIGILL (4), parent survives and reaps status == 4
    (if (call $fork (i32.const 0) (i32.const 100)) (then (call $exit (i32.const 1))))
    (local.set $pid (i32.load (i32.const 100)))
    (if (i32.eqz (local.get $pid))
      (then (unreachable))
    )
    (if (call $waitpid (local.get $pid) (i32.const 104) (i32.const 0)) (then (call $exit (i32.const 2))))
    (local.set $st (i32.load (i32.const 104)))
    (if (i32.ne (local.get $st) (i32.const 4)) (then (call $exit (i32.const 3))))

    ;; 2. Child exhausts call stack -> SIGSEGV (11), parent survives and reaps status == 11
    (if (call $fork (i32.const 0) (i32.const 100)) (then (call $exit (i32.const 4))))
    (local.set $pid (i32.load (i32.const 100)))
    (if (i32.eqz (local.get $pid))
      (then (call $recurse (i32.const 0)))
    )
    (if (call $waitpid (local.get $pid) (i32.const 104) (i32.const 0)) (then (call $exit (i32.const 5))))
    (local.set $st (i32.load (i32.const 104)))
    (if (i32.ne (local.get $st) (i32.const 11)) (then (call $exit (i32.const 6))))
  )
)
