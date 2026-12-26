(module
  (import "wasi_ext" "sig_next" (func $sig_next (param i32) (result i32)))
  (import "wasi_ext" "proc_kill" (func $proc_kill (param i32 i32) (result i32)))
  (import "wasi_ext" "proc_ids" (func $proc_ids (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    ;; Pending SIGUSR1 (10) from before proc_exec must be preserved!
    (if (call $sig_next (i32.const 100)) (then (call $exit (i32.const 1))))
    (if (i32.ne (i32.load (i32.const 100)) (i32.const 10)) (then (call $exit (i32.const 2))))
    ;; Caught mask was reset to 0 by proc_exec, so sending SIGUSR1 to self must now kill us with signal 10!
    (drop (call $proc_ids (i32.const 104)))
    (drop (call $proc_kill (i32.load (i32.const 104)) (i32.const 10)))
    (call $exit (i32.const 99))
  )
)
