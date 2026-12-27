;; proves signal disposition inheritance across fork() and caught-mask reset (preserving pending) across proc_exec()
(module
  (import "wasi_ext" "sig_catch" (func $now_sig_catch (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sig_next" (func $sig_next (param i32) (result i32)))
  (import "wasi_ext" "proc_kill" (func $proc_kill (param i32 i32) (result i32)))
  (import "wasi_ext" "proc_ids" (func $proc_ids (param i32) (result i32)))
  (import "wasi_ext" "proc_exec" (func $proc_exec (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "futex_wait" (func $futex_wait (param i32 i64) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 100) "/bin/execchild") ;; len 14

  (func (export "_start")
    (local $pid i32) (local $self i32) (local $st i32)
    ;; Catch SIGUSR1 (10 -> bit 9 = 512) and queue one on parent BEFORE fork
    (if (call $sig_catch (i32.const 512) (i32.const 0)) (then (call $exit (i32.const 1))))
    (drop (call $proc_ids (i32.const 200)))
    (local.set $self (i32.load (i32.const 200)))
    (if (call $proc_kill (local.get $self) (i32.const 10)) (then (call $exit (i32.const 2))))

    ;; Fork child 1: inherits caught=512, pending MUST be empty initially; then receives SIGUSR1 from parent
    (if (call $fork (i32.const 0) (i32.const 208)) (then (call $exit (i32.const 3))))
    (local.set $pid (i32.load (i32.const 208)))
    (if (i32.eqz (local.get $pid))
      (then
        ;; Pending must NOT be inherited across fork
        (if (call $sig_next (i32.const 212)) (then (call $exit (i32.const 20))))
        (if (i32.ne (i32.load (i32.const 212)) (i32.const 0)) (then (call $exit (i32.const 21))))
        ;; Wait for parent to send SIGUSR1 (caught mask WAS inherited, so we survive!)
        (drop (call $futex_wait (i32.const 240) (i64.const -1)))
        (if (call $sig_next (i32.const 212)) (then (call $exit (i32.const 22))))
        (if (i32.ne (i32.load (i32.const 212)) (i32.const 10)) (then (call $exit (i32.const 23))))
        ;; Now queue SIGUSR1 again and exec /bin/execchild
        (drop (call $proc_ids (i32.const 200)))
        (if (call $proc_kill (i32.load (i32.const 200)) (i32.const 10)) (then (call $exit (i32.const 24))))
        (drop (call $proc_exec (i32.const 100) (i32.const 14) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))
        (call $exit (i32.const 25))
      )
    )
    ;; Drain parent's own queued SIGUSR1 before waiting on child
    (if (call $sig_next (i32.const 216)) (then (call $exit (i32.const 4))))
    (if (i32.ne (i32.load (i32.const 216)) (i32.const 10)) (then (call $exit (i32.const 4))))
    ;; Parent sends SIGUSR1 to child and reaps it (expect killed by SIGUSR1 = status 10 after exec!)
    (if (call $proc_kill (local.get $pid) (i32.const 10)) (then (call $exit (i32.const 4))))
    (if (call $waitpid (local.get $pid) (i32.const 220) (i32.const 0)) (then (call $exit (i32.const 5))))
    (local.set $st (i32.load (i32.const 220)))
    (if (i32.ne (local.get $st) (i32.const 10)) (then (call $exit (i32.const 6))))
  )
  ;; With 0 for the flags that these calls also take
  (func $sig_catch (param i32 i32) (result i32) (call $now_sig_catch (local.get 0) (local.get 1) (i32.const 0) (i32.const 0))))
