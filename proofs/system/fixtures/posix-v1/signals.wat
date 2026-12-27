;; proves posix-processes-v1 signals (sig_catch, proc_kill, sig_next, fatal kill), chmod, stat, and error paths
(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $fd_close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_ids" (func $proc_ids (param i32) (result i32)))
  (import "wasi_ext" "sig_catch" (func $now_sig_catch (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sig_next" (func $sig_next (param i32) (result i32)))
  (import "wasi_ext" "proc_kill" (func $proc_kill (param i32 i32) (result i32)))
  (import "wasi_ext" "path_chmod" (func $path_chmod (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "fd_chmod" (func $fd_chmod (param i32 i32) (result i32)))
  (import "wasi_ext" "path_stat" (func $path_stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "fd_stat" (func $fd_stat (param i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "futex_wait" (func $futex_wait (param i32 i64) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  (data (i32.const 100) "tmp/modefile") ;; len 12
  (data (i32.const 120) "POSIX_OK\n") ;; len 9

  (func (export "_start")
    (local $ppid i32) (local $pid i32) (local $fd i32) (local $rc i32) (local $st i32)

    ;; 1. Rejected path: proc_kill nonexistent pid -> ESRCH (71)
    (local.set $rc (call $proc_kill (i32.const 9999) (i32.const 15)))
    (if (i32.ne (local.get $rc) (i32.const 71)) (then (call $exit (i32.const 1))))

    ;; 2. Catch SIGUSR1 (10 -> bit 9 = 512)
    (if (call $sig_catch (i32.const 512) (i32.const 0)) (then (call $exit (i32.const 2))))
    (drop (call $proc_ids (i32.const 200)))
    (local.set $ppid (i32.load (i32.const 200)))

    ;; Fork child that sends SIGUSR1 to parent and exits
    (if (call $fork (i32.const 0) (i32.const 208)) (then (call $exit (i32.const 3))))
    (local.set $pid (i32.load (i32.const 208)))
    (if (i32.eqz (local.get $pid))
      (then
        (if (call $proc_kill (local.get $ppid) (i32.const 10)) (then (call $exit (i32.const 20))))
        (call $exit (i32.const 0))
      )
    )
    ;; Parent sleeps on futex until interrupted by SIGUSR1
    (drop (call $futex_wait (i32.const 240) (i64.const -1)))
    (if (call $sig_next (i32.const 244)) (then (call $exit (i32.const 4))))
    (if (i32.ne (i32.load (i32.const 244)) (i32.const 10)) (then (call $exit (i32.const 5))))
    (if (call $waitpid (local.get $pid) (i32.const 248) (i32.const 0)) (then (call $exit (i32.const 6))))

    ;; 3. Fork a second child that blocks forever; parent kills it with SIGTERM (15) and reaps status == 15
    (if (call $fork (i32.const 0) (i32.const 208)) (then (call $exit (i32.const 7))))
    (local.set $pid (i32.load (i32.const 208)))
    (if (i32.eqz (local.get $pid))
      (then
        (loop $forever
          (drop (call $futex_wait (i32.const 240) (i64.const -1)))
          (br $forever)
        )
      )
    )
    (if (call $proc_kill (local.get $pid) (i32.const 15)) (then (call $exit (i32.const 8))))
    (if (call $waitpid (local.get $pid) (i32.const 248) (i32.const 0)) (then (call $exit (i32.const 9))))
    (local.set $st (i32.load (i32.const 248)))
    (if (i32.ne (local.get $st) (i32.const 15)) (then (call $exit (i32.const 10))))

    ;; 4. chmod + stat mode bits
    (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 12) (i32.const 9) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 252))
      (then (call $exit (i32.const 11))))
    (local.set $fd (i32.load (i32.const 252)))
    (if (call $path_chmod (i32.const 3) (i32.const 100) (i32.const 12) (i32.const 493)) ;; 0755
      (then (call $exit (i32.const 12))))
    (if (call $path_stat (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 12) (i32.const 300))
      (then (call $exit (i32.const 13))))
    (if (i32.ne (i32.load (i32.const 364)) (i32.const 493)) (then (call $exit (i32.const 14))))
    (if (call $fd_chmod (local.get $fd) (i32.const 384)) ;; 0600
      (then (call $exit (i32.const 15))))
    (if (call $fd_stat (local.get $fd) (i32.const 300)) (then (call $exit (i32.const 16))))
    (if (i32.ne (i32.load (i32.const 364)) (i32.const 384)) (then (call $exit (i32.const 17))))
    (drop (call $fd_close (local.get $fd)))

    (i32.store (i32.const 0) (i32.const 120))
    (i32.store (i32.const 4) (i32.const 9))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
  )
  ;; With 0 for the flags that these calls also take
  (func $sig_catch (param i32 i32) (result i32) (call $now_sig_catch (local.get 0) (local.get 1) (i32.const 0) (i32.const 0))))
