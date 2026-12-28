;; Process groups and sessions, and signals to them. Prints each answer as two digits.
(module
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_group" (func $group (param i32 i32) (result i32)))
  (import "wasi_ext" "setpgid" (func $setpgid (param i32 i32) (result i32)))
  (import "wasi_ext" "setsid" (func $setsid (param i32) (result i32)))
  (import "wasi_ext" "tty_group" (func $tty_group (param i32 i32) (result i32)))
  (import "wasi_ext" "tty_set_group" (func $tty_set_group (param i32 i32) (result i32)))
  (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
  (import "wasi_ext" "sig_catch" (func $now_sig_catch (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sig_next" (func $next (param i32) (result i32)))
  (import "wasi_ext" "futex_wait" (func $futex_wait (param i32 i64) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  (func $say (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  ;; Its PID, 0 in the child
  (func $child (result i32)
    (drop (call $fork (i32.const 0) (i32.const 32)))
    (i32.load (i32.const 32)))
  (func $forever (loop $on (drop (call $futex_wait (i32.const 240) (i64.const -1))) (br $on)))
  ;; The group and session of a process
  (func $place (param $pid i32)
    (if (call $group (local.get $pid) (i32.const 40)) (then (call $say (i32.const 99)) (return)))
    (call $say (i32.load (i32.const 40))) (call $say (i32.load (i32.const 44))))
  ;; The signal that ended a child, or its exit code. A signal that this one takes ends the wait before
  (func $ended (param $pid i32)
    (loop $again (br_if $again (i32.eq (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)) (i32.const 6))))
    (call $say (i32.or (i32.and (i32.load (i32.const 36)) (i32.const 127)) (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))))

  (func (export "_start") (local $a i32) (local $b i32)
    (call $place (i32.const 0))
    ;; A child begins a group, and the next joins it
    (if (i32.eqz (local.tee $a (call $child))) (then (drop (call $setpgid (i32.const 0) (i32.const 0))) (call $forever)))
    (call $place (local.get $a))
    (if (i32.eqz (local.tee $b (call $child))) (then (drop (call $setpgid (i32.const 0) (local.get $a))) (call $forever)))
    (call $place (local.get $b))
    ;; Nobody, a group of nobody, no group; and there is no terminal
    (call $say (call $setpgid (i32.const 999) (i32.const 0)))
    (call $say (call $setpgid (local.get $a) (i32.const 99)))
    (call $say (call $setpgid (i32.const 0) (i32.const -1)))
    (call $say (call $group (i32.const 999) (i32.const 40)))
    (call $say (call $tty_group (i32.const 1) (i32.const 40)))
    (call $say (call $tty_set_group (i32.const 1) (local.get $a)))
    ;; One signal ends the group, which is there until both are waited for
    (call $say (call $kill (i32.sub (i32.const 0) (local.get $a)) (i32.const 0)))
    (call $say (call $kill (i32.const -99) (i32.const 15)))
    (call $say (call $kill (i32.sub (i32.const 0) (local.get $a)) (i32.const 15)))
    (call $ended (local.get $a))
    (call $say (call $kill (i32.sub (i32.const 0) (local.get $a)) (i32.const 15)))
    (call $ended (local.get $b))
    (call $say (call $kill (i32.sub (i32.const 0) (local.get $a)) (i32.const 15)))
    ;; Its own group, whose processes take the signal themselves
    (drop (call $catch (i32.const 512) (i32.const 0)))
    (if (i32.eqz (local.tee $a (call $child))) (then
      (drop (call $kill (i32.const 0) (i32.const 10)))
      (drop (call $next (i32.const 48)))
      (call $exit (i32.load (i32.const 48)))))
    (call $ended (local.get $a))
    (drop (call $next (i32.const 48)))
    (call $say (i32.load (i32.const 48)))
    ;; A session of its own has a group of its own: the signal ends nobody else
    (if (i32.eqz (local.tee $a (call $child))) (then
      (drop (call $setsid (i32.const 52)))
      (call $place (i32.const 0))
      (drop (call $kill (i32.const 0) (i32.const 9)))
      (call $exit (i32.const 1))))
    (call $say (call $setpgid (local.get $a) (i32.const 0)))
    (call $ended (local.get $a))
    ;; Who leads a group begins no session
    (if (i32.eqz (local.tee $a (call $child))) (then
      (drop (call $setpgid (i32.const 0) (i32.const 0)))
      (call $exit (call $setsid (i32.const 52)))))
    (call $ended (local.get $a))
    ;; All others
    (if (i32.eqz (local.tee $a (call $child))) (then (call $forever)))
    (if (i32.eqz (local.tee $b (call $child))) (then (drop (call $setsid (i32.const 52))) (call $forever)))
    (call $say (call $kill (i32.const -1) (i32.const 15)))
    (call $ended (local.get $a))
    (call $ended (local.get $b))
    (call $say (call $kill (i32.const -1) (i32.const 15)))
    ;; Its own group ends with it
    (if (i32.eqz (local.tee $a (call $child))) (then (call $forever)))
    (drop (call $kill (i32.const 0) (i32.const 15)))
    (call $say (i32.const 98)))
  ;; With 0 for the flags that these calls also take
  (func $catch (param i32 i32) (result i32) (call $now_sig_catch (local.get 0) (local.get 1) (i32.const 0) (i32.const 0))))
