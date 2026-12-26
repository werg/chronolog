;; Programs that start in a session (-1) or group (0) of their own, or in a group that is there
(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_exec" (func $exec (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 100) "/bin/execchild") ;; len 14
  (func $say (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $action (param $group i32) (param $more i32)
    (i32.store (i32.const 800) (i32.const 6)) (i32.store (i32.const 804) (local.get $group)) (i32.store (i32.const 808) (local.get $more)))
  ;; The errno, and how the child ended where there is one
  (func $start (param $group i32) (param $more i32) (local $rc i32)
    (call $action (local.get $group) (local.get $more))
    (call $say (local.tee $rc (call $spawn (i32.const 100) (i32.const 14) (i32.const 0) (i32.const 0) (i32.const 800) (i32.const 1) (i32.const 32))))
    (if (i32.eqz (local.get $rc)) (then
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
      (call $say (i32.load (i32.const 36))))))
  (func (export "_start")
    (call $start (i32.const -1) (i32.const 0))
    (call $start (i32.const 0) (i32.const 0))
    (call $start (i32.const 1) (i32.const 0))
    ;; A group of nobody, no group, and what the action has no use for
    (call $start (i32.const 99) (i32.const 0))
    (call $start (i32.const -2) (i32.const 0))
    (call $start (i32.const 0) (i32.const 1))
    ;; The program that takes this one's place stays where that is
    (call $action (i32.const 0) (i32.const 0))
    (call $say (call $exec (i32.const 100) (i32.const 14) (i32.const 0) (i32.const 0) (i32.const 800) (i32.const 1)))))
