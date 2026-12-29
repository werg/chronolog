;; proves `waitpid` of a process group, and with WUNTRACED, under posix-processes-v1: what a shell's job control asks of it.
;; Ends 0, or with the number of the step that answered otherwise
(module
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "setpgid" (func $setpgid (param i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  ;; where the byte lies that goes through the pipe
  (data (i32.const 16) "\28\00\00\00\01\00\00\00")

  (func $same (param $is i32) (param $expected i32) (param $step i32)
    (if (i32.ne (local.get $is) (local.get $expected)) (then (call $exit (local.get $step))))
  )

  (func (export "_start")
    (local $a i32) (local $b i32)

    ;; a child in a group of its own, and one in ours. The first ends once it is in that group: a process that has ended can't be put into one
    (call $same (call $pipe (i32.const 32) (i32.const 0)) (i32.const 0) (i32.const 17))
    (call $same (call $fork (i32.const 0) (i32.const 100)) (i32.const 0) (i32.const 1))
    (local.set $a (i32.load (i32.const 100)))
    (if (i32.eqz (local.get $a)) (then
      (call $same (call $read (i32.load (i32.const 32)) (i32.const 16) (i32.const 1) (i32.const 24)) (i32.const 0) (i32.const 18))
      (call $exit (i32.const 7))))
    (call $same (call $setpgid (local.get $a) (local.get $a)) (i32.const 0) (i32.const 2))
    (call $same (call $write (i32.load (i32.const 36)) (i32.const 16) (i32.const 1) (i32.const 24)) (i32.const 0) (i32.const 19))
    (call $same (call $fork (i32.const 0) (i32.const 100)) (i32.const 0) (i32.const 3))
    (local.set $b (i32.load (i32.const 100)))
    (if (i32.eqz (local.get $b)) (then (call $exit (i32.const 9))))

    ;; the group of the first child has that child and no other
    (call $same (call $waitpid (i32.sub (i32.const 0) (local.get $a)) (i32.const 104) (i32.const 0)) (i32.const 0) (i32.const 4))
    (call $same (i32.load (i32.const 104)) (i32.const 1792) (i32.const 5))
    (call $same (i32.load (i32.const 108)) (local.get $a) (i32.const 6))
    (call $same (call $waitpid (i32.sub (i32.const 0) (local.get $a)) (i32.const 104) (i32.const 0)) (i32.const 12) (i32.const 8))

    ;; ours, asking to hear of stopped children too
    (call $same (call $waitpid (i32.const 0) (i32.const 104) (i32.const 2)) (i32.const 0) (i32.const 10))
    (call $same (i32.load (i32.const 104)) (i32.const 2304) (i32.const 11))
    (call $same (i32.load (i32.const 108)) (local.get $b) (i32.const 13))
    (call $same (call $waitpid (i32.const 0) (i32.const 104) (i32.const 1)) (i32.const 12) (i32.const 14))
    (call $same (call $waitpid (i32.const -1) (i32.const 104) (i32.const 9)) (i32.const 12) (i32.const 15))
    (call $same (call $waitpid (i32.const -1) (i32.const 104) (i32.const 16)) (i32.const 28) (i32.const 16))
  )
)
