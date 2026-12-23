;; Starts programs with the most fuel they may use (file action 5) and prints for each start its errno
;; and the status waitpid gives, each as two digits. /pkg/p never ends, /pkg/q ends by itself.
(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 64) "/pkg/p/pkg/q")
  (func $num (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $action (param $at i32) (param $lo i32) (param $hi i32)
    (i32.store (local.get $at) (i32.const 5))
    (i32.store (i32.add (local.get $at) (i32.const 4)) (local.get $lo))
    (i32.store (i32.add (local.get $at) (i32.const 8)) (local.get $hi)))
  (func $start (param $path i32) (param $actions i32) (local $errno i32)
    (local.set $errno (call $spawn (local.get $path) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 128) (local.get $actions) (i32.const 32)))
    (call $num (local.get $errno))
    (if (i32.eqz (local.get $errno)) (then
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
      (call $num (i32.and (i32.load (i32.const 36)) (i32.const 127)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))))
  (func (export "_start")
    ;; a limit it uses up, twice, and of two the last
    (call $action (i32.const 128) (i32.const 100000) (i32.const 0)) (call $start (i32.const 64) (i32.const 1))
    (call $action (i32.const 128) (i32.const 100001) (i32.const 0)) (call $start (i32.const 64) (i32.const 1))
    (call $action (i32.const 140) (i32.const 50000) (i32.const 0)) (call $start (i32.const 64) (i32.const 2))
    ;; the largest there is, which leaves what the parent has
    (call $action (i32.const 128) (i32.const -1) (i32.const 0x1fffff)) (call $start (i32.const 70) (i32.const 1))
    ;; none, one too many, and more than 2^63
    (call $action (i32.const 128) (i32.const 0) (i32.const 0)) (call $start (i32.const 70) (i32.const 1))
    (call $action (i32.const 128) (i32.const 0) (i32.const 0x200000)) (call $start (i32.const 70) (i32.const 1))
    (call $action (i32.const 128) (i32.const 1) (i32.const 0x80000000)) (call $start (i32.const 70) (i32.const 1))))
