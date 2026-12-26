;; proves anonymous MAP_SHARED + cross-process futex across fork() and file-backed MAP_SHARED on /mnt
(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $fd_close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $ftrunc (param i32 i64) (result i32)))
  (import "wasi_ext" "map_shared" (func $map_shared (param i32 i32 i32 i32 i64) (result i32)))
  (import "wasi_ext" "msync" (func $msync (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "mprotect" (func $mprotect (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "munmap" (func $munmap (param i32 i32) (result i32)))
  (import "wasi_ext" "futex_wait" (func $futex_wait (param i32 i64) (result i32)))
  (import "wasi_ext" "futex_wake" (func $futex_wake (param i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 4)
  (data (i32.const 100) "mnt/shared.bin") ;; len 14

  (func (export "_start")
    (local $pid i32) (local $fd i32) (local $rc i32)

    ;; 1. Rejected path: unaligned map_shared returns EINVAL (28)
    (local.set $rc (call $map_shared (i32.const 123) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0)))
    (if (i32.ne (local.get $rc) (i32.const 28)) (then (call $exit (i32.const 1))))

    ;; 2. Anonymous MAP_SHARED at 0x10000 (65536) + cross-process futex across fork()
    (if (call $map_shared (i32.const 65536) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0))
      (then (call $exit (i32.const 2))))
    (i32.store (i32.const 65536) (i32.const 0)) ;; futex word
    (i32.store (i32.const 65540) (i32.const 100))

    (if (call $fork (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 3))))
    (local.set $pid (i32.load (i32.const 200)))
    (if (i32.eqz (local.get $pid))
      (then
        ;; Child adds 23 to shared value and wakes parent
        (i32.store (i32.const 65540) (i32.add (i32.load (i32.const 65540)) (i32.const 23)))
        (i32.store (i32.const 65536) (i32.const 1))
        (drop (call $futex_wake (i32.const 65536) (i32.const 1)))
        (call $exit (i32.const 0))
      )
    )
    ;; Parent waits until futex word becomes 1
    (block $done
      (loop $wait
        (br_if $done (i32.eq (i32.load (i32.const 65536)) (i32.const 1)))
        (drop (call $futex_wait (i32.const 65536) (i64.const -1)))
        (br $wait)
      )
    )
    (if (i32.ne (i32.load (i32.const 65540)) (i32.const 123)) (then (call $exit (i32.const 4))))
    (if (call $waitpid (local.get $pid) (i32.const 204) (i32.const 0)) (then (call $exit (i32.const 5))))
    (if (call $munmap (i32.const 65536) (i32.const 4096)) (then (call $exit (i32.const 6))))

    ;; 3. File-backed MAP_SHARED on /mnt/shared.bin + msync + mprotect + munmap
    (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 14) (i32.const 9) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 208))
      (then (call $exit (i32.const 7))))
    (local.set $fd (i32.load (i32.const 208)))
    (if (call $ftrunc (local.get $fd) (i64.const 8)) (then (call $exit (i32.const 8))))
    (if (call $map_shared (i32.const 69632) (i32.const 4096) (i32.const 3) (local.get $fd) (i64.const 0))
      (then (call $exit (i32.const 9))))
    ;; Write "SHM_DATA" into mapped memory
    (i64.store (i32.const 69632) (i64.const 0x415441445f4d4853))
    (if (call $msync (i32.const 69632) (i32.const 4096) (i32.const 4)) (then (call $exit (i32.const 10))))
    (if (call $mprotect (i32.const 69632) (i32.const 4096) (i32.const 1)) (then (call $exit (i32.const 11))))
    (if (call $munmap (i32.const 69632) (i32.const 4096)) (then (call $exit (i32.const 12))))
    (drop (call $fd_close (local.get $fd)))
  )
)
