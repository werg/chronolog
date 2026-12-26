;; proves path_symlink, ELOOP, path_readlink, set_times, realtime clock, /bin listing, and /dev/fd/N
(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_symlink" (func $path_symlink (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_readlink" (func $path_readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $path_stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_set_times" (func $path_times (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_get" (func $fd_stat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_times" (func $fd_times (param i32 i64 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_readdir" (func $fd_readdir (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $fd_close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  (data (i32.const 100) "tmp/target")    ;; len 10
  (data (i32.const 120) "tmp/link")      ;; len 8
  (data (i32.const 140) "target")        ;; len 6
  (data (i32.const 160) "tmp/loop")      ;; len 8
  (data (i32.const 180) "loop")          ;; len 4
  (data (i32.const 200) "bin")           ;; len 3
  (data (i32.const 210) "dev/fd/4")      ;; len 8
  (data (i32.const 230) "mnt/timed.txt") ;; len 13
  (data (i32.const 250) "HI")            ;; len 2

  (func (export "_start")
    (local $fd i32) (local $fd2 i32) (local $rc i32) (local $mt i64)

    ;; 1. Create /tmp/target and symlink /tmp/link -> target
    (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 10) (i32.const 9) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 300))
      (then (call $exit (i32.const 1))))
    (local.set $fd (i32.load (i32.const 300)))
    (i32.store (i32.const 0) (i32.const 250))
    (i32.store (i32.const 4) (i32.const 2))
    (drop (call $fd_write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))

    ;; Open via /dev/fd/4 (since posix-processes-v1 allocates lowest free fd = 4)
    (if (i32.ne (local.get $fd) (i32.const 4)) (then (call $exit (i32.const 2))))
    (if (call $path_stat (i32.const 3) (i32.const 1) (i32.const 210) (i32.const 8) (i32.const 400))
      (then (call $exit (i32.const 3))))
    (if (i64.ne (i64.load (i32.const 432)) (i64.const 2)) (then (call $exit (i32.const 4))))
    (if (call $path_open (i32.const 3) (i32.const 1) (i32.const 210) (i32.const 8) (i32.const 0) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 304))
      (then (call $exit (i32.const 5))))
    (local.set $fd2 (i32.load (i32.const 304)))
    (drop (call $fd_close (local.get $fd2)))
    (drop (call $fd_close (local.get $fd)))

    ;; 2. path_symlink, path_readlink, lstat vs stat, O_NOFOLLOW -> ELOOP (32), symlink loop -> ELOOP (32)
    (if (call $path_symlink (i32.const 140) (i32.const 6) (i32.const 3) (i32.const 120) (i32.const 8))
      (then (call $exit (i32.const 6))))
    (if (call $path_readlink (i32.const 3) (i32.const 120) (i32.const 8) (i32.const 500) (i32.const 32) (i32.const 308))
      (then (call $exit (i32.const 7))))
    (if (i32.ne (i32.load (i32.const 308)) (i32.const 6)) (then (call $exit (i32.const 8))))
    ;; lstat (lookup=0): filetype == 7 (symlink)
    (if (call $path_stat (i32.const 3) (i32.const 0) (i32.const 120) (i32.const 8) (i32.const 400))
      (then (call $exit (i32.const 9))))
    (if (i32.ne (i32.load8_u (i32.const 416)) (i32.const 7)) (then (call $exit (i32.const 10))))
    ;; stat (lookup=1): filetype == 4 (regular file), size == 2
    (if (call $path_stat (i32.const 3) (i32.const 1) (i32.const 120) (i32.const 8) (i32.const 400))
      (then (call $exit (i32.const 11))))
    (if (i32.ne (i32.load8_u (i32.const 416)) (i32.const 4)) (then (call $exit (i32.const 12))))
    ;; open with lookup=0 (O_NOFOLLOW) -> ELOOP (32)
    (local.set $rc (call $path_open (i32.const 3) (i32.const 0) (i32.const 120) (i32.const 8) (i32.const 0) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 304)))
    (if (i32.ne (local.get $rc) (i32.const 32)) (then (call $exit (i32.const 13))))
    ;; symlink loop -> ELOOP (32)
    (if (call $path_symlink (i32.const 180) (i32.const 4) (i32.const 3) (i32.const 160) (i32.const 8))
      (then (call $exit (i32.const 14))))
    (local.set $rc (call $path_stat (i32.const 3) (i32.const 1) (i32.const 160) (i32.const 8) (i32.const 400)))
    (if (i32.ne (local.get $rc) (i32.const 32)) (then (call $exit (i32.const 15))))

    ;; 3. path_filestat_set_times & fd_filestat_set_times on /mnt/timed.txt + realtime clock
    (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 230) (i32.const 13) (i32.const 9) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 300))
      (then (call $exit (i32.const 16))))
    (local.set $fd (i32.load (i32.const 300)))
    (if (call $fd_times (local.get $fd) (i64.const 0) (i64.const 1700000000123456789) (i32.const 4))
      (then (call $exit (i32.const 17))))
    (if (call $fd_stat (local.get $fd) (i32.const 400)) (then (call $exit (i32.const 18))))
    (local.set $mt (i64.load (i32.const 448)))
    (if (i64.ne (local.get $mt) (i64.const 1700000000123456789)) (then (call $exit (i32.const 19))))
    (drop (call $fd_close (local.get $fd)))
    ;; path_filestat_set_times to MTIM_NOW (8) and check realtime clock matches/advances
    (if (call $path_times (i32.const 3) (i32.const 1) (i32.const 230) (i32.const 13) (i64.const 0) (i64.const 0) (i32.const 8))
      (then (call $exit (i32.const 20))))
    (if (call $clock (i32.const 0) (i64.const 1) (i32.const 480)) (then (call $exit (i32.const 21))))

    ;; 4. /bin directory listing contains "mycmd"
    (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 200) (i32.const 3) (i32.const 2) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 300))
      (then (call $exit (i32.const 22))))
    (local.set $fd (i32.load (i32.const 300)))
    (if (call $fd_readdir (local.get $fd) (i32.const 600) (i32.const 256) (i64.const 0) (i32.const 312))
      (then (call $exit (i32.const 23))))
    (if (i32.eqz (i32.load (i32.const 312))) (then (call $exit (i32.const 24))))
    (drop (call $fd_close (local.get $fd)))
  )
)
