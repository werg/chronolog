;; Changes the size of a file in each way and prints how each call answered (a character: 48 + the
;; errno), then the file's bytes: a write whose second piece is outside the memory writes nothing,
;; what a file gains is zeros and costs what writing it would.
(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_pread" (func $pread (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_seek" (func $seek (param i32 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_allocate" (func $allocate (param i32 i64 i64) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $size (param i32 i64) (result i32)))
  (memory (export "memory") 1 1)
  (data (i32.const 64) "tmp/f") (data (i32.const 80) "abc") (data (i32.const 96) "xyz")
  (global $n (mut i32) (i32.const 0))
  (func $say (param $r i32)
    (i32.store8 (i32.add (i32.const 1024) (global.get $n)) (i32.add (i32.const 48) (local.get $r)))
    (global.set $n (i32.add (global.get $n) (i32.const 1))))
  (func (export "_start")
    (local $f i32)
    (call $say (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 5) (i32.const 1) (i64.const 0x1fffffff) (i64.const 0) (i32.const 0) (i32.const 8)))
    (local.set $f (i32.load (i32.const 8)))
    ;; two pieces, the second one outside; then both inside
    (i32.store (i32.const 0) (i32.const 80)) (i32.store (i32.const 4) (i32.const 3))
    (i32.store (i32.const 8) (i32.const 65530)) (i32.store (i32.const 12) (i32.const 100))
    (call $say (call $write (local.get $f) (i32.const 0) (i32.const 2) (i32.const 32)))
    (i32.store (i32.const 8) (i32.const 96)) (i32.store (i32.const 12) (i32.const 3))
    (call $say (call $write (local.get $f) (i32.const 0) (i32.const 2) (i32.const 32)))
    ;; longer, shorter, and longer again: 8, 5, 20000, 12 bytes
    (call $say (call $size (local.get $f) (i64.const 8)))
    (call $say (call $size (local.get $f) (i64.const 5)))
    (call $say (call $allocate (local.get $f) (i64.const 0) (i64.const 20000)))
    (call $say (call $allocate (local.get $f) (i64.const 0) (i64.const 10)))
    (call $say (call $size (local.get $f) (i64.const 12)))
    ;; sizes no file has
    (call $say (call $allocate (local.get $f) (i64.const 1) (i64.const 0x20000000000000)))
    (call $say (call $allocate (local.get $f) (i64.const -1) (i64.const 1)))
    (call $say (call $allocate (local.get $f) (i64.const 0) (i64.const 0)))
    (call $say (call $size (local.get $f) (i64.const -1)))
    (call $say (call $allocate (i32.const 1) (i64.const 0) (i64.const 1)))
    (call $say (call $size (i32.const 99) (i64.const 1)))
    ;; a write past the end leaves zeros between
    (call $say (call $seek (local.get $f) (i64.const 14) (i32.const 0) (i32.const 40)))
    (call $say (call $write (local.get $f) (i32.const 0) (i32.const 1) (i32.const 32)))
    ;; the answers, then the file
    (i32.store (i32.const 0) (i32.add (i32.const 1024) (global.get $n))) (i32.store (i32.const 4) (i32.const 100))
    (drop (call $pread (local.get $f) (i32.const 0) (i32.const 1) (i64.const 0) (i32.const 32)))
    (i32.store (i32.const 4) (i32.add (global.get $n) (i32.load (i32.const 32)))) (i32.store (i32.const 0) (i32.const 1024))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 32)))))
