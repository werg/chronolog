import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'

/**
 * Reads a character at a time. `0` to `9` write the file of that name in `/src/lib`, `x` writes itself to
 * `/src/lib/1`, `d` deletes that and `r` moves `/src/old/a` there, `s` inserts a row into the topic `db`, `q` ends the program, and any other prints whether `/src/lib/1` is there (`+` or `-`).
 */
export const EDITOR = wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 64) (data (i32.const 96) "/src/old/a") (data (i32.const 64) "/src/lib/?") (data (i32.const 80) "/src/lib/1")
  (data (i32.const 256) "/db/db/exec") (data (i32.const 272) "INSERT INTO t VALUES (1);")
  (func $must (param i32) (if (local.get 0) (then (unreachable))))
  (func (export "_start")
    (drop (call $mkdir (i32.const 3) (i32.const 64) (i32.const 8)))
    (loop $next
      (i32.store (i32.const 0) (i32.const 73)) (i32.store (i32.const 4) (i32.const 1))
      (call $must (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 12)))
      (br_if $next (i32.eqz (i32.load (i32.const 12))))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 113)) (then (return)))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 100))
        (then (call $must (call $unlink (i32.const 3) (i32.const 80) (i32.const 10))) (br $next)))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 114))
        (then (call $must (call $rename (i32.const 3) (i32.const 96) (i32.const 10) (i32.const 3) (i32.const 80) (i32.const 10))) (br $next)))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 120))
        (then
          (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 80) (i32.const 10) (i32.const 9) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
          (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
          (call $must (call $close (i32.load (i32.const 8))))
          (br $next)))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 115))
        (then
          (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 256) (i32.const 11) (i32.const 0) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
          (i32.store (i32.const 0) (i32.const 272)) (i32.store (i32.const 4) (i32.const 25))
          (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
          (call $must (call $close (i32.load (i32.const 8))))
          (br $next)))
      (if (i32.le_u (i32.sub (i32.load8_u (i32.const 73)) (i32.const 48)) (i32.const 9))
        (then
          (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 10) (i32.const 9) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
          (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
          (call $must (call $close (i32.load (i32.const 8)))))
        (else
          (i32.store8 (i32.const 73) (select (i32.const 45) (i32.const 43) (call $stat (i32.const 3) (i32.const 0) (i32.const 80) (i32.const 10) (i32.const 128))))
          (call $must (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))))
      (br $next))))`)
