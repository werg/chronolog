/**
 * A checker of the kind `'program'` for tests, in WebAssembly as any other: it takes a proof that names the program in hex (`/pkg/program/hash`), under the argument `verify` that its law
 * gives. **It proves nothing**: a proof that says something about a program is one of Lean's, as `@chronolog/ui` checks for releases.
 */
import binaryen from 'binaryen'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer/wasi-proc-v3'
import { casRef, parseCasRef, putBlobDag, type ContentAddressedStore } from '@chronolog/records'
import { putLawChecker } from './laws.js'

const SOURCE = `(module
    (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_sizes_get" (func $args_sizes_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
    (memory (export "memory") 1)
    ;; "pkg/program/hash" (16 bytes) at offset 0
    (data (i32.const 0) "pkg/program/hash")
    (func (export "_start")
      (local $fd i32)
      (local $i i32)
      (local $n1 i32)
      (local $n2 i32)
      (local $arg1 i32)
      ;; Check argv: args_sizes_get(argc@256, buf_size@260)
      (if (call $args_sizes_get (i32.const 256) (i32.const 260))
        (then (call $proc_exit (i32.const 2))))
      (if (i32.lt_u (i32.load (i32.const 256)) (i32.const 2))
        (then (call $proc_exit (i32.const 3))))
      ;; args_get(argv_ptrs@300, argv_buf@400)
      (if (call $args_get (i32.const 300) (i32.const 400))
        (then (call $proc_exit (i32.const 4))))
      ;; Require argv[1][0] == 'v' (118) — i.e. law-pinned 'verify', NOT submitter 'skip'
      (local.set $arg1 (i32.load (i32.const 304)))
      (if (i32.ne (i32.load8_u (local.get $arg1)) (i32.const 118))
        (then (call $proc_exit (i32.const 5))))
      ;; Open /pkg/program/hash from root preopen fd 3 -> fd stored at 100
      (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 16) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 100))
        (then (call $proc_exit (i32.const 6))))
      (local.set $fd (i32.load (i32.const 100)))
      ;; iov at 112: buf=1024, len=128 -> nread at 104
      (i32.store (i32.const 112) (i32.const 1024))
      (i32.store (i32.const 116) (i32.const 128))
      (if (call $fd_read (local.get $fd) (i32.const 112) (i32.const 1) (i32.const 104))
        (then (call $proc_exit (i32.const 7))))
      (local.set $n1 (i32.load (i32.const 104)))
      (if (i32.ne (local.get $n1) (i32.const 64))
        (then (call $proc_exit (i32.const 8))))
      ;; Read stdin (fd 0) into 2048 (up to 128 bytes) -> nread at 108
      (i32.store (i32.const 120) (i32.const 2048))
      (i32.store (i32.const 124) (i32.const 128))
      (if (call $fd_read (i32.const 0) (i32.const 120) (i32.const 1) (i32.const 108))
        (then (call $proc_exit (i32.const 9))))
      (local.set $n2 (i32.load (i32.const 108)))
      (if (i32.ne (local.get $n2) (i32.const 64))
        (then (call $proc_exit (i32.const 10))))
      ;; Compare all 64 bytes: stdin must match /pkg/program/hash
      (local.set $i (i32.const 0))
      (block $done
        (loop $cmp
          (br_if $done (i32.ge_u (local.get $i) (i32.const 64)))
          (if (i32.ne
                (i32.load8_u (i32.add (i32.const 1024) (local.get $i)))
                (i32.load8_u (i32.add (i32.const 2048) (local.get $i))))
            (then (call $proc_exit (i32.const 11))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $cmp)))
      (call $proc_exit (i32.const 0))))`

/** Puts it there. `content` is all that others need to run it. */
export async function putHashChecker(cas: ContentAddressedStore): Promise<{ readonly hash: string; readonly content: readonly string[] }> {
  const made = binaryen.parseText(SOURCE)
  let code: Uint8Array
  try { code = made.emitBinary() } finally { made.dispose() }
  const descriptor = await putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, code, 'public')).hash), maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 10_000_000,
  })
  const hash = await putLawChecker(cas, { binding: 'program', steps: [{ descriptor, args: ['hash-checker', 'verify'] }] })
  return { hash, content: [hash, parseCasRef(descriptor)] }
}
