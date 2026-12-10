import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import {
  executeWasiProcV3,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  computeBlobDagHash,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'

function compile(text: string): Uint8Array {
  const mod = binaryen.parseText(text)
  try {
    return mod.emitBinary()
  } finally {
    mod.dispose()
  }
}

// The executable reads four bytes spanning two 64 KiB CAS leaves. Confirm that pread preserves
// the cursor, SEEK_END and fstat see the logical file size, and the package is immutable.
function readProbe(path: string): Uint8Array {
  return compile(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_filestat_get" (func $stat (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_pread" (func $pread (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_tell" (func $tell (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_seek" (func $seek (param i32 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1 2)
    (data (i32.const 512) "${path}")
    (func (export "_start") (local $fd i32)
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 512) (i32.const ${path.length})
            (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)) (then (unreachable)))
      (local.set $fd (i32.load (i32.const 16)))
      (if (call $stat (local.get $fd) (i32.const 64)) (then (unreachable)))
      (if (i64.ne (i64.load (i32.const 96)) (i64.const 196608)) (then (unreachable)))
      (i32.store (i32.const 0) (i32.const 160))
      (i32.store (i32.const 4) (i32.const 4))
      (if (call $pread (local.get $fd) (i32.const 0) (i32.const 1) (i64.const 65534) (i32.const 8)) (then (unreachable)))
      (if (call $tell (local.get $fd) (i32.const 24)) (then (unreachable)))
      (if (i64.ne (i64.load (i32.const 24)) (i64.const 0)) (then (unreachable)))
      (if (call $seek (local.get $fd) (i64.const -2) (i32.const 2) (i32.const 32)) (then (unreachable)))
      (if (i64.ne (i64.load (i32.const 32)) (i64.const 196606)) (then (unreachable)))
      (if (i32.eqz (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))) (then (unreachable)))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
}

const envProbe = compile(`(module
  (import "wasi_snapshot_preview1" "environ_get" (func $env (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "environ_sizes_get" (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 2)
  (func (export "_start")
    (drop (call $sizes (i32.const 12) (i32.const 4)))
    (drop (call $env (i32.const 32) (i32.const 512)))
    (i32.store (i32.const 0) (i32.const 512))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)

it('dispatches a root bin, merges env overrides and pages only the selected immutable library ranges', async () => {
  const store = new MemoryBytesStore()
  const source = new ContentAddressedStore({ store, compression: 'none' })
  const archive = new Uint8Array(3 * 65536).fill(65).fill(66, 65536).fill(67, 131072)
  const unused = new Uint8Array([9, 8, 7])
  const lib = await putTreeDag(source, { 'python3.13/data.zip': archive, 'unused': unused })
  const program = await putPackageDag(source, {
    runtime: WASI_PROC_V3_PROFILE,
    files: {
      'bin/python.wasm': envProbe,
      'bin/read.wasm': readProbe('/pkg/python3/lib/python3.13/data.zip'),
    },
    wasm: { abi: WASI_PROC_V3_PROFILE, entry: 'bin/python.wasm' },
    tool: {
      bin: { read: 'bin/read.wasm' },
      libRoot: lib.ref,
      env: { PYTHONHOME: '/pkg/python3', LANG: 'C' },
    },
  })
  const cold = new ContentAddressedStore({ store })
  cold.markPartial()
  function run(cas: ContentAddressedStore, arg: string) {
    return executeWasiProcV3({
      cas,
      partition: 'public',
      context: {},
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
        profile: WASI_PROC_V3_PROFILE,
        program: program.ref,
        packages: { python3: program.ref },
        maxFuel: 1_000_000,
        maxMemoryBytes: 131072,
      },
      inputs: { args: [arg], env: { LANG: 'POSIX' } },
    })
  }
  expect((await run(cold, 'python3')).output).toMatchObject({
    stdout: 'LANG=POSIX\0PWD=/mnt\0PYTHONHOME=/pkg/python3\0',
  })
  expect(cold.getSyncView(lib.hash)).toBeNull()
  const actual = await run(cold, 'read')
  expect(actual.output).toMatchObject({ exitCode: 0, stdout: 'AABB', commands: [] })
  expect(actual.reads.pure).toBe(true)
  expect(cold.getSyncView(computeBlobDagHash(unused))).toBeNull()
  expect(cold.getSyncView(computeBlobDagHash(archive.subarray(131072)))).toBeNull()
  expect(actual).toEqual(await run(source, 'read'))
})
