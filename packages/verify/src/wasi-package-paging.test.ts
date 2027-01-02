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

it('dispatches a root bin, merges env overrides, reads its library, and asks the store nothing when it runs again', async () => {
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
  let asked = 0
  const cold = new ContentAddressedStore({ store: new Proxy(store, { get(target, key) {
    const value: unknown = Reflect.get(target, key, target)
    if (typeof value !== 'function') return value
    return (...args: unknown[]): unknown => {
      asked++
      return (value as (...a: unknown[]) => unknown).apply(target, args)
    }
  } }) })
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
    stdout: 'LANG=POSIX\0PYTHONHOME=/pkg/python3\0',
  })
  const actual = await run(cold, 'read')
  expect(actual.output).toMatchObject({ exitCode: 0, stdout: 'AABB', commands: [] })
  expect(actual.reads.pure).toBe(true)
  expect(actual).toEqual(await run(source, 'read'))
  // What a run read stays for the next one
  asked = 0
  expect(await run(cold, 'read')).toEqual(actual)
  expect(asked).toBe(0)
})

it('exposes deterministic character devices and stages a single write after preallocation and appends', async () => {
  const wasm = compile(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_filestat_get" (func $stat (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_allocate" (func $allocate (param i32 i64 i64) (result i32)))
    (import "wasi_snapshot_preview1" "fd_fdstat_set_flags" (func $flags (param i32 i32) (result i32)))
    (memory (export "memory") 1 2)
    (data (i32.const 512) "/dev/null/dev/zero/dev/full/dev/stdout/mnt/out")
    (data (i32.const 256) "TEXT")
    (func $file (param $start i32) (param $size i32) (result i32)
      (if (call $open (i32.const 3) (i32.const 0) (local.get $start) (local.get $size)
            (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 16)) (then (unreachable)))
      (i32.load (i32.const 16)))
    (func $send (param $fd i32) (result i32)
      (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (func (export "_start") (local $fd i32) (local $count i32)
      (i32.store (i32.const 0) (i32.const 256))
      (i32.store (i32.const 4) (i32.const 4))
      (local.set $fd (call $file (i32.const 512) (i32.const 9)))
      (if (call $send (local.get $fd)) (then (unreachable)))
      (if (i32.ne (i32.load (i32.const 8)) (i32.const 4)) (then (unreachable)))
      (if (call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)) (then (unreachable)))
      (if (i32.load (i32.const 8)) (then (unreachable)))
      (if (i32.ne (call $send (call $file (i32.const 530) (i32.const 9))) (i32.const 51)) (then (unreachable)))
      (if (call $send (call $file (i32.const 539) (i32.const 11))) (then (unreachable)))
      (local.set $fd (call $file (i32.const 550) (i32.const 8)))
      (if (call $allocate (local.get $fd) (i64.const 0) (i64.const 2)) (then (unreachable)))
      (if (call $flags (local.get $fd) (i32.const 1)) (then (unreachable)))
      (loop $again
        (if (call $send (local.get $fd)) (then (unreachable)))
        (local.set $count (i32.add (local.get $count) (i32.const 1)))
        (br_if $again (i32.lt_u (local.get $count) (i32.const 257))))
      (local.set $fd (call $file (i32.const 521) (i32.const 9)))
      (if (call $stat (local.get $fd) (i32.const 64)) (then (unreachable)))
      (if (i32.ne (i32.load8_u (i32.const 80)) (i32.const 2)) (then (unreachable)))
      (if (call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)) (then (unreachable)))
      (if (i32.ne (i32.load (i32.const 8)) (i32.const 4)) (then (unreachable)))
      (if (i32.load (i32.const 256)) (then (unreachable)))))`)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = await putPackageDag(cas, {
    runtime: WASI_PROC_V3_PROFILE, files: { 'bin/dev.wasm': wasm }, tool: { bin: { dev: 'bin/dev.wasm' } },
  })
  const run = () => executeWasiProcV3({
    cas, partition: 'public', inputs: { args: ['dev'] }, context: {},
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: program.ref,
      maxFuel: 1_000_000, maxMemoryBytes: 131072,
    },
  })
  const result = await run()
  expect(result.output).toMatchObject({
    stdout: 'TEXT', stderr: '', exitCode: 0,
    commands: [{
      command: 'writeFile',
      arguments: { path: '/out', base64: Buffer.from('\0\0' + 'TEXT'.repeat(257)).toString('base64') },
    }, { command: 'utimes', arguments: { times: { '/out': expect.any(String) } } }],
  })
  expect(await run()).toEqual(result)
})

it('fills a partial dirent header and resumes at the last complete cookie', async () => {
  const wasm = compile(`(module
    (import "wasi_snapshot_preview1" "fd_readdir" (func $scan (param i32 i32 i32 i64 i32) (result i32)))
    (memory (export "memory") 1 2)
    (func (export "_start")
      ;; The first root entry (bin) is 27 bytes. Leave eight bytes of the next header.
      (i32.store8 (i32.const 99) (i32.const 123))
      (if (call $scan (i32.const 3) (i32.const 64) (i32.const 35) (i64.const 0) (i32.const 0)) (then (unreachable)))
      (if (i32.ne (i32.load (i32.const 0)) (i32.const 35)) (then (unreachable)))
      (if (i64.ne (i64.load (i32.const 91)) (i64.const 2)) (then (unreachable)))
      (if (i32.ne (i32.load8_u (i32.const 99)) (i32.const 123)) (then (unreachable)))
      (if (call $scan (i32.const 3) (i32.const 128) (i32.const 256) (i64.load (i32.const 64)) (i32.const 0)) (then (unreachable)))
      (if (i32.ne (i32.load (i32.const 0)) (i32.const 190)) (then (unreachable)))
      (if (i64.ne (i64.load (i32.const 128)) (i64.const 2)) (then (unreachable)))
      (if (i32.ne (i32.load8_u (i32.const 152)) (i32.const 100)) (then (unreachable)))))`)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = await putPackageDag(cas, {
    runtime: WASI_PROC_V3_PROFILE, files: { 'bin/ls.wasm': wasm }, tool: { bin: { ls: 'bin/ls.wasm' } },
  })
  const result = await executeWasiProcV3({
    cas, partition: 'public', inputs: { args: ['ls'] }, context: {},
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: program.ref,
      maxFuel: 100_000, maxMemoryBytes: 131072,
    },
  })
  expect(result.output).toMatchObject({ exitCode: 0, commands: [] })
})
