import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { PROC_TMP_FORMAT, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { linksIn } from './wasi-proc-v3-test-fixture.js'

// A resident process's own /tmp (docs/WASI_PROCESSES.md#a-resident-processs-tmp): never on the drive,
// kept in its checkpoint across slices, and held to the descriptor's memory cap.

const CAP = 256 * 1024
const openAt = (path: number, length: number, oflags: number, out: number) =>
  `(call $open (i32.const 3) (i32.const 0) (i32.const ${path}) (i32.const ${length}) (i32.const ${oflags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const ${out}))`
/** Write `len` bytes from `ptr` to the descriptor stored at `fdAt`: the errno. */
const writeTo = (fdAt: number, ptr: number, len: number) =>
  `(block (result i32) (i32.store (i32.const 8) (i32.const ${ptr})) (i32.store (i32.const 12) (i32.const ${len}))
    (call $write (i32.load (i32.const ${fdAt})) (i32.const 8) (i32.const 1) (i32.const 16)))`

/**
 * Slice 1: makes /tmp/d, writes "hello tmp" to /tmp/d/x, prints the root's entries and HOME, and
 * waits. Slice 2: reads /tmp/d/x back and prints it; a write that would take /tmp past its cap
 * gets ENOSPC and writes nothing, one that fits is kept; removes the file, which is then gone.
 */
const PROGRAM = (() => {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_readdir" (func $dir (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "environ_sizes_get" (func $envSizes (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "environ_get" (func $env (param i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 4)
    (data (i32.const 100) "tmp/d")
    (data (i32.const 120) "tmp/d/x")
    (data (i32.const 140) "tmp/big")
    (data (i32.const 160) "hello tmp")
    (data (i32.const 180) "|")
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $is (param $ok i32) (if (i32.eqz (local.get $ok)) (then (unreachable))))
    (func $print (param $ptr i32) (param $len i32)
      (i32.store (i32.const 8) (local.get $ptr)) (i32.store (i32.const 12) (local.get $len))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
    (func (export "_start")
      (call $ok (call $mkdir (i32.const 3) (i32.const 100) (i32.const 5)))
      (call $ok ${openAt(120, 7, 9, 0)})
      (call $ok ${writeTo(0, 160, 9)})
      (call $ok (call $close (i32.load (i32.const 0))))
      ;; The root's entries, as fd_readdir gives them, then the environment
      (call $ok ${openAt(180, 0, 2, 4)})
      (call $ok (call $dir (i32.load (i32.const 4)) (i32.const 1024) (i32.const 512) (i64.const 0) (i32.const 20)))
      (call $print (i32.const 1024) (i32.load (i32.const 20)))
      (call $print (i32.const 180) (i32.const 1))
      (call $ok (call $envSizes (i32.const 24) (i32.const 28)))
      (call $ok (call $env (i32.const 2048) (i32.const 4096)))
      (call $print (i32.const 4096) (i32.load (i32.const 28)))
      (call $print (i32.const 180) (i32.const 1))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      ;; Resumed: the file is there
      (call $ok ${openAt(120, 7, 0, 0)})
      (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 64))
      (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
      (call $print (i32.const 512) (i32.load (i32.const 16)))
      ;; Past the cap: ENOSPC, nothing written; within it: kept
      (call $ok ${openAt(140, 7, 9, 0)})
      (call $is (i32.eq ${writeTo(0, 0, CAP)} (i32.const 51)))
      (call $ok (call $stat (i32.const 3) (i32.const 0) (i32.const 140) (i32.const 7) (i32.const 256)))
      (call $is (i64.eqz (i64.load (i32.const 288))))
      (call $ok ${writeTo(0, 0, 1000)})
      (call $ok (call $stat (i32.const 3) (i32.const 0) (i32.const 140) (i32.const 7) (i32.const 256)))
      (call $is (i64.eq (i64.load (i32.const 288)) (i64.const 1000)))
      ;; Removed, it is gone
      (call $ok (call $unlink (i32.const 3) (i32.const 120) (i32.const 7)))
      (call $is (i32.eq ${openAt(120, 7, 0, 0)} (i32.const 44))))
  )`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

/**
 * Renames and rmdirs, each errno printed as one byte (a `|` ends them): a file renamed while open
 * (the descriptor follows it), a rename that is gone, two across /tmp and the drive (EXDEV), a
 * directory's subtree moved, one into itself, rmdirs of a non-empty directory, a file, an empty one
 * (twice), a drive rename and a drive rmdir (non-empty, then emptied), the /tmp root, and a drive
 * directory's rename, which a run without a drive tree cannot stage. Waits,
 * then prints the renamed /tmp file and the renamed drive file.
 */
const RENAMES = (() => {
  const code = (call: string) => `(call $code ${call})`
  const rename = (from: [number, number], to: [number, number]) =>
    `(call $rename (i32.const 3) (i32.const ${from[0]}) (i32.const ${from[1]}) (i32.const 3) (i32.const ${to[0]}) (i32.const ${to[1]}))`
  const rmdir = ([at, len]: [number, number]) => `(call $rmdir (i32.const 3) (i32.const ${at}) (i32.const ${len}))`
  const A: [number, number] = [100, 5], B: [number, number] = [110, 5], D: [number, number] = [120, 5]
  const E: [number, number] = [140, 5], M: [number, number] = [160, 5], N: [number, number] = [170, 5]
  const C: [number, number] = [180, 5], D2: [number, number] = [190, 6], K: [number, number] = [200, 5]
  const EG: [number, number] = [210, 7], TMP: [number, number] = [240, 3]
  const printFile = (at: number, len: number) => `(call $ok ${openAt(at, len, 0, 0)})
      (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 64))
      (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
      (call $print (i32.const 512) (i32.load (i32.const 16)))`
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 100) "tmp/a")
    (data (i32.const 110) "tmp/b")
    (data (i32.const 120) "tmp/d")
    (data (i32.const 130) "tmp/d/f")
    (data (i32.const 140) "tmp/e")
    (data (i32.const 150) "tmp/e/f")
    (data (i32.const 160) "mnt/m")
    (data (i32.const 170) "mnt/n")
    (data (i32.const 180) "tmp/c")
    (data (i32.const 190) "tmp/d2")
    (data (i32.const 200) "mnt/k")
    (data (i32.const 210) "tmp/e/g")
    (data (i32.const 220) "hello")
    (data (i32.const 230) "|")
    (data (i32.const 240) "tmp")
    (data (i32.const 250) "mnt/k/x")
    (data (i32.const 260) "mnt/q")
    (data (i32.const 270) "mnt/r")
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $print (param $ptr i32) (param $len i32)
      (i32.store (i32.const 8) (local.get $ptr)) (i32.store (i32.const 12) (local.get $len))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
    (func $code (param $rc i32) (i32.store8 (i32.const 40) (local.get $rc)) (call $print (i32.const 40) (i32.const 1)))
    (func (export "_start")
      (call $ok (call $mkdir (i32.const 3) (i32.const 120) (i32.const 5)))
      (call $ok ${openAt(100, 5, 9, 0)})
      (call $ok ${writeTo(0, 220, 3)})
      ${code(rename(A, B))}
      (call $ok ${writeTo(0, 223, 2)})
      (call $ok (call $close (i32.load (i32.const 0))))
      ${code(rename(A, C))}
      ${code(rename(B, M))}
      (call $ok ${openAt(160, 5, 9, 0)})
      (call $ok ${writeTo(0, 220, 5)})
      (call $ok (call $close (i32.load (i32.const 0))))
      ${code(rename(M, C))}
      (call $ok ${openAt(130, 7, 9, 0)})
      (call $ok (call $close (i32.load (i32.const 0))))
      ${code(rename(D, E))}
      ${code(openAt(130, 7, 0, 4))}
      ${code(openAt(150, 7, 0, 4))}
      ${code(rename(E, EG))}
      ${code(rmdir(E))}
      ${code(rmdir(B))}
      (call $ok (call $mkdir (i32.const 3) (i32.const 190) (i32.const 6)))
      ${code(rmdir(D2))}
      ${code(rmdir(D2))}
      ${code(rename(M, N))}
      ${code(openAt(160, 5, 0, 4))}
      (call $ok (call $mkdir (i32.const 3) (i32.const 200) (i32.const 5)))
      (call $ok ${openAt(250, 7, 9, 0)})
      (call $ok (call $close (i32.load (i32.const 0))))
      ${code(rmdir(K))}
      (call $ok (call $unlink (i32.const 3) (i32.const 250) (i32.const 7)))
      ${code(rmdir(K))}
      ${code(rmdir(TMP))}
      (call $ok (call $mkdir (i32.const 3) (i32.const 260) (i32.const 5)))
      ${code(rename([260, 5], [270, 5]))}
      (call $print (i32.const 230) (i32.const 1))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      ${printFile(110, 5)}
      ${printFile(170, 5)})
  )`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

/** The names in a buffer of WASI dirents. */
function direntNames(bytes: Uint8Array): string[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const names: string[] = []
  for (let at = 0; at + 24 <= bytes.byteLength;) {
    const length = view.getUint32(at + 16, true)
    names.push(decodeUtf8(bytes.subarray(at + 24, at + 24 + length)))
    at += 24 + length
  }
  return names
}

interface Output { status?: string; checkpointRoot?: string; stdout?: string; cumulativeFuelUsed?: string; exitCode?: number; rejected?: string; commands?: unknown[] }

async function setup(wasm = PROGRAM) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm, {
    allowWasi: true, maxMemoryBytes: CAP, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: CAP, maxFuel: 1_000_000 } as const
  const step = (on: ContentAddressedStore) => async (quantum: Record<string, JsonValue> = {}) => (await executeWasiProcV3({
    cas: on, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', ...quantum } },
  })).output as Output
  /** A restored replica: the same store through a new handle, with nothing remembered. */
  const cold = () => { clearPureWasiProcV3Memo(); return step(new ContentAddressedStore({ store })) }
  return { cas, run: step(cas), cold }
}
const GO = [{ kind: 'message', data: 'go' }]
const checkpointOf = async (cas: ContentAddressedStore, root: string) =>
  JSON.parse(decodeUtf8((await cas.get(root.slice('cas:sha256-'.length), 'public'))!.bytes)) as { tmpRoot?: string; wasiState?: unknown }

describe('a resident process\'s /tmp', () => {
  it('keeps a file written in one slice for the next, in the checkpoint and never on the drive', async () => {
    const { cas, run } = await setup()
    const first = await run()
    expect(first).toMatchObject({ status: 'suspended' })
    const [listing, env] = first.stdout!.split('|')
    // The root lists /tmp beside the drive; HOME is /tmp
    expect(direntNames(utf8(listing!))).toEqual(['mnt', 'tmp'])
    expect(env!.split('\0')).toContain('HOME=/tmp')
    expect(first.commands ?? []).toEqual([])
    // The checkpoint links /tmp; the file's bytes are a blob of it, not inline in the host state
    const ckpt = await checkpointOf(cas, first.checkpointRoot!)
    expect(ckpt.tmpRoot).toBeDefined()
    expect(ckpt.tmpRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    const tmp = JSON.parse(decodeUtf8((await cas.get(ckpt.tmpRoot!.slice('cas:sha256-'.length), 'public'))!.bytes)) as { format: string; dirs: unknown[]; files: [string, number, string, number, number][] }
    expect(tmp).toMatchObject({ format: PROC_TMP_FORMAT, dirs: [['/d', expect.any(Number)]], files: [['/d/x', expect.any(Number), expect.any(String), 9, 9]] })
    expect(JSON.stringify(ckpt.wasiState)).not.toContain(btoa('hello tmp'))

    const second = await run({ checkpointRoot: first.checkpointRoot!, deliveries: GO })
    expect(second).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(second.stdout!.endsWith('hello tmp')).toBe(true)
    expect(second.commands ?? []).toEqual([])
  })

  it('reads the same /tmp on a restored replica, and charges the same fuel as a run that never stopped', async () => {
    const { run, cold } = await setup()
    const first = await run()
    const warm = await run({ checkpointRoot: first.checkpointRoot!, deliveries: GO })
    expect(await cold()({ checkpointRoot: first.checkpointRoot!, deliveries: GO })).toEqual(warm)
    // Delivered before it waits, the program runs whole in one step. Cut into small fuel slices,
    // each resumed on a restored replica from the last one's checkpoint (/tmp included), it prints
    // the same and is charged the same fuel: restoring /tmp costs nothing
    const whole = await run({ deliveries: GO })
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0 })
    let state = await cold()({ deliveries: GO, quantumFuel: 40 })
    let slices = 1
    for (; state.status === 'suspended' && slices < 200; slices++) state = await cold()({ checkpointRoot: state.checkpointRoot!, quantumFuel: 40 })
    expect(slices).toBeGreaterThan(3)
    expect(state).toMatchObject({ status: 'exited', exitCode: 0 })
    expect([state.stdout, state.cumulativeFuelUsed]).toEqual([whole.stdout, whole.cumulativeFuelUsed])
  })

  it('takes HOME from the process\'s environment when it names one', async () => {
    const { run } = await setup()
    const first = await run({ env: { HOME: '/mnt/home' } })
    const env = first.stdout!.split('|')[1]!.split('\0')
    expect(env).toContain('HOME=/mnt/home')
    expect(env).not.toContain('HOME=/tmp')
  })

  it('resizes a compiler output without moving its offset, past the temporary budget too, which holes do not count toward', async () => {
    const module = binaryen.parseText(`(module
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $size (param i32 i64) (result i32)))
      (import "wasi_snapshot_preview1" "fd_tell" (func $tell (param i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_pread" (func $read (param i32 i32 i32 i64 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_link" (func $link (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_symlink" (func $sym (param i32 i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 100) "tmp/a")
      (func (export "_start") (local $f i32)
        (drop ${openAt(100, 5, 1, 24)})
        (local.set $f (i32.load (i32.const 24)))
        (drop ${writeTo(24, 100, 5)})
        (i32.store8 (i32.const 32) (call $size (local.get $f) (i64.const 2)))
        (i32.store8 (i32.const 33) (call $size (local.get $f) (i64.const 4)))
        (i32.store8 (i32.const 34) (call $size (local.get $f) (i64.const ${CAP + 1})))
        (i32.store8 (i32.const 35) (call $size (local.get $f) (i64.const -1)))
        (i32.store8 (i32.const 36) (call $size (i32.const 1) (i64.const 2)))
        (i32.store8 (i32.const 37) (call $link (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 5) (i32.const 3) (i32.const 100) (i32.const 5)))
        (i32.store8 (i32.const 38) (call $sym (i32.const 100) (i32.const 5) (i32.const 3) (i32.const 100) (i32.const 5)))
        (drop (call $tell (local.get $f) (i32.const 39)))
        (i32.store (i32.const 8) (i32.const 40)) (i32.store (i32.const 12) (i32.const 5))
        (drop (call $read (local.get $f) (i32.const 8) (i32.const 1) (i64.const 0) (i32.const 44)))
        (i32.store (i32.const 20) (i32.const 1))
        (drop ${writeTo(20, 32, 13)})))`)
    const bytes = module.emitBinary()
    module.dispose()
    const { run, cold } = await setup(bytes)
    const result = await run()
    expect([...utf8(result.stdout!)]).toEqual([0, 0, 0, 28, 8, 52, 52, 5, 116, 109, 0, 0, 5])
    expect(result.commands ?? []).toEqual([])
    expect(await cold()()).toEqual(result)
  })

  it('accepts timestamp hints for existing temporary build paths only and keeps their times zero', async () => {
    const module = binaryen.parseText(`(module
      (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_filestat_set_times" (func $touch (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 100) "tmp/d")
      (data (i32.const 120) "mnt/d")
      (func $set (param $ptr i32) (param $flags i32) (result i32)
        (call $touch (i32.const 3) (i32.const 1) (local.get $ptr) (i32.const 5) (i64.const 42) (i64.const 44) (local.get $flags)))
      (func (export "_start")
        (i32.store8 (i32.const 32) (call $set (i32.const 100) (i32.const 10)))
        (drop (call $mkdir (i32.const 3) (i32.const 100) (i32.const 5)))
        (i32.store8 (i32.const 33) (call $set (i32.const 100) (i32.const 10)))
        (i32.store8 (i32.const 34) (call $set (i32.const 100) (i32.const 5)))
        (i32.store8 (i32.const 35) (call $set (i32.const 100) (i32.const 3)))
        (i32.store8 (i32.const 36) (call $set (i32.const 120) (i32.const 10)))
        (i32.store8 (i32.const 37) (call $stat (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 5) (i32.const 256)))
        (i32.store8 (i32.const 38) (i64.eqz (i64.load (i32.const 304))))
        (i32.store (i32.const 8) (i32.const 32)) (i32.store (i32.const 12) (i32.const 7))
        (drop (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16)))))`)
    const bytes = module.emitBinary()
    module.dispose()
    const { run, cold } = await setup(bytes)
    const result = await run()
    expect([...utf8(result.stdout!)]).toEqual([44, 0, 0, 28, 58, 0, 1])
    expect(result.commands ?? []).toEqual([])
    expect(await cold()()).toEqual(result)
  })

  it('resumes a large temporary build directory and refuses oversized metadata', async () => {
    const { cas, run, cold } = await setup()
    const first = await run()
    const ckpt = await checkpointOf(cas, first.checkpointRoot!)
    const blob = await putBlobDag(cas, utf8('hello tmp'), 'public')
    const ref = casRef(blob.hash)
    const ino = 2 ** 30
    const files = Array.from({ length: 1800 }, (_, i) => ['/d/pkg' + String(i).padStart(4, '0'), ino + i + 2, ref, 9, 9])
    const encoded = utf8(canonicalJson({
      format: PROC_TMP_FORMAT, nextIno: ino + files.length + 2, dirs: [['/d', ino]], files: [...files, ['/d/x', ino + 1, ref, 9, 9]],
    }, { maxBytes: 1024 * 1024, maxNodes: 65536, maxDepth: 32 }))
    expect(encoded.length).toBeGreaterThan(171477)
    const checkpoint = async (data: Uint8Array) => {
      const tmpRoot = casRef(await cas.put(data, [blob.hash], 'public'))
      const text = canonicalJson({ ...ckpt, tmpRoot } as unknown as JsonValue)
      return casRef(await cas.put(utf8(text), linksIn(text), 'public'))
    }
    const root = await checkpoint(encoded)
    const waiting = await cold()({ checkpointRoot: root })
    expect(waiting.status).toBe('suspended')
    expect((await checkpointOf(cas, waiting.checkpointRoot!)).tmpRoot).toBe(casRef(await cas.put(encoded, [blob.hash], 'public')))
    const resume = { checkpointRoot: waiting.checkpointRoot!, deliveries: GO }
    const warm = await run(resume)
    expect(warm.stdout?.endsWith('hello tmp')).toBe(true)
    expect(await cold()(resume)).toEqual(warm)
    const oversized = await checkpoint(utf8(JSON.stringify({ dirs: [], files: [], format: PROC_TMP_FORMAT, nextIno: ino, pad: 'x'.repeat(1024 * 1024) })))
    expect(await cold()({ checkpointRoot: oversized, deliveries: GO })).toEqual({ rejected: 'wasi:invalid_checkpoint' })
  })

  it('refuses a checkpoint whose /tmp is malformed or holds more than the cap', async () => {
    const { cas, run } = await setup()
    const first = await run()
    const ckpt = await checkpointOf(cas, first.checkpointRoot!)
    expect(ckpt.tmpRoot).toBeDefined()
    const tmp = JSON.parse(decodeUtf8((await cas.get(ckpt.tmpRoot!.slice('cas:sha256-'.length), 'public'))!.bytes)) as { files: [string, number, string, number, number][] }
    const blob = await putBlobDag(cas, utf8('hello tmp'), 'public')
    const forge = async (node: Record<string, JsonValue>, links = [blob.hash]) => {
      const tmpRoot = casRef(await cas.put(utf8(canonicalJson(node)), links, 'public'))
      const text = canonicalJson({ ...ckpt, tmpRoot } as unknown as JsonValue), root = casRef(await cas.put(utf8(text), linksIn(text), 'public'))
      return run({ checkpointRoot: root, deliveries: GO })
    }
    const base = { format: PROC_TMP_FORMAT, nextIno: 2 ** 30 + 2, dirs: [['/d', 2 ** 30]] }
    // The node as stored resumes
    expect(await forge({ ...base, files: [['/d/x', 2 ** 30 + 1, casRef(blob.hash), 9, 9]] })).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(tmp.files[0]![2]).toBe(casRef(blob.hash))
    const invalid = { rejected: 'wasi:invalid_checkpoint' }
    // More than the cap, a file in no directory, a blob it does not link
    expect(await forge({ ...base, files: [['/d/x', 2 ** 30 + 1, casRef(blob.hash), CAP + 1, CAP + 1]] })).toEqual(invalid)
    expect(await forge({ ...base, files: [['/e/x', 2 ** 30 + 1, casRef(blob.hash), 9, 9]] })).toEqual(invalid)
    expect(await forge({ ...base, files: [['/d/x', 2 ** 30 + 1, casRef(blob.hash), 9, 9]] }, [])).toEqual(invalid)
  })
})

describe('renames and rmdirs in a resident process', () => {
  // 0 ok, 2 EACCES, 28 EINVAL, 44 ENOENT, 52 ENOSYS (a drive directory without a drive tree), 54 ENOTDIR,
  // 55 ENOTEMPTY, 75 EXDEV
  const CODES = [0, 44, 75, 75, 0, 44, 0, 28, 55, 54, 0, 44, 0, 44, 55, 0, 2, 52]

  it('renames within /tmp and on the drive, never across them, and removes only empty directories', async () => {
    const { run, cold } = await setup(RENAMES)
    const first = await run()
    expect(first).toMatchObject({ status: 'suspended' })
    expect([...utf8(first.stdout!.split('|')[0]!)]).toEqual(CODES)
    // The drive gets the renamed file alone: the old name, the directory made and removed, and the
    // file made and removed in it stage nothing
    const staged = JSON.stringify(first.commands ?? [])
    expect(staged).toContain('"/n"')
    for (const gone of ['"/m"', '"/k"', '"/k/x"']) expect(staged).not.toContain(gone)
    // The renamed files, written through an open descriptor that followed the rename, come back
    // on a restored replica as on this one
    const warm = await run({ checkpointRoot: first.checkpointRoot!, deliveries: GO })
    expect(warm).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(warm.stdout!.endsWith('|hellohello')).toBe(true)
    expect(await cold()({ checkpointRoot: first.checkpointRoot!, deliveries: GO })).toEqual(warm)
  })

  it('charges a run cut into fuel slices on restored replicas the same as one that never stopped', async () => {
    const { run, cold } = await setup(RENAMES)
    const whole = await run({ deliveries: GO })
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0 })
    let state = await cold()({ deliveries: GO, quantumFuel: 40 })
    let slices = 1
    for (; state.status === 'suspended' && slices < 400; slices++) state = await cold()({ checkpointRoot: state.checkpointRoot!, quantumFuel: 40 })
    expect(slices).toBeGreaterThan(3)
    expect(state).toMatchObject({ status: 'exited', exitCode: 0 })
    expect([state.stdout, state.cumulativeFuelUsed]).toEqual([whole.stdout, whole.cumulativeFuelUsed])
  })
})
