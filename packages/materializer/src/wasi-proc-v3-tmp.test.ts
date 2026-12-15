import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { PROC_TMP_FORMAT, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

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
    (memory (export "memory") 1)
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

async function setup() {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(PROGRAM, {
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
    expect(ckpt.tmpRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    const tmp = JSON.parse(decodeUtf8((await cas.get(ckpt.tmpRoot!.slice('cas:sha256-'.length), 'public'))!.bytes)) as { format: string; dirs: unknown[]; files: [string, number, string, number][] }
    expect(tmp).toMatchObject({ format: PROC_TMP_FORMAT, dirs: [['/d', expect.any(Number)]], files: [['/d/x', expect.any(Number), expect.any(String), 9]] })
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

  it('refuses a checkpoint whose /tmp is malformed or holds more than the cap', async () => {
    const { cas, run } = await setup()
    const first = await run()
    const ckpt = await checkpointOf(cas, first.checkpointRoot!)
    const tmp = JSON.parse(decodeUtf8((await cas.get(ckpt.tmpRoot!.slice('cas:sha256-'.length), 'public'))!.bytes)) as { files: [string, number, string, number][] }
    const blob = await putBlobDag(cas, utf8('hello tmp'), 'public')
    const forge = async (node: Record<string, JsonValue>, links = [blob.hash]) => {
      const tmpRoot = casRef(await cas.put(utf8(canonicalJson(node)), links, 'public'))
      const root = casRef(await cas.put(utf8(canonicalJson({ ...ckpt, tmpRoot } as unknown as JsonValue)), [], 'public'))
      return run({ checkpointRoot: root, deliveries: GO })
    }
    const base = { format: PROC_TMP_FORMAT, nextIno: 2 ** 30 + 2, dirs: [['/d', 2 ** 30]] }
    // The node as stored resumes
    expect(await forge({ ...base, files: [['/d/x', 2 ** 30 + 1, casRef(blob.hash), 9]] })).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(tmp.files[0]![2]).toBe(casRef(blob.hash))
    const invalid = { rejected: 'wasi:invalid_checkpoint' }
    // More than the cap, a file in no directory, a blob it does not link
    expect(await forge({ ...base, files: [['/d/x', 2 ** 30 + 1, casRef(blob.hash), CAP + 1]] })).toEqual(invalid)
    expect(await forge({ ...base, files: [['/e/x', 2 ** 30 + 1, casRef(blob.hash), 9]] })).toEqual(invalid)
    expect(await forge({ ...base, files: [['/d/x', 2 ** 30 + 1, casRef(blob.hash), 9]] }, [])).toEqual(invalid)
  })
})
