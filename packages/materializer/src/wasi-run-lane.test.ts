import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, putPackageDag, type CasPartition } from '@chronolog/records'
import { clearPureWasiProcV3Memo, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor } from './wasi-proc-v3.js'
import { createWasiRunLane } from './wasi-run-lane.js'
import { serveWasiRunWorker } from './wasi-run-serve.js'

// A run lane's runs share the content its worker loaded (docs/WASI_PROCESSES.md): a one-shot
// program that reads a 20 MB package runs again without the worker fetching or checking any of it
// again, while the session's store is the same and has deleted nothing.

const BIG = 20 * 1024 * 1024

/** Reads /pkg/data/big to its end and prints `read`. */
const PROGRAM = (() => {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2)
    (data (i32.const 100) "pkg/data/big")
    (data (i32.const 120) "read")
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func (export "_start")
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 12) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (i32.store (i32.const 8) (i32.const 65536)) (i32.store (i32.const 12) (i32.const 65536))
      (loop $more
        (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
        (br_if $more (i32.load (i32.const 16))))
      (i32.store (i32.const 8) (i32.const 120)) (i32.store (i32.const 12) (i32.const 4))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16)))))`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

/** A lane whose workers run on this thread (`serveWasiRunWorker` behind a message boundary). */
function inProcessLane() {
  return createWasiRunLane(() => {
    let toSession: (message: unknown) => void = () => {}
    let toWorker: (message: unknown) => void = () => {}
    serveWasiRunWorker({ postMessage: message => { queueMicrotask(() => { toSession(message) }) }, onMessage: listener => { toWorker = listener } })
    return {
      postMessage: message => { queueMicrotask(() => { toWorker(message) }) },
      onMessage: listener => { toSession = listener },
      onError() {},
      terminate() {},
    }
  })
}

describe('a run lane', () => {
  it("runs a program again on the content its worker loaded, until the session's store changes", async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const big = new Uint8Array(BIG)
    for (let at = 0; at < BIG; at += 65_536) crypto.getRandomValues(big.subarray(at, at + 65_536))
    const pkg = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { big } })
    const descriptor: WasiProcV3Descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(await cas.put(PROGRAM, [], 'public')),
      packages: { data: pkg.ref }, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 100_000_000,
    }
    // What the worker asks the session's store for
    let fetched = 0
    const getStoredMany = cas.getStoredMany.bind(cas)
    cas.getStoredMany = async (requests: readonly { readonly hash: string; readonly partition: CasPartition }[]) => {
      fetched += requests.length
      return getStoredMany(requests)
    }
    const getRaw = cas.getRaw.bind(cas)
    cas.getRaw = async (hash: string, partition?: CasPartition | 'any') => {
      fetched++
      return getRaw(hash, partition)
    }
    const lane = inProcessLane()
    const run = async () => {
      clearPureWasiProcV3Memo()
      fetched = 0
      const { output } = await lane.run({ cas, descriptor, inputs: {}, context: {}, partition: 'public' }, new AbortController().signal)
      expect(output).toMatchObject({ stdout: 'read', exitCode: 0 })
      return fetched
    }
    try {
      expect(await run()).toBeGreaterThan(BIG / 65_536)
      expect(await run()).toBe(0)
      // A store that deleted something: the next run reads it again
      expect(await cas.deleteNodes([await cas.put(new Uint8Array([1]), [], 'public')], 'public')).toBe(1)
      expect(await run()).toBeGreaterThan(BIG / 65_536)
      expect(await run()).toBe(0)
    } finally { lane.close() }
  })

  it('ends a proof that waits for another at once, and makes those after it', async () => {
    const workers: { asked: number[]; prove: () => void; ended: boolean }[] = []
    const lane = createWasiRunLane(() => {
      let toSession: (message: unknown) => void = () => {}
      const worker = { asked: [] as number[], prove: () => { toSession({ t: 'proved', value: worker.asked[0] }) }, ended: false }
      workers.push(worker)
      return {
        postMessage: message => { worker.asked.push((message as { asked: Uint8Array }).asked[0]!) },
        onMessage: listener => { toSession = listener; queueMicrotask(() => { listener({ t: 'ready' }) }) },
        onError() {},
        terminate() { worker.ended = true },
      }
    })
    const settled = () => new Promise(resolve => { setTimeout(resolve, 0) })
    const stop = new AbortController(), signal = new AbortController().signal
    const first = lane.prove(new Uint8Array([1]), signal), second = lane.prove(new Uint8Array([2]), stop.signal), third = lane.prove(new Uint8Array([3]), signal)
    await settled()
    stop.abort(new Error('enough'))
    await expect(second).rejects.toThrow('enough')
    await expect(lane.prove(new Uint8Array([4]), stop.signal)).rejects.toThrow('enough')
    expect(workers.map(({ asked, ended }) => ({ asked, ended }))).toEqual([{ asked: [1], ended: false }])
    workers[0]!.prove()
    expect(await first).toBe(1)
    await settled()
    // No worker was started for the one that was given up
    expect(workers.map(({ asked, ended }) => ({ asked, ended }))).toEqual([{ asked: [1], ended: true }, { asked: [3], ended: false }])
    workers[1]!.prove()
    expect(await third).toBe(3)
    lane.close()
  })
})
