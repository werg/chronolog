// Memory that processes share (docs/WASI_PROCESSES.md, "Shared memory"): the same in a one-shot run and in a long-running job,
// however its steps are cut and wherever its processes are kept between them.
import binaryen from 'binaryen'
import { afterEach, describe, expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { PagedFile } from './paged-file.js'
import { SharedMaps, type SharedMap } from './wasi-shared-maps.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

afterEach(() => { clearWarmContinuationInstances() })

/** `$shared`: 4 KiB at 8192 that the processes share, with a lock at 0, a sum at 4 and a word to wait at at 8. */
const program = (body: string, more = ''): Uint8Array => {
  const module = binaryen.parseText(`(module
    (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
    (import "wasi_ext" "map_shared" (func $map (param i32 i32 i32 i32 i64) (result i32)))
    (import "wasi_ext" "map_move" (func $move (param i32 i32 i32) (result i32)))
    (import "wasi_ext" "munmap" (func $unmap (param i32 i32) (result i32)))
    (import "wasi_ext" "mprotect" (func $protect (param i32 i32 i32) (result i32)))
    (import "wasi_ext" "msync" (func $sync (param i32 i32 i32) (result i32)))
    (import "wasi_ext" "futex_wait" (func $wait (param i32 i64) (result i32)))
    (import "wasi_ext" "futex_wake" (func $wake (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_pread" (func $pread (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_pwrite" (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 2)
    (data (i32.const 96) "tmp/f") (data (i32.const 104) "hihi") (data (i32.const 112) "XY")
    (func $put (param $at i32) (param $n i32)
      (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
    (func $num (param $n i32)
      (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 514) (i32.const 32))
      (call $put (i32.const 512) (i32.const 3)))
    (func $ok (param $rc i32) (if (local.get $rc) (then (call $num (local.get $rc)) (call $exit (i32.const 1)))))
    (func $dofork (result i32) (call $ok (call $fork (i32.const 0) (i32.const 32))) (i32.load (i32.const 32)))
    (func $reap (drop (call $waitpid (i32.const -1) (i32.const 36) (i32.const 0))))
    ;; The file /tmp/f with "hihi", at 48
    (func $file
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 96) (i32.const 5) (i32.const 9) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 48)))
      (i32.store (i32.const 0) (i32.const 104)) (i32.store (i32.const 4) (i32.const 4))
      (call $ok (call $write (i32.load (i32.const 48)) (i32.const 0) (i32.const 1) (i32.const 8))))
    (func $shared (call $ok (call $map (i32.const 8192) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0))))
    ${more}
    (func (export "_start") (local $i i32) (local $n i32) ${body}))`)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

const LIMITS = { maxMemoryBytes: 256 * 1024, maxFuel: 1_000_000_000 }

async function oneShot(bytes: Uint8Array): Promise<unknown> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  return (await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: {}, descriptor: {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1, program: casRef(await cas.put(bytes, [], 'public')), ...LIMITS,
  } })).output
}

/** The outputs of a long-running job's steps of `quantumFuel`. */
async function steps(bytes: Uint8Array, quantumFuel: number, memory: 'warm' | 'cold' | 'eager'): Promise<WasiProcV3QuantumOutput[]> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), all: WasiProcV3QuantumOutput[] = []
  const compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: LIMITS.maxMemoryBytes, stackMemoryBytes: 64 * 1024, allowWasi: true, residency: true })
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...LIMITS, program: await putWasmContinuationProgram(cas, compiled, 'public') } as const
  for (let checkpointRoot: string | null = null, timeMs = 1000; all.length < 2000;) {
    if (memory !== 'warm') clearWarmContinuationInstances()
    const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, ...(memory === 'eager' ? { memory } : {}), inputs: { timeMs, elapsedMs: timeMs - 1000, quantum: { entry: '_start', quantumFuel, checkpointRoot } } })
    const step = output as unknown as WasiProcV3QuantumOutput
    all.push(step)
    if (step.status === 'exited') return all
    timeMs += step.waitTimeoutMs ?? 0
    checkpointRoot = step.checkpointRoot!
  }
  throw new Error('the job does not end')
}

async function everywhere(bytes: Uint8Array, stdout: string, exitCode = 0): Promise<void> {
  expect(await oneShot(bytes)).toMatchObject({ exitCode, stdout })
  const whole = (await steps(bytes, 100_000_000, 'warm')).at(-1)
  expect(whole).toMatchObject({ status: 'exited', exitCode, stdout })
  const cut = await steps(bytes, 100, 'warm')
  expect(cut.length).toBeGreaterThan(1)
  // A step's end is no turn's end: it costs nothing and changes nothing
  expect(cut.at(-1)).toMatchObject({ status: 'exited', exitCode, stdout, cumulativeFuelUsed: whole!.cumulativeFuelUsed })
  for (const memory of ['cold', 'eager'] as const) expect(await steps(bytes, 100, memory)).toEqual(cut)
}

describe('memory shared between processes', () => {
  it('keeps a sum right that two processes add to under a lock in it', async () => {
    // The lock's holder lets the other run before it writes what it added
    const adds = `(func $adds (local $i i32) (local $n i32)
      (loop $on
        (block $has (loop $again
          (br_if $has (i32.eqz (i32.load (i32.const 8192))))
          (drop (call $yield)) (br $again)))
        (i32.store (i32.const 8192) (i32.const 1))
        (local.set $n (i32.load (i32.const 8196)))
        (drop (call $yield))
        (i32.store (i32.const 8196) (i32.add (local.get $n) (i32.const 1)))
        (i32.store (i32.const 8192) (i32.const 0))
        (br_if $on (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 20)))))`
    await everywhere(program(`(call $shared)
      (if (i32.eqz (call $dofork)) (then (call $adds) (call $exit (i32.const 0))))
      (call $adds) (call $reap) (call $num (i32.load (i32.const 8196)))`, adds), '40 ')
  })

  it('wakes a process that waits at a word of it, and leaves alone who waits at that address of its own', async () => {
    // The first child waits at a word that it does not share, until its time is over
    await everywhere(program(`(call $shared)
      (if (i32.eqz (call $dofork)) (then
        (call $ok (call $unmap (i32.const 8192) (i32.const 4096)))
        (call $num (call $wait (i32.const 8200) (i64.const 1000000000))) (call $exit (i32.const 0))))
      (if (i32.eqz (call $dofork)) (then
        (call $num (call $wait (i32.const 8200) (i64.const -1))) (call $num (i32.load (i32.const 8200))) (call $exit (i32.const 0))))
      (i32.store (i32.const 8200) (i32.const 7))
      (call $num (call $wake (i32.const 8200) (i32.const 5)))
      (call $reap) (call $reap)`), '01 00 07 02 ')
  })

  it('is one with the file it is of, for reads, writes and a new size, and in the process that made the change', async () => {
    await everywhere(program(`(call $file)
      (call $ok (call $map (i32.const 8192) (i32.const 4096) (i32.const 3) (i32.load (i32.const 48)) (i64.const 0)))
      (if (i32.eqz (call $dofork)) (then (i32.store8 (i32.const 8192) (i32.const 72)) (call $exit (i32.const 0))))
      (call $reap)
      (i32.store8 (i32.const 8193) (i32.const 73)) (i32.store8 (i32.const 8200) (i32.const 90))
      (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 32))
      (call $ok (call $pread (i32.load (i32.const 48)) (i32.const 0) (i32.const 1) (i64.const 0) (i32.const 8)))
      (local.set $n (i32.load (i32.const 8)))
      (call $put (i32.const 600) (local.get $n))
      (i32.store (i32.const 0) (i32.const 112)) (i32.store (i32.const 4) (i32.const 2))
      (call $ok (call $pwrite (i32.load (i32.const 48)) (i32.const 0) (i32.const 1) (i64.const 2) (i32.const 8)))
      (call $put (i32.const 8192) (i32.const 4))`), 'HIhiHIXY')
  })

  it('unmaps, protects and moves a part, and refuses what is no map', async () => {
    await everywhere(program(`(call $ok (call $map (i32.const 8192) (i32.const 12288) (i32.const 3) (i32.const -1) (i64.const 0)))
      (call $ok (call $unmap (i32.const 12288) (i32.const 1)))
      (call $ok (call $protect (i32.const 8192) (i32.const 4096) (i32.const 1)))
      (call $ok (call $move (i32.const 16384) (i32.const 32768) (i32.const 4096)))
      (if (i32.eqz (call $dofork)) (then
        (i32.store (i32.const 8192) (i32.const 1)) (i32.store (i32.const 12288) (i32.const 2)) (i32.store (i32.const 32768) (i32.const 3)) (call $exit (i32.const 0))))
      (call $reap)
      (call $num (i32.load (i32.const 8192))) (call $num (i32.load (i32.const 12288))) (call $num (i32.load (i32.const 32768)))
      (call $num (call $sync (i32.const 12288) (i32.const 4096) (i32.const 4)))
      (call $num (call $map (i32.const 8192) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0)))
      (call $num (call $map (i32.const 8193) (i32.const 4096) (i32.const 3) (i32.const -1) (i64.const 0)))
      (call $num (call $map (i32.const 126976) (i32.const 8192) (i32.const 3) (i32.const -1) (i64.const 0)))
      (call $num (call $map (i32.const 65536) (i32.const 4096) (i32.const 3) (i32.const 1) (i64.const 0)))`), '00 00 03 48 28 28 21 08 ')
  })

  it('has what a process wrote before it crashed', async () => {
    expect(await oneShot(program(`(call $shared)
      (if (i32.eqz (call $dofork)) (then (i32.store (i32.const 8196) (i32.const 9)) (unreachable)))
      (call $reap) (call $num (i32.load (i32.const 8196)))`))).toMatchObject({ exitCode: 0, stdout: '09 ' })
  })
})

describe('SharedMaps', () => {
  /** Processes with 64 KiB each, and what they paid for. */
  function processes(count: number, write?: () => number) {
    const store = { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), partition: 'public' as const, onMissingCas: (): never => { throw new Error('missing') } }
    type File = { kind: string; writable: boolean; content: PagedFile }
    const tables = Array.from({ length: count }, () => new Map<number, SharedMap<File>>()), charged: number[] = []
    const file = (bytes: Uint8Array): File => ({ kind: 'file', writable: true, content: PagedFile.over(bytes, store) })
    const procs = tables.map(table => {
      const memory = new Uint8Array(65_536)
      const maps: SharedMaps<File> = new SharedMaps(table, {
        memory: () => memory, charge: bytes => { charged.push(bytes) }, all: () => tables,
        write: (to, offset, bytes) => write?.() ?? maps.written(to.content, offset, bytes.length, () => { to.content.write(offset, bytes) }),
      })
      return { memory, maps }
    })
    return { procs, file, charged }
  }

  it('merges what two maps of one content changed, each its part, and copies only what others changed', () => {
    const { procs: [a, b], file, charged } = processes(2) as { procs: [ReturnType<typeof processes>['procs'][0], ReturnType<typeof processes>['procs'][0]] } & ReturnType<typeof processes>
    const it = file(new Uint8Array(20_000).fill(1))
    // The second shows more of it, so it is one of its own
    expect([a.maps.map(0, 20_000, 3, it, 0), a.maps.map(24_576, 24_576, 3, it, 0), b.maps.map(4096, 8192, 1, it, 8192)]).toEqual([0, 0, 0])
    a.memory[5] = 2
    a.memory[24_576 + 9000] = 3
    expect(a.maps.give()).toBe(0)
    expect([a.memory[24_576 + 5], a.memory[9000], b.memory[4096 + 808]]).toEqual([2, 3, 1])
    charged.length = 0
    b.maps.take()
    expect([b.memory[4096 + 808], charged]).toEqual([3, [4096]])
    b.maps.take()
    expect(charged).toEqual([4096])
    // Past the file's end a map reads zeros and keeps nothing
    a.memory[20_001] = 9
    expect(a.maps.give()).toBe(0)
    expect(it.content.byteLength).toBe(20_000)
  })

  it('says where a process shows a part of a file already, if it may do there what it asks for', () => {
    const { procs: [a, b], file } = processes(2), it = file(new Uint8Array(20_000)), EXIST = 20
    const where = () => new DataView(a!.memory.buffer).getUint32(24_576, true)
    expect(a!.maps.map(4096, 12_288, 3, it, 4096)).toBe(0)
    for (const [len, prot] of [[12_288, 3], [5000, 1]] as const) {
      a!.memory.fill(0, 24_576, 24_580)
      expect([a!.maps.map(24_576, len, prot, it, 4096), where(), a!.maps.maps.size]).toEqual([EXIST, 4096, 1])
    }
    // Another process, another place in the file, more of it, another file
    expect([b!.maps.map(24_576, 12_288, 3, it, 4096), a!.maps.map(24_576, 4096, 3, it, 0), a!.maps.map(32_768, 16_000, 3, it, 4096), a!.maps.map(53_248, 4096, 3, file(new Uint8Array(9000)), 4096)]).toEqual([0, 0, 0, 0])
    // One that may only read is no answer for who writes
    const read = file(new Uint8Array(4096))
    expect([a!.maps.map(57_344, 4096, 1, read, 0), a!.maps.map(61_440, 4096, 3, read, 0)]).toEqual([0, 0])
  })

  it('says when there is no room for what was written', () => {
    const { procs: [a], file } = processes(1, () => 51)
    expect(a!.maps.map(0, 4096, 3, file(new Uint8Array(4096)), 0)).toBe(0)
    expect(a!.maps.give()).toBe(0)
    a!.memory[1] = 1
    expect(a!.maps.give()).toBe(51)
  })
})
