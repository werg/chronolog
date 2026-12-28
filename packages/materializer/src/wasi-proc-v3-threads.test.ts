// Programs with threads (docs/THREADS.md): written as their toolchains build them, with a shared memory and atomic instructions,
// and run with their threads taking turns in an order that is part of the result.
import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putTreeDag } from '@chronolog/records'
import { wasmCheckpointParts } from './wasm-checkpoint-parts.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

/**
 * `body` has the functions `$thread (param $id i32) (param $arg i32)` and `$main`. `$say` writes a number of two digits,
 * `$start` starts a thread, `$wait` waits while the word at `at` is `is`, and `$done` and `$join` count threads at 48.
 */
function program(body: string): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "env" "memory" (memory 4 8 shared))
    (import "wasi" "thread-spawn" (func $start (param i32) (result i32)))
    (import "wasi_ext" "thread_exit" (func $leave (result i32)))
    (import "wasi_ext" "thread_interrupt" (func $interrupt (param i32) (result i32)))
    (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
    (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (global $own (mut i32) (i32.const 1))
    (data $text "of the data")
    (func $init (memory.init $text (i32.const 200) (i32.const 0) (i32.const 11)) (data.drop $text))
    (start $init)
    ;; Each thread has 64 bytes of its own for its calls
    (func $at (result i32) (i32.add (i32.const 1024) (i32.mul (global.get $own) (i32.const 64))))
    (func $io (param $writes i32) (param $fd i32) (param $from i32) (param $n i32) (result i32)
      (i32.store (call $at) (local.get $from)) (i32.store offset=4 (call $at) (local.get $n))
      (drop (if (result i32) (local.get $writes)
        (then (call $write (local.get $fd) (call $at) (i32.const 1) (i32.add (call $at) (i32.const 8))))
        (else (call $read (local.get $fd) (call $at) (i32.const 1) (i32.add (call $at) (i32.const 8))))))
      (i32.load offset=8 (call $at)))
    (func $say (param $n i32)
      (i32.store8 offset=16 (call $at) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
      (i32.store8 offset=17 (call $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (i32.store8 offset=18 (call $at) (i32.const 32))
      (drop (call $io (i32.const 1) (i32.const 1) (i32.add (call $at) (i32.const 16)) (i32.const 3))))
    (func $wait (param $at i32) (param $is i32)
      (loop $on (if (i32.eq (i32.atomic.load (local.get $at)) (local.get $is)) (then
        (drop (memory.atomic.wait32 (local.get $at) (local.get $is) (i64.const -1))) (br $on)))))
    (func $done (drop (i32.atomic.rmw.add (i32.const 48) (i32.const 1))) (drop (memory.atomic.notify (i32.const 48) (i32.const -1))))
    (func $join (param $threads i32) (local $n i32)
      (loop $on (local.set $n (i32.atomic.load (i32.const 48)))
        (if (i32.lt_u (local.get $n) (local.get $threads)) (then (call $wait (i32.const 48) (local.get $n)) (br $on)))))
    (func $forks (result i32) (drop (call $fork (i32.const 0) (i32.const 52))) (i32.load (i32.const 52)))
    ${body}
    (func (export "wasi_thread_start") (param $id i32) (param $arg i32) (global.set $own (local.get $id)) (call $thread (local.get $id) (local.get $arg)))
    (func (export "_start") (call $main)))`)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

async function run(body: string, maxFuel = 2_000_000_000) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { output } = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: 'posix-processes-v1', program: casRef(await cas.put(program(body), [], 'public')), maxMemoryBytes: 1 << 20, maxFuel },
  })
  return output as { readonly stdout?: string; readonly exitCode?: number; readonly rejected?: string }
}

/** Threads that end in the middle of their calls, the first one too, and one that another gets out of its wait. */
const LEAVES = `
  (func $deep (param $n i32) (if (local.get $n) (then (call $deep (i32.sub (local.get $n) (i32.const 1))) (unreachable))) (call $say (global.get $own)) (call $done) (drop (call $leave)))
  (func $thread (param $id i32) (param $arg i32)
    (if (i32.eq (local.get $arg) (i32.const 1)) (then (call $deep (i32.const 3)) (unreachable)))
    (if (i32.eq (local.get $arg) (i32.const 2)) (then
      ;; Nobody wakes the word. The first interrupt comes before the wait and is not for it
      (call $say (memory.atomic.wait32 (i32.const 40) (i32.const 0) (i64.const -1))) (call $say (i32.const 20)) (call $done) (return)))
    (call $join (i32.const 3)) (call $say (i32.const 30)) (drop (call $leave)) (unreachable))
  (func $main (local $second i32)
    (drop (call $start (i32.const 1)))
    (call $say (call $interrupt (local.tee $second (call $start (i32.const 2)))))
    (drop (call $start (i32.const 3)))
    (drop (call $yield)) (call $say (i32.const 8))
    (call $say (call $interrupt (local.get $second))) (call $say (call $interrupt (i32.const 77)))
    (call $deep (i32.const 2)) (unreachable))`
const LEFT = '00 02 08 00 71 01 00 20 30 '

describe('threads of a program', () => {
  it('end in the middle of their calls, the first before the others, and are got out of a wait', async () => {
    expect(await run(LEAVES)).toMatchObject({ stdout: LEFT, exitCode: 0 })
    // Without others it is the end of the program
    expect(await run('(func $thread (param i32 i32)) (func $main (call $say (i32.const 4)) (drop (call $leave)) (unreachable))')).toMatchObject({ stdout: '04 ', exitCode: 0 })
  })

  it('run after the one that starts them, each with its globals and frames, and wake in the order in which they wait', async () => {
    expect(await run(`
      (func $thread (param $id i32) (param $arg i32) (local $kept i32)
        (local.set $kept (i32.mul (local.get $arg) (i32.const 10)))
        (call $say (local.get $kept))
        (call $wait (i32.const 40) (i32.const 0))
        (call $say (i32.add (local.get $kept) (global.get $own)))
        (call $done))
      (func $main
        (call $say (i32.load8_u (i32.const 200)))
        (drop (call $start (i32.const 1))) (drop (call $start (i32.const 2))) (drop (call $start (i32.const 3)))
        (call $say (i32.const 9))
        (drop (call $yield))
        (call $say (i32.const 8))
        (i32.atomic.store (i32.const 40) (i32.const 1))
        (call $say (memory.atomic.notify (i32.const 40) (i32.const 2)))
        (drop (call $yield))
        (call $say (i32.const 7))
        (call $say (memory.atomic.notify (i32.const 40) (i32.const 9)))
        (call $join (i32.const 3))
        (call $say (global.get $own)))`)).toMatchObject({ stdout: ';1 09 10 20 30 08 02 12 23 07 01 34 01 ', exitCode: 0 })
  })

  it('let the others go on after a turn, when they only look at a word again and again', async () => {
    expect(await run(`
      (func $thread (param $id i32) (param $arg i32)
        (loop $on (br_if $on (i32.eqz (i32.atomic.load (i32.const 40)))))
        (call $say (i32.const 5)) (i32.atomic.store (i32.const 44) (i32.const 1)))
      (func $main
        (drop (call $start (i32.const 0))) (drop (call $yield))
        (call $say (i32.const 4)) (i32.atomic.store (i32.const 40) (i32.const 1))
        (loop $on (br_if $on (i32.eqz (i32.atomic.load (i32.const 44)))))
        (call $say (i32.const 6)))`)).toMatchObject({ stdout: '04 05 06 ', exitCode: 0 })
  })

  it('wait until a time, and end with the process whoever of them ends it', async () => {
    const waits = (then: string) => `
      (func $thread (param $id i32) (param $arg i32)
        ;; 2: the time was over. A millisecond, and a word that nobody changes
        (call $say (memory.atomic.wait32 (i32.const 40) (i32.const 0) (i64.const 1000000)))
        ${then})
      (func $main (drop (call $start (i32.const 0))) (call $say (i32.const 1)) (call $wait (i32.const 44) (i32.const 0)) (call $say (i32.const 3)))`
    expect(await run(waits('(call $exit (i32.const 7))'))).toMatchObject({ stdout: '01 02 ', exitCode: 7 })
    expect(await run(waits('(i32.atomic.store (i32.const 44) (i32.const 1)) (drop (memory.atomic.notify (i32.const 44) (i32.const 1)))'))).toMatchObject({ stdout: '01 02 03 ', exitCode: 0 })
    // Nobody is left who could wake it, and a trap in one is the program's
    expect(await run(waits(''))).toEqual({ rejected: 'wasi:deadlock' })
    expect(await run(waits('(unreachable)'))).toEqual({ rejected: 'wasi:trapped' })
  })

  it('fork the one that calls, whose return ends the copy, and any of them waits for a child', async () => {
    expect(await run(`
      (func $thread (param $id i32) (param $arg i32) (local $pid i32)
        (local.set $pid (call $forks))
        (if (i32.eqz (local.get $pid)) (then (global.set $own (i32.const 12)) (call $say (global.get $own)) (return)))
        (call $say (call $waitpid (local.get $pid) (i32.const 56) (i32.const 0)))
        (call $say (i32.load (i32.const 56)))
        (call $say (global.get $own)) (call $done))
      (func $main (drop (call $start (i32.const 0))) (call $join (i32.const 1)) (call $say (i32.const 1)))`)).toMatchObject({ stdout: '12 00 00 02 01 ', exitCode: 0 })
  })

  it('write to a pipe side by side, each until all of its own is in', async () => {
    expect(await run(`
      (func $thread (param $id i32) (param $arg i32)
        ;; More than the pipe holds, so both stop within the call
        (i32.store8 (i32.const 60) (i32.add (i32.eq (call $io (i32.const 1) (i32.load (i32.const 36)) (i32.const 65536) (local.get $arg)) (local.get $arg)) (i32.load8_u (i32.const 60))))
        (call $done))
      (func $main (local $n i32) (local $got i32)
        (drop (call $pipe (i32.const 32) (i32.const 0)))
        (drop (call $start (i32.const 70000))) (drop (call $start (i32.const 90000)))
        (loop $on
          (local.set $got (call $io (i32.const 0) (i32.load (i32.const 32)) (i32.const 4096) (i32.const 10000)))
          (local.set $n (i32.add (local.get $n) (local.get $got)))
          (br_if $on (i32.lt_u (local.get $n) (i32.const 160000))))
        (call $join (i32.const 2))
        (call $say (i32.load8_u (i32.const 60))) (call $say (i32.eq (local.get $n) (i32.const 160000))))`)).toMatchObject({ stdout: '02 01 ', exitCode: 0 })
  })

  it('go on in a new instance after the host had to give theirs up', async () => {
    resetPerfCounters()
    expect(await run(`
      (func $thread (param $id i32) (param $arg i32) (call $say (global.get $own)) (call $wait (i32.const 40) (i32.const 0)) (call $say (i32.add (i32.const 10) (global.get $own))) (call $done))
      (func $main (local $n i32) (local $i i32)
        (drop (call $pipe (i32.const 32) (i32.const 0)))
        (drop (call $start (i32.const 0))) (drop (call $start (i32.const 0))) (drop (call $yield))
        (loop $on
          (if (i32.eqz (call $forks)) (then (drop (call $io (i32.const 0) (i32.load (i32.const 32)) (i32.const 4096) (i32.const 1))) (call $exit (i32.const 0))))
          (br_if $on (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 80))))
        ;; The children wait while the threads run again
        (i32.atomic.store (i32.const 40) (i32.const 1)) (drop (memory.atomic.notify (i32.const 40) (i32.const -1)))
        (call $join (i32.const 2))
        (loop $on
          (drop (call $io (i32.const 1) (i32.load (i32.const 36)) (i32.const 4096) (i32.const 1)))
          (drop (call $waitpid (i32.const -1) (i32.const 56) (i32.const 0)))
          (br_if $on (local.tee $i (i32.sub (local.get $i) (i32.const 1)))))
        (call $say (global.get $own)))`)).toMatchObject({ stdout: '02 03 12 13 01 ', exitCode: 0 })
    expect(perfCounters()['wasi-proc-v3.instance-given-up']).toBeGreaterThan(0)
  })
})

type Memory = 'warm' | 'cold' | 'eager'

/** The program as a long-running job: a step of it, and steps of `quantumFuel` until it ends or waits. */
async function job(body: string, residency = true) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const compiled = await compileWasmContinuation(program(body), { maxMemoryBytes: 512 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true, residency })
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 512 * 1024, maxFuel: 1_000_000_000, program: await putWasmContinuationProgram(cas, compiled, 'public') }
  const step = async (quantum: Record<string, string | number | { kind: string; signal: string }[]>, memory: Memory = 'warm', timeMs = 1_000) => {
    if (memory !== 'warm') clearWarmContinuationInstances()
    const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, ...(memory === 'eager' ? { memory: 'eager' as const } : {}), inputs: { timeMs, elapsedMs: timeMs - 1_000, quantum: { entry: '_start', argv: ['job'], ...quantum } } })
    return output as unknown as WasiProcV3QuantumOutput & { readonly rejected?: string }
  }
  const all = async (quantumFuel: number, memory: Memory = 'warm') => {
    const steps = [await step({ quantumFuel }, memory)]
    while (steps.at(-1)!.waitReason === 'quantum') steps.push(await step({ quantumFuel, checkpointRoot: steps.at(-1)!.checkpointRoot! }, memory))
    return steps
  }
  return { cas, step, all }
}
const written = (steps: readonly { readonly stdout?: string }[]): string => steps.at(-1)!.stdout ?? ''

describe('threads of a long-running job', () => {
  afterEach(() => { clearWarmContinuationInstances() })

  const ORDER = `
    (func $thread (param $id i32) (param $arg i32) (local $kept i32)
      (local.set $kept (i32.mul (local.get $arg) (i32.const 10)))
      (call $say (local.get $kept))
      (call $wait (i32.const 40) (i32.const 0))
      (call $say (i32.add (local.get $kept) (global.get $own)))
      (call $done))
    (func $main
      (drop (call $start (i32.const 1))) (drop (call $start (i32.const 2))) (drop (call $start (i32.const 3)))
      (call $say (i32.const 9))
      (drop (call $yield))
      (i32.atomic.store (i32.const 40) (i32.const 1))
      (call $say (memory.atomic.notify (i32.const 40) (i32.const 2)))
      (drop (call $yield))
      (call $say (i32.const 7))
      (call $say (memory.atomic.notify (i32.const 40) (i32.const 9)))
      (call $join (i32.const 3))
      (call $say (global.get $own)))`

  it.each([true, false])('take turns as in a one-shot run, however the steps are cut and wherever they are kept (page checks: %s)', async residency => {
    const threads = await job(ORDER, residency), whole = await threads.all(100_000_000), { stdout } = await run(ORDER)
    expect(stdout).toBe('09 10 20 30 02 12 23 07 01 34 01 ')
    expect(whole).toHaveLength(1)
    expect(whole[0]).toMatchObject({ status: 'exited', exitCode: 0, stdout })
    resetPerfCounters()
    const warm = await threads.all(60)
    expect(warm.length).toBeGreaterThan(8)
    // Each step goes on in the instance the last one left, whichever thread is next
    expect(perfCounters()).toMatchObject({ 'wasm-continuation.warm-instance-hit': warm.length - 1 })
    expect(perfCounters()['wasm-continuation.warm-instance-miss']).toBeUndefined()
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(written(warm)).toBe(stdout)
    for (const memory of ['cold', 'eager'] as const) expect(await threads.all(60, memory)).toEqual(warm)
  })

  it('end in the middle of their calls, the first before the others, and are got out of a wait', async () => {
    const leaves = await job(LEAVES), whole = await leaves.all(100_000_000)
    expect(whole.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: LEFT })
    const warm = await leaves.all(40)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: LEFT })
    for (const memory of ['cold', 'eager'] as const) expect(await leaves.all(40, memory)).toEqual(warm)
    const alone = await job('(func $thread (param i32 i32)) (func $main (call $say (i32.const 4)) (drop (call $leave)) (unreachable))')
    expect((await alone.all(100_000_000)).at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: '04 ' })
  })

  it('that only look at a word let the others go on after a turn, from the first thread that is started on', async () => {
    const spins = await job(`
      (func $thread (param $id i32) (param $arg i32)
        (call $say (i32.const 5)) (i32.atomic.store (i32.const 36) (i32.const 1)))
      (func $main
        (drop (call $start (i32.const 0)))
        (loop $on (br_if $on (i32.eqz (i32.atomic.load (i32.const 36)))))
        (call $say (i32.const 6)))`)
    const [whole] = await spins.all(500_000_000)
    expect(whole).toMatchObject({ status: 'exited', stdout: '05 06 ' })
    const cut = await spins.all(30_000_000)
    expect(cut.length).toBeGreaterThan(2)
    expect(cut.at(-1)).toMatchObject({ status: 'exited', stdout: '05 06 ', cumulativeFuelUsed: whole!.cumulativeFuelUsed })
  })

  it('wait until a time outside, which one of them reaches while the others wait on', async () => {
    const timed = await job(`
      (func $thread (param $id i32) (param $arg i32)
        (call $say (memory.atomic.wait32 (i32.const 40) (i32.const 0) (i64.mul (i64.extend_i32_u (local.get $arg)) (i64.const 1000000))))
        (call $done))
      (func $main (drop (call $start (i32.const 50))) (drop (call $start (i32.const 20))) (call $join (i32.const 2)) (call $say (i32.const 8)))`)
    for (const memory of ['warm', 'cold'] as const) {
      const first = await timed.step({ quantumFuel: 1_000_000 }, memory)
      expect(first).toMatchObject({ status: 'suspended', waitReason: 'input', waitTimeoutMs: 20 })
      const early = await timed.step({ quantumFuel: 1_000_000, checkpointRoot: first.checkpointRoot! }, memory, 1_010)
      expect(early).toMatchObject({ status: 'suspended', waitTimeoutMs: 10 })
      const second = await timed.step({ quantumFuel: 1_000_000, checkpointRoot: early.checkpointRoot! }, memory, 1_020)
      expect(second).toMatchObject({ status: 'suspended', waitTimeoutMs: 30, stdout: '02 ' })
      expect(await timed.step({ quantumFuel: 1_000_000, checkpointRoot: second.checkpointRoot! }, memory, 1_060)).toMatchObject({ status: 'exited', exitCode: 0, stdout: '02 02 08 ' })
    }
  })

  const FORKS = `
    (func $thread (param $id i32) (param $arg i32) (local $pid i32)
      (local.set $pid (if (result i32) (local.get $arg) (then (i32.const 1)) (else (call $forks))))
      (if (i32.eqz (local.get $pid)) (then
        (global.set $own (i32.const 12)) (drop (call $start (i32.const 1)))
        (call $say (global.get $own)) (return)))
      (if (i32.eq (local.get $arg) (i32.const 1)) (then (call $say (i32.const 13)) (call $exit (i32.const 3))))
      (call $say (call $waitpid (local.get $pid) (i32.const 56) (i32.const 0)))
      (call $say (i32.shr_u (i32.load (i32.const 56)) (i32.const 8)))
      (call $done))
    (func $main (drop (call $start (i32.const 0))) (call $join (i32.const 1)) (call $say (i32.const 1)))`

  it('fork the one that calls, whose copy starts others and ends before them', async () => {
    const forks = await job(FORKS), whole = await forks.all(100_000_000)
    expect((await run(FORKS)).stdout).toBe('12 13 00 03 01 ')
    expect(whole.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: '12 13 00 03 01 ' })
    const warm = await forks.all(40)
    expect(written(warm)).toBe('12 13 00 03 01 ')
    for (const memory of ['cold', 'eager'] as const) expect(await forks.all(40, memory)).toEqual(warm)
  })

  it('are all in the checkpoint, which names what a device needs of each', async () => {
    const { cas, step } = await job(`
      (func $thread (param $id i32) (param $arg i32) (call $wait (i32.const 40) (i32.const 0)) (call $say (local.get $arg)))
      (func $main (drop (call $start (i32.const 1))) (drop (call $start (i32.const 2))) (call $wait (i32.const 44) (i32.const 0)))`)
    const { checkpointRoot, waitReason, waitTimeoutMs } = await step({ quantumFuel: 1_000_000 })
    expect({ waitReason, waitTimeoutMs }).toEqual({ waitReason: 'input', waitTimeoutMs: null })
    const { whole } = await wasmCheckpointParts(parseCasRef(checkpointRoot!), hashes => Promise.all(hashes.map(hash => cas.get(hash, 'public'))))
    // The frames of the first, and those of the other two, which are at the same place with a number of their own
    expect(whole).toHaveLength(3)
    // A signal that nobody takes ends them all
    expect(await step({ quantumFuel: 1_000_000, checkpointRoot: checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGTERM' }] })).toMatchObject({ status: 'exited', exitCode: 143 })
  })
})

describe('threads in a library that a program loads', () => {
  const file = (name: string): Uint8Array => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
  const PRINTS = '0 /pkg/lib/libwaits.so: refused (WASM_MODULE_REJECTED:side_atomic_wait)\n60064\n'
  const put = async (cas: ContentAddressedStore) => (await putTreeDag(cas, { 'libthreads.so': file('libthreads.so'), 'libwaits.so': file('libwaits.so') }, 'public')).ref
  const limits = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 64 << 20, maxFuel: 2_000_000_000 } as const
  const env = { LD_LIBRARY_PATH: '/pkg/lib' }

  it('take turns in it, in a run and in a job of any steps, and one that waits by itself does not load', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), lib = await put(cas), main = file('threads-main.wasm')
    const { output } = await executeWasiProcV3({
      cas, partition: 'public', context: {}, inputs: { env },
      descriptor: { ...limits, program: casRef(await cas.put(main, [], 'public')), packages: { lib } },
    })
    expect(output).toMatchObject({ exitCode: 0, stdout: PRINTS })
    const descriptor = { ...limits, program: await putWasmContinuationProgram(cas, await compileWasmContinuation(main, { maxMemoryBytes: 64 << 20, allowWasi: true, residency: true }), 'public'), packages: { lib } }
    for (const [quantumFuel, cold] of [[1_000_000_000, false], [20_000, false], [20_000, true]] as const) {
      let state: WasiProcV3QuantumOutput | undefined, steps = 0
      do {
        if (cold) clearWarmContinuationInstances()
        state = (await executeWasiProcV3({
          cas, descriptor, partition: 'public', context: {},
          inputs: { quantum: { entry: '_start', env, quantumFuel, ...(state === undefined ? {} : { checkpointRoot: state.checkpointRoot! }) } },
        })).output as unknown as WasiProcV3QuantumOutput
        steps++
      } while (state.status === 'suspended' && steps < 500)
      expect({ status: state.status, stdout: state.stdout, several: steps > 1 }).toEqual({ status: 'exited', stdout: PRINTS, several: quantumFuel === 20_000 })
    }
  })
})
