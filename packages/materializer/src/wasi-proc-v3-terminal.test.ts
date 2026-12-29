import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { jobsOnlySandbox } from './sandbox.fixture.js'

// A resident process with a terminal writes descriptors 1 and 2 to it, in the order of the writes
// (CPython's banner, prompts and tracebacks go to stderr). Without one, the streams stay apart.

/** Writes "a" to 1, "B" to 2, "c\n" to 1, then "D\n" to 2; waits; then writes "e" to 2 and "f" to 1. */
const PROGRAM = (() => {
  const put = (fd: number, at: number, len: number) =>
    `(i32.store (i32.const 8) (i32.const ${at})) (i32.store (i32.const 12) (i32.const ${len}))
      (call $ok (call $write (i32.const ${fd}) (i32.const 8) (i32.const 1) (i32.const 16)))`
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 100) "aBc\\0aD\\0aef")
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func (export "_start")
      ${put(1, 100, 1)} ${put(2, 101, 1)} ${put(1, 102, 2)} ${put(2, 104, 2)}
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      ${put(2, 106, 1)} ${put(1, 107, 1)})
  )`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

/** Writes the same with a child that writes "B" and "D\n" to 2, and ends before its parent goes on. */
const FORKS = (() => {
  const put = (fd: number, at: number, len: number) =>
    `(i32.store (i32.const 8) (i32.const ${at})) (i32.store (i32.const 12) (i32.const ${len})) (drop (call $write (i32.const ${fd}) (i32.const 8) (i32.const 1) (i32.const 16)))`
  const child = (writes: string) => `(drop (call $fork (i32.const 0) (i32.const 32))) (if (i32.eqz (i32.load (i32.const 32))) (then ${writes} (call $exit (i32.const 0)))) (drop (call $wait (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))`
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32))) (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32))) (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
    (memory (export "memory") 1) (data (i32.const 100) "aBc\\0aD\\0aef")
    (func (export "_start") ${put(1, 100, 1)} ${child(put(2, 101, 1))} ${put(1, 102, 2)} ${child(put(2, 104, 2))} ${put(2, 106, 1)} ${put(1, 107, 1)}))`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

/** Opens the terminal twice more, once not to wait: writes what a read of that one answers, waits for a line at the other, writes it, and reads the first again. */
const TWICE = (() => {
  const say = '(i32.store (i32.const 8) (i32.const 16)) (i32.store (i32.const 12) (i32.const 1)) (drop (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 24)))'
  const read = (fd: string) => `(i32.store (i32.const 8) (i32.const 17)) (i32.store (i32.const 12) (i32.const 1)) (i32.store8 (i32.const 16) (i32.add (i32.const 65) (call $read (local.get ${fd}) (i32.const 8) (i32.const 1) (i32.const 24)))) ${say}`
  const open = (flags: number, fd: string) => `(if (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 7) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const ${flags}) (i32.const 28)) (then (unreachable))) (local.set ${fd} (i32.load (i32.const 28)))`
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1) (data (i32.const 100) "dev/tty")
    (func (export "_start") (local $now i32) (local $later i32)
      ${open(4, '$now')} ${open(0, '$later')} ${read('$now')} ${read('$later')} (i32.store8 (i32.const 16) (i32.load8_u (i32.const 17))) ${say} ${read('$now')}))`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

interface Output { status?: string; checkpointRoot?: string; stdout?: string; stderr?: string; exitCode?: number; cumulativeFuelUsed?: string }

async function setup(bytes = PROGRAM) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, {
    allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 256 * 1024, maxFuel: 10_000_000 } as const
  const step = (on: ContentAddressedStore) => async (quantum: Record<string, JsonValue>) => (await executeWasiProcV3({
    cas: on, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', ...quantum } },
  })).output as Output
  /** A restored replica: the same store through a new handle, with nothing remembered. */
  const cold = () => { clearPureWasiProcV3Memo(); return step(new ContentAddressedStore({ store })) }
  return { cas, descriptor, run: step(cas), cold }
}
const GO = [{ kind: 'message', data: 'go' }]

describe('a resident process\'s standard error', () => {
  it('reaches its terminal with standard output, in the order of the writes, on every replica', async () => {
    const { run, cold } = await setup()
    const first = await run({ tty: {} })
    // Cooked output maps each newline to CR LF, on both descriptors alike
    expect(first).toMatchObject({ status: 'suspended', stdout: 'aBc\r\nD\r\n' })
    expect(first.stderr ?? '').toBe('')
    const resumed = { checkpointRoot: first.checkpointRoot!, deliveries: GO }
    const warm = await run(resumed)
    expect(warm).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'aBc\r\nD\r\nef' })
    expect(warm.stderr ?? '').toBe('')
    expect(await cold()(resumed)).toEqual(warm)
    // Cut into fuel slices on restored replicas, it writes the same at the same cost
    const whole = await run({ tty: {}, deliveries: GO })
    let state = await cold()({ tty: {}, deliveries: GO, quantumFuel: 8 })
    let slices = 1
    for (; state.status === 'suspended' && slices < 200; slices++) state = await cold()({ checkpointRoot: state.checkpointRoot!, quantumFuel: 8 })
    expect(slices).toBeGreaterThan(1)
    expect(state).toMatchObject({ status: 'exited', exitCode: 0 })
    expect([state.stdout, state.stderr, state.cumulativeFuelUsed]).toEqual([whole.stdout, whole.stderr, whole.cumulativeFuelUsed])
  })

  it('takes a child\'s to the same terminal, in the order of the writes', async () => {
    const { run } = await setup(FORKS)
    expect(await run({ tty: {} })).toMatchObject({ status: 'exited', stdout: 'aBc\r\nD\r\nef', stderr: '' })
  })
})

it('a terminal that was opened not to wait answers AGAIN, also in later steps, and another open of it waits', async () => {
  const { run, cold } = await setup(TWICE), first = await run({ tty: { raw: true } })
  expect(first).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: 'G' })
  const next = { checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'x' }] }, last = await run(next)
  expect(last).toMatchObject({ status: 'exited', stdout: 'GAxG' })
  expect(await cold()(next)).toEqual(last)
})

async function executions(bytes = PROGRAM) {
  const { cas, descriptor } = await setup(bytes)
  const fn = await putWasiProcV3Descriptor(cas, descriptor, 'public')
  let runs = 0
  const table = () => {
    const sandbox = jobsOnlySandbox('unexpected reducer')
    return new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' }, onRun: () => { runs++ } })
  }
  const warm = table()
  const step = async (id: string, timeMs: number, data = 'a', context: JsonValue = {}, cold = false) => {
    const delivery = { kind: 'stdin', data, author: 'alice', opId: id, timestampMs: timeMs }
    const request = { fn, inputs: { intentId: id, timeMs, quantum: { entry: '_start', tty: {}, deliveries: [delivery] } }, context }
    const t = cold ? table() : warm
    // A cold table runs it again: the process-wide memo of pure runs must not answer
    if (cold) clearPureWasiProcV3Memo()
    await t.resolve(request)
    return t.known(request)!
  }
  return { step, runs: () => runs }
}

it('reuses an unobserved operation change but binds each answer to its own claim and replays changed input', async () => {
  const { step, runs } = await executions()
  const a = await step('preview', 10)
  const b = await step('submit', 20)
  expect(a.output).toMatchObject({ status: 'suspended' })
  expect(b.keys.drvHash).not.toBe(a.keys.drvHash)
  expect(b.outputRoot).toBe(a.outputRoot)
  expect(runs()).toBe(1)
  expect(await step('submit', 20, 'a', {}, true)).toEqual(b)
  expect(runs()).toBe(2)
  await step('edit', 30, 'b')
  expect(runs()).toBe(3)
  // It read nothing of the context, so another one is no other run
  await step('context', 40, 'b', { changed: true })
  expect(runs()).toBe(3)
})

it.each(['clock', 'random'] as const)('executes again when a quantum observes a changed %s input', async source => {
  const m = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start") (drop ${source === 'clock' ? '(call $clock (i32.const 0) (i64.const 0) (i32.const 96))' : '(call $random (i32.const 96) (i32.const 32))'})))`)
  const bytes = m.emitBinary()
  m.dispose()
  const { step, runs } = await executions(bytes)
  const a = await step('first', 10)
  const b = await step('second', 20)
  expect(a.output).toMatchObject({ status: 'exited' })
  expect(runs()).toBe(2)
  expect(b.outputRoot).not.toBe(a.outputRoot)
  expect(b).toEqual(await step('second', 20, 'a', {}, true))
})
