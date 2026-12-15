import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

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

interface Output { status?: string; checkpointRoot?: string; stdout?: string; stderr?: string; exitCode?: number; cumulativeFuelUsed?: string }

async function setup() {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(PROGRAM, {
    allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 256 * 1024, maxFuel: 100_000 } as const
  const step = (on: ContentAddressedStore) => async (quantum: Record<string, JsonValue>) => (await executeWasiProcV3({
    cas: on, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', ...quantum } },
  })).output as Output
  /** A restored replica: the same store through a new handle, with nothing remembered. */
  const cold = () => { clearPureWasiProcV3Memo(); return step(new ContentAddressedStore({ store })) }
  return { run: step(cas), cold }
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
    expect(slices).toBeGreaterThan(3)
    expect(state).toMatchObject({ status: 'exited', exitCode: 0 })
    expect([state.stdout, state.stderr, state.cumulativeFuelUsed]).toEqual([whole.stdout, whole.stderr, whole.cumulativeFuelUsed])
  })

  it('takes a child\'s standard error to its terminal in the order delivered', async () => {
    const { run } = await setup()
    const first = await run({ tty: {} })
    const out = await run({ checkpointRoot: first.checkpointRoot!, deliveries: [
      { kind: 'output', fd: 2, data: 'x' }, { kind: 'output', fd: 1, data: 'y' }, { kind: 'output', fd: 2, data: 'z' }, ...GO,
    ] })
    expect(out).toMatchObject({ status: 'exited', stdout: 'aBc\r\nD\r\nxyzef' })
    expect(out.stderr ?? '').toBe('')
  })

  it('keeps standard error apart without a terminal', async () => {
    const { run } = await setup()
    const first = await run({})
    expect(first).toMatchObject({ status: 'suspended', stdout: 'ac\n', stderr: 'BD\n' })
    const out = await run({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'output', fd: 2, data: 'x' }, ...GO] })
    expect(out).toMatchObject({ status: 'exited', stdout: 'ac\nf', stderr: 'BD\nxe' })
  })
})
