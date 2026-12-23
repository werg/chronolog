import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { WASM_CONTINUATION_IMPORT_MODULE, WASM_CONTINUATION_IMPORT_NAME } from './wasm-continuation-prototype.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import type { WasmContinuationProgram } from './wasm-continuation-prototype.js'
import { normalizeWasiProcessInvocation } from './wasi-process-proof.js'

// A job compiled with `polls: 'io+fuel'` stops where it waits and at fuel slices, so a program that
// never waits still runs in bounded quanta, and a queued signal lands at the next boundary.

function wasmFromText(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const WRITE = '(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))'
const OUT = `(func $out (param $p i32) (param $n i32)
    (i32.store (i32.const 16) (local.get $p)) (i32.store (i32.const 20) (local.get $n))
    (drop (call $write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24))))`

/** Never waits: 200,000 rounds of a leaf step (no loop, no call), then prints `done`. */
const COUNT = wasmFromText(`(module ${WRITE}
  (memory (export "memory") 1)
  (data (i32.const 96) "done")
  ${OUT}
  (func $leaf (export "leaf") (param $x i32) (result i32) (i32.add (i32.mul (local.get $x) (i32.const 31)) (i32.const 7)))
  (func (export "_start") (local $i i32) (local $s i32)
    (loop $l
      (local.set $s (call $leaf (i32.xor (local.get $s) (local.get $i))))
      (i32.store (i32.add (i32.const 4096) (i32.and (i32.shl (local.get $i) (i32.const 2)) (i32.const 4095))) (local.get $s))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 200000))))
    (call $out (i32.const 96) (i32.const 4))))`)

/**
 * Runs long without a loop: tree recursion, called directly (\`fib\`) and through the table
 * (\`fibi\`). Besides, a function with two loops and no calls, a leaf, and \`out\`, which calls
 * the host alone. \`_start\` stores both sums and prints \`done\`.
 */
const PLACES = wasmFromText(`(module ${WRITE}
  (memory (export "memory") 1)
  (type $unary (func (param i32) (result i32)))
  (table 1 funcref)
  (elem (i32.const 0) $fibi)
  (data (i32.const 96) "done")
  (func $out (export "out") (param $p i32) (param $n i32)
    (i32.store (i32.const 16) (local.get $p)) (i32.store (i32.const 20) (local.get $n))
    (drop (call $write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24))))
  (func $leaf (export "leaf") (param $x i32) (result i32) (i32.add (i32.mul (local.get $x) (i32.const 31)) (i32.const 7)))
  (func $fib (export "fib") (param $n i32) (result i32)
    (if (result i32) (i32.lt_u (local.get $n) (i32.const 2)) (then (local.get $n))
      (else (i32.add (call $fib (i32.sub (local.get $n) (i32.const 1))) (call $fib (i32.sub (local.get $n) (i32.const 2)))))))
  (func $fibi (export "fibi") (param $n i32) (result i32)
    (if (result i32) (i32.lt_u (local.get $n) (i32.const 2)) (then (local.get $n))
      (else (i32.add (call_indirect (type $unary) (i32.sub (local.get $n) (i32.const 1)) (i32.const 0))
                     (call_indirect (type $unary) (i32.sub (local.get $n) (i32.const 2)) (i32.const 0))))))
  (func $loops (export "loops") (param $n i32) (result i32) (local $i i32) (local $s i32)
    (loop $a
      (local.set $s (i32.add (local.get $s) (local.get $i)))
      (br_if $a (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $n))))
    (loop $b (result i32)
      (local.set $s (i32.xor (local.get $s) (local.get $i)))
      (br_if $b (i32.ne (local.tee $i (i32.sub (local.get $i) (i32.const 1))) (i32.const 0)))
      (local.get $s)))
  (func (export "_start") (local $i i32)
    (i32.store (i32.const 4096) (call $fib (i32.const 21)))
    (i32.store (i32.const 4100) (call_indirect (type $unary) (i32.const 21) (i32.const 0)))
    (loop $l
      (i32.store (i32.const 4104) (call $loops (i32.add (call $leaf (local.get $i)) (i32.const 1))))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 50))))
    (call $out (i32.const 96) (i32.const 4))))`)

/** The calls to the stop import in the function a program exports as \`name\`: its stops. */
function stopsIn(program: WasmContinuationProgram, name: string): number {
  const module = binaryen.readBinary(program.bytes)
  try {
    let poll = ''
    for (let i = 0; i < module.getNumFunctions(); i++) {
      const fn = binaryen.getFunctionInfo(module.getFunctionByIndex(i))
      if (fn.module === WASM_CONTINUATION_IMPORT_MODULE && fn.base === WASM_CONTINUATION_IMPORT_NAME) poll = fn.name
    }
    const body = binaryen.emitText(binaryen.getFunctionInfo(module.getFunction(binaryen.getExportInfo(module.getExport(name)).value)).body)
    return body.split(`(call $${poll}\n`).length - 1 + body.split(`(call $${poll})`).length - 1
  } finally { module.dispose() }
}

/** Spins forever. With `raise`, the handler (`$mode`: 0 ignores, 1 ends the loop on SIGINT) prints `!` and the signal. */
function spin(handler: 'none' | 'ignore' | 'stop' | 'sig_next' | 'both'): Uint8Array {
  const raise = handler === 'ignore' || (handler === 'stop' || handler === 'both') ? `
  (func (export "raise") (param $sig i32) (result i32)
    (i32.store8 (i32.const 98) (i32.add (i32.const 48) (local.get $sig)))
    (call $out (i32.const 97) (i32.const 2))
    ${(handler === 'stop' || handler === 'both') ? '(if (i32.eq (local.get $sig) (i32.const 2)) (then (global.set $stop (i32.const 1))))' : ''}
    (i32.const 0))` : ''
  return wasmFromText(`(module ${WRITE}
  ${handler === 'sig_next' || handler === 'both' ? '(import "wasi_ext" "sig_next" (func $sig_next (param i32) (result i32)))' : ''}
  (memory (export "memory") 1)
  (global $stop (mut i32) (i32.const 0))
  (data (i32.const 96) "x!")
  ${OUT}${raise}
  (func (export "_start") (local $i i32)
    (loop $l
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.eqz (global.get $stop))))
    (call $out (i32.const 96) (i32.const 1))))`)
}

const limits = { maxMemoryBytes: 1 << 20, allowWasi: true } as const
const QUANTUM = 100_000

interface Output {
  status?: string; waitReason?: string; stdout?: string; checkpointRoot?: string; rejected?: string; exitCode?: number; signal?: number
  memoryRoot?: string; cumulativeFuelUsed?: string; quantumFuelUsed?: number; remainingInbox?: number
}

/** A resident process of `program`; `cold()` reads the same store through a new handle (a restored replica). */
async function processOf(program: WasmContinuationProgram, bytes = new MemoryBytesStore()) {
  const cas = new ContentAddressedStore({ store: bytes })
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: await putWasmContinuationProgram(cas, program, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 50_000_000,
  }
  const step = (store: ContentAddressedStore) => async (quantum: Record<string, JsonValue>) => (await executeWasiProcV3({
    cas: store, descriptor, partition: 'public', context: {},
    inputs: { quantum: { entry: '_start', ...quantum } },
  })).output as Output
  return Object.assign(step(cas), { bytes, cold: () => { clearPureWasiProcV3Memo(); return step(new ContentAddressedStore({ store: bytes })) } })
}

/** Run until the process exits, one quantum of `quantumFuel` at a time. */
async function runOut(run: (quantum: Record<string, JsonValue>) => Promise<Output>, quantumFuel?: number) {
  const steps: Output[] = []
  let state: Output = {}
  for (let i = 0; i < 1_000; i++) {
    state = await run({ ...(quantumFuel === undefined ? {} : { quantumFuel }), ...(state.checkpointRoot ? { checkpointRoot: state.checkpointRoot } : {}) })
    steps.push(state)
    if (state.status !== 'suspended') return steps
  }
  throw new Error('did not exit')
}

/** Whether the function a program exports as `name` reads Asyncify's state, which instrumented code does. */
function instrumented(program: WasmContinuationProgram, name: string): boolean {
  const module = binaryen.readBinary(program.bytes)
  try {
    const body = (exported: string) => binaryen.emitText(binaryen.getFunctionInfo(module.getFunction(binaryen.getExportInfo(module.getExport(exported)).value)).body)
    const state = /global\.get \$(\S+?)\)/u.exec(body('asyncify_get_state'))![1]!
    return body(name).includes(`$${state})`)
  } finally { module.dispose() }
}

describe('fuel slices of a program compiled to stop where it waits', () => {
  it('slices a never-waiting program into quanta and resumes it to the same output, fuel and memory', async () => {
    const sliced = await compileWasmContinuation(COUNT, { ...limits, polls: 'io+fuel' })
    const io = await compileWasmContinuation(COUNT, { ...limits, polls: 'io' })
    expect(sliced.profile).toMatchObject({ polls: 'io+fuel' })
    expect(sliced.moduleHash).not.toBe(io.moduleHash)
    // The slice mark is the host's, never a checkpointed global.
    expect(sliced.globals.length).toBe(io.globals.length)
    // A loop stops; a leaf without loops or calls is left as it was.
    expect(instrumented(sliced, '_start')).toBe(true)
    expect(instrumented(sliced, 'leaf')).toBe(false)

    const whole = await runOut(await processOf(sliced))
    expect(whole).toHaveLength(1)
    expect(whole[0]).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'done' })
    const run = await processOf(sliced)
    const steps = await runOut(run, QUANTUM)
    expect(steps.length).toBeGreaterThan(4)
    for (const s of steps.slice(0, -1)) {
      expect(s).toMatchObject({ status: 'suspended', waitReason: 'quantum', stdout: '' })
      // A stop comes at the first check past the slice.
      expect(s.quantumFuelUsed).toBeGreaterThanOrEqual(QUANTUM)
      expect(s.quantumFuelUsed).toBeLessThan(QUANTUM + 64)
    }
    const last = steps.at(-1)!
    expect(last).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'done' })
    expect([last.cumulativeFuelUsed, last.memoryRoot]).toEqual([whole[0]!.cumulativeFuelUsed, whole[0]!.memoryRoot])
    // A restored replica resumes each checkpoint to the same next one.
    const cold = run.cold()
    for (let i = 1; i < steps.length; i++) {
      expect(await cold({ quantumFuel: QUANTUM, checkpointRoot: steps[i - 1]!.checkpointRoot! })).toEqual(steps[i])
    }
    // Compiled to stop only where it waits, the same program runs whole in its first quantum.
    expect(await runOut(await processOf(io), QUANTUM)).toMatchObject([{ status: 'exited', stdout: 'done', cumulativeFuelUsed: whole[0]!.cumulativeFuelUsed }])
    // The profile is bound in the checkpoint: a build stopping only where it waits refuses it.
    const other = await processOf(io, run.bytes)
    expect(await other({ quantumFuel: QUANTUM, checkpointRoot: steps[0]!.checkpointRoot! })).toEqual({ rejected: 'wasi:wasm_continuation_checkpoint_binding' })
  })

  it('stops at the top of each loop iteration and on entry to a function that calls into the program, nowhere else', async () => {
    const sliced = await compileWasmContinuation(PLACES, { ...limits, polls: 'io+fuel' })
    // A loop stops at each iteration; a function calling into the program (recursion, directly or
    // through the table) stops on entry; one calling only the host, or nothing, runs as it was.
    expect(Object.fromEntries(['_start', 'loops', 'fib', 'fibi', 'leaf', 'out'].map(name => [name, stopsIn(sliced, name)])))
      .toEqual({ _start: 2, loops: 2, fib: 1, fibi: 1, leaf: 0, out: 0 })
    expect(instrumented(sliced, 'leaf')).toBe(false)
    expect(instrumented(sliced, 'fibi')).toBe(true)
    // \`out\` has no stop of its own, but its write is a wait point (it may stop where it would block)
    expect(instrumented(sliced, 'out')).toBe(true)
  })

  it('slices a program that runs long by recursion alone within its bound, and runs it as io does: the same output, fuel and memory', async () => {
    const sliced = await compileWasmContinuation(PLACES, { ...limits, polls: 'io+fuel' })
    const io = await compileWasmContinuation(PLACES, { ...limits, polls: 'io' })
    const [whole] = await runOut(await processOf(io))
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'done' })
    // Without a slice it never stops: io+fuel runs it exactly as io does
    const [unsliced] = await runOut(await processOf(sliced))
    expect([unsliced!.stdout, unsliced!.cumulativeFuelUsed, unsliced!.memoryRoot]).toEqual([whole!.stdout, whole!.cumulativeFuelUsed, whole!.memoryRoot])
    // Sliced, each quantum ends at the first stop past its fuel. A stop-free stretch runs forward
    // in the frames on the stack (fib's add and return, a few dozen fuel each, 21 frames deep)
    const run = await processOf(sliced)
    const steps = await runOut(run, QUANTUM)
    expect(steps.length).toBeGreaterThan(4)
    for (const s of steps.slice(0, -1)) {
      expect(s).toMatchObject({ status: 'suspended', waitReason: 'quantum' })
      expect(s.quantumFuelUsed).toBeGreaterThanOrEqual(QUANTUM)
      expect(s.quantumFuelUsed).toBeLessThan(QUANTUM + 1_000)
    }
    expect(steps.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'done', cumulativeFuelUsed: whole!.cumulativeFuelUsed, memoryRoot: whole!.memoryRoot })
    const cold = run.cold()
    for (let i = 1; i < steps.length; i++) {
      expect(await cold({ quantumFuel: QUANTUM, checkpointRoot: steps[i - 1]!.checkpointRoot! })).toEqual(steps[i])
    }
  })

  it('ends a program without a handler at the next boundary by the signal\'s default action', async () => {
    const run = await processOf(await compileWasmContinuation(spin('none'), { ...limits, polls: 'io+fuel' }))
    const first = await run({ quantumFuel: QUANTUM })
    expect(first).toMatchObject({ status: 'suspended', waitReason: 'quantum' })
    const resume = (deliveries: JsonValue[]) => ({ quantumFuel: QUANTUM, checkpointRoot: first.checkpointRoot!, deliveries })
    // SIGINT lands where the program resumes: before any more work, on every replica.
    const ended = await run(resume([{ kind: 'signal', signal: 'SIGINT' }]))
    expect(ended).toMatchObject({ status: 'exited', exitCode: 130, signal: 2, quantumFuelUsed: 0, cumulativeFuelUsed: first.cumulativeFuelUsed })
    expect(await run.cold()(resume([{ kind: 'signal', signal: 'SIGINT' }]))).toEqual(ended)
    expect(await run(resume([{ kind: 'signal', signal: 'SIGTERM' }]))).toMatchObject({ status: 'exited', exitCode: 143, signal: 15 })
    expect(await run(resume([{ kind: 'signal', signo: 1 }]))).toMatchObject({ status: 'exited', exitCode: 129, signal: 1 })
    // A signal whose default action is to ignore it leaves the program running.
    expect(await run(resume([{ kind: 'signal', signal: 'SIGWINCH' }]))).toMatchObject({ status: 'suspended', waitReason: 'quantum', remainingInbox: 1 })
    expect(await run(resume([]))).toMatchObject({ status: 'suspended', waitReason: 'quantum' })
    // Queued before the first step: it lands at the first boundary, a fuel count.
    const early = await run({ quantumFuel: QUANTUM, deliveries: [{ kind: 'signal', signal: 'SIGINT' }] })
    expect(early).toMatchObject({ status: 'exited', exitCode: 130, signal: 2, cumulativeFuelUsed: first.cumulativeFuelUsed })
  })

  it('delivers SIGINT at a fuel stop when libc also imports sig_next for blocking calls', async () => {
    const run = await processOf(await compileWasmContinuation(spin('both'), { ...limits, polls: 'io+fuel' }))
    const first = await run({ quantumFuel: QUANTUM })
    expect(first).toMatchObject({ status: 'suspended', waitReason: 'quantum' })
    const resume = { quantumFuel: QUANTUM, checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGINT' }] } as const
    const handled = await run(resume)
    expect(handled).toMatchObject({ status: 'exited', exitCode: 0, stdout: '!2x', remainingInbox: 0 })
    expect(await run.cold()(resume)).toEqual(handled)
  })

  it('raises a queued signal at the next boundary in a program that exports raise, whose handler decides', async () => {
    const stop = await processOf(await compileWasmContinuation(spin('stop'), { ...limits, polls: 'io+fuel' }))
    const first = await stop({ quantumFuel: QUANTUM })
    expect(first).toMatchObject({ status: 'suspended', waitReason: 'quantum', stdout: '' })
    // The handler ends the loop (as CPython's raises KeyboardInterrupt): the program goes on to exit.
    const handled = await stop({ quantumFuel: QUANTUM, checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGINT' }] })
    expect(handled).toMatchObject({ status: 'exited', exitCode: 0, stdout: '!2x' })
    expect(handled).not.toHaveProperty('signal')
    expect(await stop.cold()({ quantumFuel: QUANTUM, checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGINT' }] })).toEqual(handled)
    // A handler that ignores SIGINT: the program keeps running.
    const ignore = await processOf(await compileWasmContinuation(spin('ignore'), { ...limits, polls: 'io+fuel' }))
    const spinning = await ignore({ quantumFuel: QUANTUM })
    expect(await ignore({ quantumFuel: QUANTUM, checkpointRoot: spinning.checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGINT' }] }))
      .toMatchObject({ status: 'suspended', waitReason: 'quantum', stdout: '!2', remainingInbox: 0 })
    // A program that takes its signals itself (`sig_next`) keeps them queued until it asks.
    const own = await processOf(await compileWasmContinuation(spin('sig_next'), { ...limits, polls: 'io+fuel' }))
    const busy = await own({ quantumFuel: QUANTUM })
    expect(await own({ quantumFuel: QUANTUM, checkpointRoot: busy.checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGINT' }] }))
      .toMatchObject({ status: 'suspended', waitReason: 'quantum', remainingInbox: 1 })
  })

  it('leaves a sliced step out of process proofs, which prove a whole run', () => {
    // A proof that agreed on a different boundary would prove another run: steps are refused.
    const descriptor = { maxFuel: 50_000_000, maxMemoryBytes: limits.maxMemoryBytes }
    expect(() => normalizeWasiProcessInvocation(descriptor, { quantum: { entry: '_start', quantumFuel: QUANTUM } }, new Uint8Array(0))).toThrow('WASI_PROCESS_QUANTUM_UNSUPPORTED')
    expect(normalizeWasiProcessInvocation(descriptor, { args: ['a'] }, new Uint8Array(0))).toBeTruthy()
  })
})
