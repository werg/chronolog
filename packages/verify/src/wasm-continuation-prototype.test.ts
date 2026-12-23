import binaryen from 'binaryen'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, equalBytes, perfCounters, resetPerfCounters, type CborValue } from '@chronolog/canonical'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'
import { runContinuationParts, runWasmContinuationQuantum } from '../../materializer/src/wasm-continuation-prototype.js'
import {
  instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT,
} from '../../materializer/src/wasm-sandbox.js'

const PAGE = 65_536

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try { module.setFeatures(binaryen.Features.All); return module.emitBinary() } finally { module.dispose() }
}

// The suspended call has a live left operand, three nested frames and an indirect target.
// The mutable guest globals are hidden, so snapshotting exported values alone fails.
const LIVE_STATE_WAT = `(module
  (type $unary (func (param i32) (result i32)))
  (memory (export "memory") 1 4)
  (data (i32.const 48) "resident data")
  (global $wide (mut i64) (i64.const 9007199254740993))
  (global $signedZero (mut f64) (f64.const 0))
  (global $nanBits (mut f64) (f64.const 0))
  (global $narrowNanBits (mut f32) (f32.const 0))
  (global $narrowSignedZero (mut f32) (f32.const 0))
  (table 1 1 funcref)
  (elem (i32.const 0) $leaf)
  (func $leaf (type $unary) (param $x i32) (result i32)
    (local $i i32) (local $sum i32)
    (local.set $sum (i32.add (local.get $x) (i32.const 7)))
    (loop $again
      (global.set $wide (i64.add (global.get $wide) (i64.const 1)))
      (local.set $sum (i32.add (i32.mul (local.get $sum) (i32.const 3)) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $again (i32.lt_u (local.get $i) (i32.const 3))))
    (local.get $sum))
  (func $middle (param $x i32) (result i32)
    (i32.add (i32.mul (local.get $x) (i32.const 19))
      (call_indirect (type $unary) (i32.add (local.get $x) (i32.const 3)) (i32.const 0))))
  (func (export "run") (param $x i32) (result i64)
    (local $answer i32)
    (global.set $signedZero (f64.const -0))
    (global.set $nanBits (f64.reinterpret_i64 (i64.const 0x7ff8000012345678)))
    (global.set $narrowNanBits (f32.reinterpret_i32 (i32.const 0x7fc12345)))
    (global.set $narrowSignedZero (f32.const -0))
    (i32.store (i32.const 16) (memory.grow (i32.const 1)))
    (local.set $answer (call $middle (local.get $x)))
    (i32.store (i32.const 0) (local.get $answer))
    (i64.store (i32.const 8) (global.get $wide))
    (f64.store (i32.const 24) (global.get $signedZero))
    (i64.store (i32.const 32) (i64.reinterpret_f64 (global.get $nanBits)))
    (i32.store (i32.const 40) (i32.reinterpret_f32 (global.get $narrowNanBits)))
    (i32.store (i32.const 44) (i32.reinterpret_f32 (global.get $narrowSignedZero)))
    (i32.store (i32.const 65536) (i32.const 1234567))
    (i32.store (i32.const 20) (memory.grow (i32.const 1)))
    (i64.add (global.get $wide) (i64.extend_i32_u (local.get $answer)))))`

type Program = Awaited<ReturnType<typeof compileWasmContinuation>>
type Returned = Extract<Awaited<ReturnType<typeof runWasmContinuationQuantum>>, { readonly status: 'returned' }>

async function finish(program: Program, args: readonly (number | bigint)[], schedule: readonly number[], maxFuel = 10_000): Promise<{
  result: Returned
  checkpoints: readonly Uint8Array[]
  checkpointHashes: readonly string[]
}> {
  let checkpoint: Uint8Array | undefined
  const checkpoints: Uint8Array[] = []
  const checkpointHashes: string[] = []
  let priorFuel = 0
  for (let quantum = 0; quantum < 256; quantum++) {
    const outcome = await runWasmContinuationQuantum(program, {
      entry: 'run', args, fuelPolicy: 'lifetime', maxFuel, quantumFuel: schedule[quantum % schedule.length]!,
    }, checkpoint)
    expect(outcome.fuelUsed).toBeGreaterThanOrEqual(priorFuel)
    expect(outcome.quantumFuelUsed).toBe(outcome.fuelUsed - priorFuel)
    expect(outcome.cumulativeFuelUsed).toBe(BigInt(outcome.fuelUsed))
    priorFuel = outcome.fuelUsed
    if (outcome.status === 'returned') return { result: outcome, checkpoints, checkpointHashes }
    expect(outcome.fuelUsed).toBeGreaterThan(0)
    checkpoint = new Uint8Array(outcome.checkpoint)
    checkpoints.push(checkpoint)
    checkpointHashes.push(outcome.checkpointHash)
  }
  throw new Error('continuation failed to make bounded progress')
}

async function reference(bytes: Uint8Array, args: readonly number[], maxFuel: number) {
  const metered = instrumentWasmModule(bytes, { memoryMaxBytes: 4 * PAGE })
  const module = await WebAssembly.compile(metered.bytes)
  const instance = new WebAssembly.Instance(module, {})
  const fuel = instance.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  const depth = instance.exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  fuel.value = BigInt(maxFuel)
  depth.value = 0
  const value = (instance.exports.run as (...values: number[]) => bigint)(...args)
  return {
    value,
    memory: new Uint8Array((instance.exports.memory as WebAssembly.Memory).buffer).slice(),
    fuelUsed: maxFuel - Number(fuel.value),
    depth: Number(depth.value),
  }
}

describe('Layer 3 — portable continuation prototype', () => {
  it('preserves hidden globals, live operands, indirect calls and memory growth across variable quanta', async () => {
    const bytes = wasm(LIVE_STATE_WAT)
    const program = await compileWasmContinuation(bytes, { maxMemoryBytes: 4 * PAGE, stackMemoryBytes: PAGE })
    await fc.assert(fc.asyncProperty(
      fc.integer({ min: 0, max: 10_000 }), fc.array(fc.integer({ min: 1, max: 40 }), { minLength: 1, maxLength: 4 }),
      async (input, schedule) => {
        const expected = await reference(bytes, [input], 10_000)
        const { result } = await finish(program, [input], schedule)
        expect(result.value).toBe(expected.value)
        expect(result.memory).toEqual(expected.memory)
        expect(result.fuelUsed).toBe(expected.fuelUsed)
        expect(expected.depth).toBe(0)
        const view = new DataView(result.memory.buffer, result.memory.byteOffset, result.memory.byteLength)
        expect(view.getBigInt64(8, true)).toBe(9007199254740996n)
        expect(view.getBigUint64(24, true)).toBe(0x8000000000000000n)
        expect(view.getBigUint64(32, true)).toBe(0x7ff8000012345678n)
        expect(view.getUint32(40, true)).toBe(0x7fc12345)
        expect(view.getUint32(44, true)).toBe(0x80000000)
        expect(view.getInt32(16, true)).toBe(1)
        expect(view.getInt32(20, true)).toBe(2)
        expect(result.memory.length).toBe(3 * PAGE)
        expect(new TextDecoder().decode(result.memory.subarray(48, 61))).toBe('resident data')
      },
    ), { numRuns: 8 })
  }, 120_000)

  it('produces identical checkpoint bytes for a fixed schedule and identical observables across schedules', async () => {
    const program = await compileWasmContinuation(wasm(LIVE_STATE_WAT), { maxMemoryBytes: 4 * PAGE, stackMemoryBytes: PAGE })
    const a = await finish(program, [17], [1, 23, 7])
    const b = await finish(program, [17], [1, 23, 7])
    const coarse = await finish(program, [17], [1000])
    expect(a.checkpoints.length).toBeGreaterThan(0)
    expect(a.checkpoints).toEqual(b.checkpoints)
    expect(a.checkpointHashes).toEqual(b.checkpointHashes)
    expect(a.result).toEqual(b.result)
    expect(a.result.value).toBe(coarse.result.value)
    expect(a.result.memory).toEqual(coarse.result.memory)
    expect(a.result.globals).toEqual(coarse.result.globals)
    expect(a.result.fuelUsed).toBe(coarse.result.fuelUsed)
  }, 120_000)

  it('keeps the original lifetime fuel cap across tight-loop yields and leaves the input checkpoint unchanged on failure', async () => {
    const bytes = wasm(`(module (memory (export "memory") 1 1)
      (func (export "run") (loop $again (br $again))))`)
    const program = await compileWasmContinuation(bytes, { maxMemoryBytes: PAGE, stackMemoryBytes: PAGE })
    let checkpoint: Uint8Array | undefined
    let suspensions = 0
    let failed = false
    for (let step = 0; step < 100; step++) {
      const before = checkpoint?.slice()
      let outcome: Awaited<ReturnType<typeof runWasmContinuationQuantum>>
      try {
        outcome = await runWasmContinuationQuantum(program, { entry: 'run', fuelPolicy: 'lifetime', maxFuel: 30, quantumFuel: 1 }, checkpoint)
      } catch (error) {
        if (before !== undefined) expect(checkpoint).toEqual(before)
        expect(error).toBeInstanceOf(Error)
        expect((error as Error).message).toMatch(/fuel/iu)
        failed = true
        break
      }
      expect(outcome.status).toBe('suspended')
      if (outcome.status !== 'suspended') throw new Error('infinite loop returned')
      checkpoint = outcome.checkpoint
      suspensions++
    }
    expect(suspensions).toBeGreaterThan(1)
    expect(failed).toBe(true)
  }, 120_000)

  it('advances a finite renewable prefix beyond one hard budget while bounding every transition', async () => {
    const bytes = wasm(`(module (memory (export "memory") 1 1)
      (func (export "run") (loop $again
        (i64.store (i32.const 0) (i64.add (i64.load (i32.const 0)) (i64.const 1)))
        (br $again))))`)
    const program = await compileWasmContinuation(bytes, { maxMemoryBytes: PAGE, stackMemoryBytes: PAGE })
    const schedule = [1, 11, 3, 7]
    let checkpoint: Uint8Array | undefined
    let cumulativeFuel = 0n
    let previousCounter = 0n
    for (let quantum = 0; quantum < 80; quantum++) {
      const outcome = await runWasmContinuationQuantum(program, {
        entry: 'run', fuelPolicy: 'per-transition', maxFuel: 64, quantumFuel: schedule[quantum % schedule.length]!,
      }, checkpoint)
      if (outcome.status !== 'suspended') throw new Error('infinite counter returned')
      if (quantum < 3) {
        const parts = await runContinuationParts(program, {
          entry: 'run', fuelPolicy: 'per-transition', maxFuel: 64, quantumFuel: schedule[quantum % schedule.length]!,
        }, checkpoint)
        if (parts.status !== 'suspended') throw Error('missing checkpoint parts')
        expect(parts.row[9]).toBe(parts.memory)
        expect(equalBytes(encodeCanonicalCbor(parts.row), outcome.checkpoint)).toBe(true)
        expect(parts.quantumFuelUsed).toBe(outcome.quantumFuelUsed)
        expect(parts.cumulativeFuelUsed).toBe(outcome.cumulativeFuelUsed)
      }
      expect(outcome.quantumFuelUsed).toBeGreaterThan(0)
      expect(outcome.quantumFuelUsed).toBeLessThanOrEqual(64)
      expect(outcome.fuelUsed).toBe(outcome.quantumFuelUsed)
      cumulativeFuel += BigInt(outcome.quantumFuelUsed)
      expect(outcome.cumulativeFuelUsed).toBe(cumulativeFuel)
      const counter = new DataView(outcome.memory.buffer, outcome.memory.byteOffset).getBigUint64(0, true)
      expect(counter).toBeGreaterThanOrEqual(previousCounter)
      previousCounter = counter
      checkpoint = outcome.checkpoint
    }
    expect(cumulativeFuel).toBeGreaterThan(64n)
    expect(previousCounter).toBeGreaterThan(0n)
    // The policy is part of the execution identity. A receiver cannot silently reinterpret
    // a renewable state as lifetime fuel, or increase the bound while resuming it.
    await expect(runWasmContinuationQuantum(program, {
      entry: 'run', fuelPolicy: 'lifetime', maxFuel: 64, quantumFuel: 1,
    }, checkpoint)).rejects.toThrow('WASM_CONTINUATION_CHECKPOINT_BINDING')
    await expect(runWasmContinuationQuantum(program, {
      entry: 'run', fuelPolicy: 'per-transition', maxFuel: 128, quantumFuel: 1,
    }, checkpoint)).rejects.toThrow('WASM_CONTINUATION_CHECKPOINT_BINDING')
    const before = checkpoint?.slice()
    // A soft allowance larger than the per-transition hard bound still fails atomically.
    await expect(runWasmContinuationQuantum(program, {
      entry: 'run', fuelPolicy: 'per-transition', maxFuel: 64, quantumFuel: 1000,
    }, checkpoint)).rejects.toThrow('WASM_CONTINUATION_FUEL_EXHAUSTED')
    expect(checkpoint).toEqual(before)
  }, 120_000)

  it('fails atomically when the explicitly bounded renewable counters are exhausted', async () => {
    const bytes = wasm(`(module (memory (export "memory") 1 1)
      (func (export "run") (loop $again (br $again))))`)
    const program = await compileWasmContinuation(bytes, {
      maxMemoryBytes: PAGE, stackMemoryBytes: PAGE, maxCounterBytes: 8,
    })
    const options = { entry: 'run', fuelPolicy: 'per-transition', maxFuel: 64, quantumFuel: 1 } as const
    const first = await runWasmContinuationQuantum(program, options)
    if (first.status !== 'suspended') throw new Error('infinite loop returned')
    const decoded = assertCanonicalCbor(first.checkpoint, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(decoded)) throw new Error('expected checkpoint row')
    // These are boundary inputs to a conditional transition, not claims that this enormous
    // prefix was actually executed. An eventual ancestry verifier must reject invented state.
    for (const field of [7, 8]) {
      const row = [...decoded] as CborValue[]
      row[field] = (1n << 64n) - 1n
      const boundary = encodeCanonicalCbor(row)
      const before = boundary.slice()
      await expect(runWasmContinuationQuantum(program, options, boundary))
        .rejects.toThrow('WASM_CONTINUATION_COUNTER_EXHAUSTED')
      expect(boundary).toEqual(before)
    }
    await expect(runWasmContinuationQuantum({ ...program, maxCounterBytes: 9 }, options, first.checkpoint))
      .rejects.toThrow('WASM_CONTINUATION_CHECKPOINT_BINDING')
  }, 120_000)

  it('refuses changed code, lifetime fuel, arguments or entry when restoring a checkpoint', async () => {
    const program = await compileWasmContinuation(wasm(LIVE_STATE_WAT), { maxMemoryBytes: 4 * PAGE, stackMemoryBytes: PAGE })
    const first = await runWasmContinuationQuantum(program, { entry: 'run', args: [3], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 1 })
    expect(first.status).toBe('suspended')
    if (first.status !== 'suspended') throw new Error('expected live checkpoint')
    const changes = [
      { entry: 'run', args: [3], fuelPolicy: 'lifetime', maxFuel: 20_000, quantumFuel: 1 },
      { entry: 'run', args: [4], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 1 },
      { entry: 'other', args: [3], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 1 },
      { entry: 'run', args: [3], fuelPolicy: 'per-transition', maxFuel: 10_000, quantumFuel: 1 },
    ] as const
    for (const options of changes) await expect(runWasmContinuationQuantum(program, options, first.checkpoint))
      .rejects.toThrow(/WASM_CONTINUATION_(CHECKPOINT_BINDING|ENTRY_INVALID)/u)
    const changed = await compileWasmContinuation(wasm(LIVE_STATE_WAT.replace('(i32.const 19)', '(i32.const 20)')), {
      maxMemoryBytes: 4 * PAGE, stackMemoryBytes: PAGE,
    })
    await expect(runWasmContinuationQuantum(changed, { entry: 'run', args: [3], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 7 }, first.checkpoint))
      .rejects.toThrow('WASM_CONTINUATION_CHECKPOINT_BINDING')
  }, 120_000)

  it.each(['lifetime', 'per-transition'] as const)('cannot evade the existing weighted call-depth limit with %s fuel', async (fuelPolicy) => {
    // Large declared frames make the weighted depth boundary reachable in a small number of
    // calls. A reset on every restore would otherwise hide the cumulative live recursion.
    const bytes = wasm(`(module (memory (export "memory") 1 1)
      (func $recurse (export "run") (local ${Array.from({ length: 512 }, () => 'i64').join(' ')}) (call $recurse)))`)
    const program = await compileWasmContinuation(bytes, { maxMemoryBytes: PAGE, stackMemoryBytes: 4 * PAGE })
    let checkpoint: Uint8Array | undefined
    let suspensions = 0
    let failure: unknown
    for (let quantum = 0; quantum < 64; quantum++) {
      let outcome: Awaited<ReturnType<typeof runWasmContinuationQuantum>>
      try {
        outcome = await runWasmContinuationQuantum(program, { entry: 'run', fuelPolicy, maxFuel: 100_000, quantumFuel: 20 }, checkpoint)
      } catch (error) { failure = error; break }
      if (outcome.status !== 'suspended') throw new Error('infinite recursion returned')
      checkpoint = outcome.checkpoint
      suspensions++
    }
    expect(suspensions).toBeGreaterThan(0)
    expect(failure).toBeInstanceOf(Error)
    expect((failure as Error).message).toBe('WASM_CONTINUATION_DEPTH_EXHAUSTED')
  }, 120_000)

  it('rejects constructor execution before the host can install fuel and suspension state', async () => {
    const bytes = wasm(`(module (memory (export "memory") 1 1)
      (func $constructor (i32.store (i32.const 0) (i32.const 99)))
      (start $constructor)
      (func (export "run") (result i32) (i32.load (i32.const 0))))`)
    await expect(compileWasmContinuation(bytes, { maxMemoryBytes: PAGE, stackMemoryBytes: PAGE }))
      .rejects.toThrow('WASM_MODULE_REJECTED:start_function')
  })

  it('hashes a program\'s bytes once: a later quantum compares the bytes it is given, and refuses others under the hash', async () => {
    const program = await compileWasmContinuation(wasm(LIVE_STATE_WAT), { maxMemoryBytes: 4 * PAGE, stackMemoryBytes: PAGE })
    const options = { entry: 'run', args: [9], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 1 } as const
    const hashed = () => perfCounters()['wasm-continuation.program-hash'] ?? 0
    resetPerfCounters()
    const first = await runWasmContinuationQuantum({ ...program, bytes: program.bytes.slice() }, options)
    if (first.status !== 'suspended') throw new Error('expected live checkpoint')
    // Hashed here, or by an earlier run of the same program
    expect(hashed()).toBeLessThanOrEqual(1)
    const before = hashed()
    // The same bytes again, in another buffer (as read from the store for each quantum): not hashed
    const again = await runWasmContinuationQuantum({ ...program, bytes: program.bytes.slice() }, options, first.checkpoint)
    expect(hashed()).toBe(before)
    // The same transition as from a program hashed now
    const control = await runWasmContinuationQuantum({ ...program, bytes: program.bytes.slice() }, options, first.checkpoint)
    expect(again).toEqual(control)
    // A byte changed, or one fewer, under the same hash: refused
    const changed = program.bytes.slice()
    changed[changed.length - 1]! ^= 1
    await expect(runWasmContinuationQuantum({ ...program, bytes: changed }, options, first.checkpoint)).rejects.toThrow('WASM_CONTINUATION_PROGRAM_IDENTITY')
    await expect(runWasmContinuationQuantum({ ...program, bytes: program.bytes.slice(0, -1) }, options, first.checkpoint)).rejects.toThrow('WASM_CONTINUATION_PROGRAM_IDENTITY')
    // Unaligned bytes compare as well as aligned ones
    const shifted = new Uint8Array(program.bytes.byteLength + 1)
    shifted.set(program.bytes, 1)
    expect(await runWasmContinuationQuantum({ ...program, bytes: shifted.subarray(1) }, options, first.checkpoint)).toEqual(control)
    shifted[1]! ^= 1
    await expect(runWasmContinuationQuantum({ ...program, bytes: shifted.subarray(1) }, options, first.checkpoint)).rejects.toThrow('WASM_CONTINUATION_PROGRAM_IDENTITY')
  })

  it('validates bit-image sizes and private-stack bounds before accepting a resumed transition', async () => {
    const program = await compileWasmContinuation(wasm(LIVE_STATE_WAT), { maxMemoryBytes: 4 * PAGE, stackMemoryBytes: PAGE })
    const options = { entry: 'run', args: [9], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 1 } as const
    const first = await runWasmContinuationQuantum(program, options)
    if (first.status !== 'suspended') throw new Error('expected live checkpoint')
    const decoded = assertCanonicalCbor(first.checkpoint, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(decoded)) throw new Error('expected checkpoint row')
    const row = decoded as readonly CborValue[]
    expect(row).toHaveLength(12)
    const memory = row[9] as Uint8Array, stack = row[10] as Uint8Array, globals = row[11] as Uint8Array
    const mutations: readonly [number, Uint8Array, string][] = [
      [9, memory.slice(1), 'CHECKPOINT_MEMORY'],
      [10, stack.slice(0, stack.length - 1), 'CHECKPOINT_MEMORY'],
      [11, globals.slice(0, globals.length - 1), 'CHECKPOINT_GLOBALS'],
    ]
    const wrongPointer = stack.slice()
    new DataView(wrongPointer.buffer).setUint32(0, wrongPointer.length + 4, true)
    for (const [field, bytes, code] of [...mutations, [10, wrongPointer, 'CHECKPOINT_STACK'] as const]) {
      const changed = [...row]
      changed[field] = bytes
      await expect(runWasmContinuationQuantum(program, options, encodeCanonicalCbor(changed)))
        .rejects.toThrow(`WASM_CONTINUATION_${code}`)
    }
    const modifiedProgram = { ...program, bytes: program.bytes.slice() }
    modifiedProgram.bytes[modifiedProgram.bytes.length - 1]! ^= 1
    await expect(runWasmContinuationQuantum(modifiedProgram, options, first.checkpoint))
      .rejects.toThrow('WASM_CONTINUATION_PROGRAM_IDENTITY')
    // These are structural checks on conditional inputs; computational ancestry still needs
    // replay from the admitted seed and cannot be established by recomputing a snapshot hash.
  }, 120_000)

  it('fails closed for unrepresented mutable tables, segment state, references and host imports', async () => {
    const cases = [
      `(module (memory (export "memory") 1 1) (table 1 1 funcref)
        (func (export "run") (table.set (i32.const 0) (ref.null func))))`,
      `(module (memory (export "memory") 1 1) (data $segment "old bytes")
        (func (export "run") (data.drop $segment)))`,
      `(module (memory (export "memory") 1 1) (global $ref (mut externref) (ref.null extern))
        (func (export "run")))`,
      `(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1 1) (func (export "run") (drop (call $write (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))))`,
    ]
    for (const wat of cases) {
      await expect(compileWasmContinuation(wasm(wat), { maxMemoryBytes: PAGE, stackMemoryBytes: PAGE }))
        .rejects.toThrow(/WASM_(CONTINUATION_UNSUPPORTED|MODULE_REJECTED)/u)
    }
  }, 120_000)
})
