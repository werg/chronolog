import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import {
  clearWarmContinuationInstances, runWasmContinuationQuantum, type WasmContinuationProgram, type WasmContinuationQuantumResult,
} from './wasm-continuation-prototype.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { assemble, PROGRAM, randomProgram } from './wasm-deep-calls-test-programs.js'

// A program that can be stopped keeps the frames of nested calls in its checkpoint, however many there are.

const PAGE = 65_536
type Args = readonly (number | bigint)[]
type Exports = Record<string, (...args: Args) => number | bigint> & { readonly memory: WebAssembly.Memory }
const start = (bytes: Uint8Array): Exports => new WebAssembly.Instance(new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>)).exports as Exports

/** Runs `entry` to its end in quanta of `quantumFuel`, each in a new instance from the checkpoint's bytes. */
async function finish(program: WasmContinuationProgram, entry: string, args: Args, quantumFuel = 1e9) {
  let checkpoint: Uint8Array | undefined, stops = 0, longest = 0
  for (;;) {
    const result: WasmContinuationQuantumResult = await runWasmContinuationQuantum(program, { entry, args, fuelPolicy: 'lifetime', maxFuel: 1e9, quantumFuel }, checkpoint)
    if (result.status === 'returned') return { value: result.value, fuel: result.cumulativeFuelUsed, memory: result.memory, stops, longest }
    checkpoint = result.checkpoint
    longest = Math.max(longest, checkpoint.length)
    stops++
  }
}

describe('calls nested deeply in a program that can be stopped', () => {
  it('give the plain program\'s results at every depth, for the same fuel wherever quanta end', { timeout: 60_000 }, async () => {
    const source = assemble(PROGRAM), plain = start(source)
    for (const polls of ['io', 'io+fuel'] as const) {
      const program = await compileWasmContinuation(source, { maxMemoryBytes: 10 * PAGE, polls })
      for (const n of [0, 1, 335, 336, 337, 338, 671, 672, 673, 674, 1023, 1024, 1025, 5_000]) {
        for (const [entry, args] of [['sum', [n]], ['even', [BigInt(n)]], ['ping', [n, 1.5, 0.5]], ['mark', [n]]] as const) {
          const whole = await finish(program, entry, args)
          expect(whole, `${entry} ${n}`).toMatchObject({ value: plain[entry]!(...args), stops: 0 })
          if (n < 300 || n === 1024 || n === 5_000) {
            const parts = await finish(program, entry, args, 9_973)
            expect({ value: parts.value, fuel: parts.fuel, memory: parts.memory }).toEqual({ value: whole.value, fuel: whole.fuel, memory: whole.memory })
          }
        }
      }
      // Up and down across a chunk's edge
      for (const n of [330, 336, 666, 672, 1_340]) expect((await finish(program, 'edge', [n, 9], 5_000)).value).toBe(18)
      await expect(finish(program, 'crash', [5_000])).rejects.toThrow('WASM_CONTINUATION_GUEST_TRAP')
    }
  })

  it('may be of functions with thousands of locals', { timeout: 60_000 }, async () => {
    // 563 units of depth each: two of them are more than a stack holds
    const program = await compileWasmContinuation(assemble(`(module (memory 1 1)
      (func $small (param i32) (result i64) (if (result i64) (local.get 0) (then (i64.add (i64.const 1) (call $small (i32.sub (local.get 0) (i32.const 1))))) (else (i64.const 0))))
      (func $heavy (export "heavy") (param i32) (result i64) (local ${'i64 '.repeat(9000)})
        (local.set 9000 (i64.extend_i32_u (local.get 0)))
        (local.set 1 (call $small (i32.const 700)))
        (if (local.get 0) (then (local.set 1 (i64.add (local.get 1) (call $heavy (i32.sub (local.get 0) (i32.const 1)))))))
        (i64.add (local.get 1) (local.get 9000))))`), { maxMemoryBytes: PAGE })
    const whole = await finish(program, 'heavy', [12])
    expect(whole).toMatchObject({ value: 13n * 700n + 78n, stops: 0 })
    const parts = await finish(program, 'heavy', [12], 9_973)
    expect(parts).toMatchObject({ value: whole.value, fuel: whole.fuel })
    expect(parts.stops).toBeGreaterThan(5)
  })

  it('agree with the plain program on random programs, stopped anywhere', { timeout: 120_000 }, async () => {
    let deepest = 0
    for (let seed = 1; seed <= 30; seed++) {
      const random = randomProgram(seed), source = assemble(random.text.replace('(global $fuel (mut i32) (i32.const 0))', '(global $fuel (mut i32) (i32.const 8000))'))
      const program = await compileWasmContinuation(source, { maxMemoryBytes: PAGE, polls: 'io+fuel' })
      for (const depth of [30, 900, 3_000]) {
        const { name, args } = random.call(depth), plain = start(source), value = plain[name]!(...args)
        const words = (memory: Uint8Array): number[] => [...new Uint32Array(memory.slice(0, 32).buffer)]
        for (const quantum of [1e9, 7_001 + seed]) {
          const run = await finish(program, name, args, quantum)
          expect([run.value, ...words(run.memory)], `seed ${seed}, ${name}(${args.join()}) by ${quantum}`).toEqual([value, ...words(new Uint8Array(plain.memory.buffer))])
          deepest = Math.max(deepest, run.longest - PAGE)
        }
      }
    }
    // Some of them stopped with frames of many chunks
    expect(deepest).toBeGreaterThan(20_000)
  })

  it('pass several results and end where the memory for frames does, at the same call in quanta of any size', async () => {
    const source = assemble(`(module (memory 1 1)
      (func $two (param i32) (result i64 f32) (local $a i64) (local $b f32)
        (if (i32.eqz (local.get 0)) (then (return (tuple.make 2 (i64.const 7) (f32.const 0.5)))))
        (i32.store (i32.const 0) (local.get 0))
        (tuple.drop 2 (call $two (i32.sub (local.get 0) (i32.const 1))))
        (tuple.make 2 (i64.extend_i32_u (local.get 0)) (f32.const 1.5)))
      (func $down (param i32) (result i32) (i32.store (i32.const 0) (local.get 0))
        (if (result i32) (local.get 0) (then (i32.add (i32.const 1) (call $down (i32.sub (local.get 0) (i32.const 1))))) (else (i32.const 0))))
      (func (export "two") (param i32) (result i64) (tuple.extract 2 0 (call $two (local.get 0))))
      (func (export "down") (param i32) (result i32) (call $down (local.get 0))))`)
    const program = await compileWasmContinuation(source, { maxMemoryBytes: PAGE, stackMemoryBytes: PAGE })
    expect((await finish(program, 'two', [3_000], 5_000)).value).toBe(3_000n)
    expect((await finish(program, 'down', [3_000], 5_000)).value).toBe(3_000)
    // The deepest that ends well, found in one quantum, is the deepest in any
    let deepest = 3_000, over = 100_000
    while (over - deepest > 1) {
      const middle = (deepest + over) >> 1
      try { await finish(program, 'down', [middle]); deepest = middle } catch { over = middle }
    }
    for (const quantumFuel of [1e9, 40_000, 7_919]) {
      expect((await finish(program, 'down', [deepest], quantumFuel)).value).toBe(deepest)
      await expect(finish(program, 'down', [over], quantumFuel)).rejects.toThrow('WASM_CONTINUATION_DEPTH_EXHAUSTED')
    }
  })

  it('run functions with large frames, up to the most a one-shot program has for all its calls', async () => {
    for (const locals of [300, 3_000, 5_400, 8_000, 16_000, 16_400]) {
      const large = `(local ${'i32 '.repeat(locals)})`
      const source = assemble(`(module (memory (export "memory") 1 1)
        (func $leaf (param i32) (result i32) ${large} (i32.add (local.get 0) (i32.const 1)))
        (func $small (param i32) (result i32) (if (result i32) (local.get 0) (then (call $big (i32.sub (local.get 0) (i32.const 1)))) (else (call $leaf (i32.const 0)))))
        (func $big (param i32) (result i32) ${large} (i32.add (i32.const 1) (i32.add (call $leaf (i32.const 0)) (call $small (local.get 0)))))
        (func (export "run") (param i32) (result i32) (call $small (local.get 0))))`)
      const program = await compileWasmContinuation(source, { maxMemoryBytes: PAGE })
      for (const quantumFuel of [1e9, 20_000]) {
        const run = finish(program, 'run', [40], quantumFuel)
        if (locals > 16_380) await expect(run).rejects.toThrow('WASM_CONTINUATION_DEPTH_EXHAUSTED')
        else expect((await run).value).toBe(81)
      }
    }
  })

  it('wait for input in the deepest call, and go on alike on a replica that has only the checkpoint, on one that ran it all, and in a fork', { timeout: 60_000 }, async () => {
    const source = assemble(`(module
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1 2)
      (func $byte (result i32) (i32.store (i32.const 0) (i32.const 16)) (i32.store (i32.const 4) (i32.const 1))
        (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))) (i32.load8_u (i32.const 16)))
      (func $down (param i32 i64) (result i64) (local $kept i64)
        (local.set $kept (i64.mul (local.get 1) (i64.const 3)))
        (if (result i64) (local.get 0)
          (then (i64.xor (local.get $kept) (call $down (i32.sub (local.get 0) (i32.const 1)) (i64.add (local.get 1) (i64.const 1)))))
          (else (i64.extend_i32_u (i32.add (call $byte) (call $byte))))))
      (func (export "_start") (call $exit (i32.and (i32.wrap_i64 (call $down (i32.const 5000) (i64.const 11))) (i32.const 127)))))`)
    let kept = 0n
    for (let n = 0n; n < 5_000n; n++) kept ^= (11n + n) * 3n
    const status = (text: string): number => Number((kept ^ BigInt(text.charCodeAt(0) + text.charCodeAt(1))) & 127n)
    for (const residency of [false, true]) {
      const compiled = await compileWasmContinuation(source, { maxMemoryBytes: 2 * PAGE, allowWasi: true, polls: 'io+fuel', residency })
      const replica = async (store = new MemoryBytesStore()) => {
        const cas = new ContentAddressedStore({ store })
        const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: {}, maxMemoryBytes: 2 * PAGE, maxFuel: 1e9, program: await putWasmContinuationProgram(cas, compiled, 'public') }
        return async (quantum: Record<string, JsonValue>) => {
          const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', tty: { raw: true }, ...quantum } } })
          await cas.looseSettled
          return output as { status: string; checkpointRoot: string; exitCode?: number }
        }
      }
      const type = (from: { checkpointRoot: string }, data: string) => ({ checkpointRoot: from.checkpointRoot, deliveries: [{ kind: 'stdin', data }] })
      const store = new MemoryBytesStore(), first = await replica(store), all = await replica()
      const waiting = await first({})
      expect(waiting).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
      expect(await all({})).toEqual(waiting)
      // From the instance that stopped, still warm
      const warm = await first(type(waiting, 'a'))
      expect(warm).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
      clearWarmContinuationInstances()
      const cold = await (await replica(store))(type(waiting, 'a'))
      expect(cold).toEqual(warm)
      expect(await all(type(waiting, 'a'))).toEqual(warm)
      for (const next of 'bz') expect(await (await replica(store))(type(warm, next))).toMatchObject({ status: 'exited', exitCode: status(`a${next}`) })
      expect(await first(type(waiting, 'xy'))).toMatchObject({ status: 'exited', exitCode: status('xy') })
    }
  })

  it('nest between a program and a library it loads, which has half of the engine\'s stack while the host calls it', { timeout: 60_000 }, async () => {
    const main = assemble(`(module
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
      (import "env" "dlsym" (func $dlsym (param i32 i32) (result i32)))
      (type $down (func (param i32) (result i32)))
      (memory (export "memory") 2 2) (table (export "__indirect_function_table") 1 funcref) (global $lib (mut i32) (i32.const 0))
      (data (i32.const 64) "/pkg/lib/x.so\\00") (data (i32.const 96) "side\\00")
      (func (export "aligned_alloc") (param i32 i32) (result i32) (i32.const 1024))
      (func $main (export "main_down") (type $down) (if (result i32) (local.get 0)
        (then (i32.add (i32.const 1) (call_indirect (type $down) (i32.sub (local.get 0) (i32.const 1)) (global.get $lib)))) (else (i32.const 0))))
      (func (export "_start") (global.set $lib (call $dlsym (call $dlopen (i32.const 64) (i32.const 2)) (i32.const 96)))
        (call $exit (i32.eq (call $main (i32.const 5001)) (i32.const 5001)))))`)
    const library = (constructorDepth: number): Uint8Array => {
      const body = assemble(`(module
        (import "env" "memory" (memory 1)) (import "env" "__indirect_function_table" (table 1 funcref))
        (import "env" "main_down" (func $main (param i32) (result i32)))
        (func (export "side") (param i32) (result i32) (if (result i32) (local.get 0) (then (i32.add (i32.const 1) (call $main (i32.sub (local.get 0) (i32.const 1))))) (else (i32.const 0))))
        (func $deep (param i32) (result i32) (if (result i32) (local.get 0) (then (i32.add (i32.const 1) (call $deep (i32.sub (local.get 0) (i32.const 1))))) (else (i32.const 0))))
        (func (export "__wasm_call_ctors") (drop (call $deep (i32.const ${constructorDepth})))))`)
      const content = [8, ...new TextEncoder().encode('dylink.0'), 1, 4, 16, 2, 0, 0]
      return new Uint8Array([...body.subarray(0, 8), 0, content.length, ...content, ...body.subarray(8)])
    }
    const compiled = await compileWasmContinuation(main, { maxMemoryBytes: 2 * PAGE, allowWasi: true, polls: 'io+fuel' })
    const run = async (constructorDepth: number, quantumFuel: number) => {
      const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
      const lib = (await putTreeDag(cas, { 'x.so': library(constructorDepth) }, 'public')).ref
      const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib }, maxMemoryBytes: 2 * PAGE, maxFuel: 1e8, program: await putWasmContinuationProgram(cas, compiled, 'public') }
      let from = {}
      for (let steps = 1; ; steps++) {
        const replica = new ContentAddressedStore({ store })
        clearWarmContinuationInstances()
        const output = (await executeWasiProcV3({ cas: replica, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', quantumFuel, ...from } } })).output as { status?: string; rejected?: string; exitCode?: number; checkpointRoot?: string; cumulativeFuelUsed?: string }
        await replica.looseSettled
        if (output.status !== 'suspended') return { steps, exitCode: output.exitCode, fuel: output.cumulativeFuelUsed, rejected: output.rejected }
        from = { checkpointRoot: output.checkpointRoot }
      }
    }
    const whole = await run(300, 1e8), parts = await run(300, 10_000)
    expect(whole).toMatchObject({ steps: 1, exitCode: 1 })
    expect(parts.steps).toBeGreaterThan(5)
    expect({ ...parts, steps: 1 }).toEqual(whole)
    expect(await run(3_000, 1e8)).toMatchObject({ rejected: 'wasi:wasm_continuation_depth_exhausted' })
  })
})
