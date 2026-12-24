import { describe, expect, it } from 'vitest'
import { HostFaultError } from './sandbox-errors.js'
import { assemble } from './wasm-deep-calls-test-programs.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { runContinuationParts, runWasmContinuationQuantum, WasmContinuationFailure } from './wasm-continuation-prototype.js'
import { compareCall, Host, ofRun, OPTIONS, reference } from './wasm-pausing-compare.fixture.js'
import { compilePausing } from './wasm-pausing.js'
import { PausingRunner } from './wasm-pausing-run.fixture.js'

const PAGE = 65_536

describe('Part B: deferred trap-fuel settlement with exact-trap replay', () => {
  const cases: readonly { readonly name: string; readonly wat: string; readonly entry: string; readonly args: readonly (number | bigint)[] }[] = [
    {
      name: 'load OOB in first iteration',
      wat: `(module (memory (export "memory") 1 1)
        (func (export "run") (param i32) (result i32)
          (i32.load (local.get 0))))`,
      entry: 'run',
      args: [PAGE],
    },
    {
      name: 'store OOB in later loop round',
      wat: `(module (memory (export "memory") 1 1)
        (func (export "run") (param $n i32) (result i32)
          (local $i i32)
          (loop $l
            (i32.store (i32.mul (local.get $i) (i32.const 16384)) (local.get $i))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $l (i32.lt_u (local.get $i) (local.get $n))))
          (local.get $i)))`,
      entry: 'run',
      args: [10],
    },
    {
      name: 'i32.div_s by zero inside callee after call',
      wat: `(module (memory (export "memory") 1 1)
        (func $div (param i32 i32) (result i32)
          (i32.store (i32.const 0) (local.get 0))
          (i32.div_s (local.get 0) (local.get 1)))
        (func (export "run") (param i32) (result i32)
          (i32.add (call $div (i32.const 42) (i32.const 7)) (call $div (i32.const 42) (local.get 0)))))`,
      entry: 'run',
      args: [0],
    },
    {
      name: 'i32.div_s INT_MIN / -1 overflow',
      wat: `(module (memory (export "memory") 1 1)
        (func (export "run") (result i32)
          (i32.div_s (i32.const -2147483648) (i32.const -1))))`,
      entry: 'run',
      args: [],
    },
    {
      name: 'i32.rem_u by zero in loop',
      wat: `(module (memory (export "memory") 1 1)
        (func (export "run") (result i32)
          (local $i i32)
          (local.set $i (i32.const 4))
          (loop $l
            (local.set $i (i32.sub (local.get $i) (i32.const 1)))
            (drop (i32.rem_u (i32.const 99) (local.get $i)))
            (br_if $l (local.get $i)))
          (i32.const 0)))`,
      entry: 'run',
      args: [],
    },
    {
      name: 'i32.trunc_f32_s on NaN',
      wat: `(module (memory (export "memory") 1 1)
        (func (export "run") (result i32)
          (i32.trunc_f32_s (f32.div (f32.const 0) (f32.const 0)))))`,
      entry: 'run',
      args: [],
    },
    {
      name: 'i64.trunc_f64_u on negative value',
      wat: `(module (memory (export "memory") 1 1)
        (func (export "run") (result i64)
          (i64.trunc_f64_u (f64.const -1.5))))`,
      entry: 'run',
      args: [],
    },
    {
      name: 'unreachable after memory stores',
      wat: `(module (memory (export "memory") 1 1)
        (func (export "run")
          (i32.store (i32.const 0) (i32.const 7))
          (unreachable)))`,
      entry: 'run',
      args: [],
    },
    {
      name: 'trap after host call with output',
      wat: `(module
        (import "wasi_snapshot_preview1" "host" (func $h (param i32) (result i32)))
        (memory (export "memory") 1 1)
        (func (export "run") (result i32)
          (local $v i32)
          (local.set $v (call $h (i32.const 12)))
          (i32.store (i32.const 0) (local.get $v))
          (i32.div_s (local.get $v) (i32.const 0))))`,
      entry: 'run',
      args: [],
    },
  ]

  for (const c of cases) {
    it(`matches canonical fuel and outcome for ${c.name}`, () => {
      const bytes = assemble(c.wat)
      const status = compareCall(bytes, c.entry, c.args, 10_000n)
      expect(status).toBe('trapped')
    })
  }

  it('omits fuel global write before loads/stores when exactTrap is false and emits it when true', () => {
    const bytes = assemble(`(module (memory (export "memory") 1 1)
      (func (export "run") (param $n i32) (result i32)
        (local $i i32) (local $s i32)
        (loop $l
          (local.set $s (i32.add (local.get $s) (i32.load (i32.and (local.get $i) (i32.const 4092)))))
          (local.set $i (i32.add (local.get $i) (i32.const 4)))
          (br_if $l (i32.lt_u (local.get $i) (local.get $n))))
        (local.get $s)))`)
    const fast = compilePausing(bytes, { memoryMaxBytes: PAGE })
    const exact = compilePausing(bytes, { memoryMaxBytes: PAGE, exactTrap: true })
    expect(fast.bytes.length).toBeLessThan(exact.bytes.length)
  })

  it('detects fuel exhaustion inside the same stretch as a trapping load via exact-trap replay', async () => {
    const bytes = assemble(`(module (memory (export "memory") 1 1)
      (func (export "run") (result i32)
        (local $x i32)
        (local.set $x (i32.const 1))
        (local.set $x (i32.add (local.get $x) (i32.const 2)))
        (local.set $x (i32.add (local.get $x) (i32.const 3)))
        (local.set $x (i32.add (local.get $x) (i32.const 4)))
        (i32.load (i32.const 65536))))`)
    const expectedFull = reference(bytes, 'run', [], 100n)
    expect(expectedFull.status).toBe('trapped')
    const needed = expectedFull.fuel!

    // With one unit less than the stretch cost, exact-trap replay classifies as fuel_exhausted, NOT trapped.
    const program = await compileWasmContinuation(bytes, { maxMemoryBytes: PAGE })
    await expect(runWasmContinuationQuantum(program, {
      entry: 'run', fuelPolicy: 'lifetime', maxFuel: Number(needed - 1n), quantumFuel: Number(needed - 1n),
    })).rejects.toMatchObject({ code: 'WASM_CONTINUATION_FUEL_EXHAUSTED' })

    // With enough fuel, exact-trap replay reports GUEST_TRAP with exact fuelUsed equal to canonical.
    try {
      await runWasmContinuationQuantum(program, {
        entry: 'run', fuelPolicy: 'lifetime', maxFuel: 100, quantumFuel: 100,
      })
      expect.unreachable('must trap')
    } catch (err) {
      expect(err).toBeInstanceOf(WasmContinuationFailure)
      expect((err as WasmContinuationFailure).code).toBe('WASM_CONTINUATION_GUEST_TRAP')
      expect((err as WasmContinuationFailure).fuelUsed).toBe(Number(needed))
    }
  })

  it('replays a trap after resuming from a checkpoint with exact fuel', async () => {
    const bytes = assemble(`(module (memory (export "memory") 1 1)
      (func (export "run") (result i32)
        (local $i i32)
        (loop $l
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (if (i32.eq (local.get $i) (i32.const 25)) (then (drop (i32.load (i32.const 65536)))))
          (br_if $l (i32.lt_u (local.get $i) (i32.const 50))))
        (local.get $i)))`)
    const canonical = reference(bytes, 'run', [], 10_000n)
    expect(canonical.status).toBe('trapped')

    const program = await compileWasmContinuation(bytes, { maxMemoryBytes: PAGE, polls: 'io+fuel' })
    const s1 = await runWasmContinuationQuantum(program, { entry: 'run', fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 120 })
    expect(s1.status).toBe('suspended')
    if (s1.status !== 'suspended') return
    try {
      await runWasmContinuationQuantum(program, { entry: 'run', fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 10_000 }, s1.checkpoint)
      expect.unreachable('must trap')
    } catch (err) {
      expect(err).toBeInstanceOf(WasmContinuationFailure)
      expect((err as WasmContinuationFailure).code).toBe('WASM_CONTINUATION_GUEST_TRAP')
      expect(s1.fuelUsed + (err as WasmContinuationFailure).fuelUsed!).toBe(Number(canonical.fuel!))
    }
  })

  it('raises HostFaultError when expectTrap is set and the exact-trap run does not trap', async () => {
    const bytes = assemble(`(module (memory (export "memory") 1 1)
      (func (export "run") (result i32) (i32.const 42)))`)
    const program = await compileWasmContinuation(bytes, { maxMemoryBytes: PAGE })
    await expect(runContinuationParts(program, {
      entry: 'run', fuelPolicy: 'lifetime', maxFuel: 1000, quantumFuel: 1000, exactTrap: true, expectTrap: true,
    })).rejects.toBeInstanceOf(HostFaultError)
  })

  it('replays a trap with a warm checked instance and gives exact canonical fuel', () => {
    const bytes = assemble(`(module (memory (export "memory") 1 1)
      (func (export "run") (result i32)
        (i32.store (i32.const 0) (i32.const 9))
        (i32.load (i32.const 65536))))`)
    const program = compilePausing(bytes, { ...OPTIONS, pages: 'checked' })
    const host = new Host()
    const runner = new PausingRunner(program, host.imports)
    const outcome = runner.start('run', [], 1000n)
    expect(ofRun(outcome, 1000n, host)).toEqual(reference(bytes, 'run', [], 1000n))
  })
})
