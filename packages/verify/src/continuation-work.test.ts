import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import {
  createContinuationWorkMeter, type ContinuationWorkKind, type ContinuationWorkPolicy,
  type ContinuationWorkSnapshot,
} from '../../../tools/prototypes/continuation-work.mjs'

const policy: ContinuationWorkPolicy = {
  fuelPolicy: 'per-transition', maxFuel: 1_000, taskSliceFuel: 80, maxTasks: 5, maxCounterBytes: 8,
}
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T
const frozen = (value: ContinuationWorkSnapshot): ContinuationWorkSnapshot => {
  Object.freeze(value.policy); Object.freeze(value.byKind)
  value.tasks.forEach(Object.freeze); Object.freeze(value.tasks)
  return Object.freeze(value)
}
const start = (overrides: Partial<ContinuationWorkPolicy> = {}) => {
  const meter = createContinuationWorkMeter({ ...policy, ...overrides })
  meter.beginTransition({ quantumFuel: 10 })
  return meter
}

describe('Layer 3 — one shared continuation work budget', () => {
  it('charges kernel, userspace and host work against the same hard transition cap', () => {
    const meter = start({ maxFuel: 10 })
    meter.debit({ kind: 'kernel', units: 4, taskId: 1 })
    meter.debit({ kind: 'user', units: 4, taskId: 1 })
    // Neither a callback into the kernel nor a clone into another task supplies
    // a new cap. The failure happens before publishing a successful successor.
    expect(() => meter.debit({ kind: 'host', units: 3, taskId: 2 })).toThrow('HARD_FUEL')
    expect(() => meter.finishTransition()).toThrow('FAILED_CANDIDATE')
    expect(() => meter.snapshot()).toThrow('FAILED_CANDIDATE')
    expect(() => meter.beginTransition({ quantumFuel: 1 })).toThrow('FAILED_CANDIDATE')
  })

  it('does not refill active or lifetime caps by starting another module or yielding', () => {
    const nested = start()
    nested.debit({ kind: 'user', units: 9, taskId: 1 })
    expect(() => nested.beginTransition({ quantumFuel: 10 })).toThrow('TRANSITION_ACTIVE')
    expect(() => nested.finishTransition()).toThrow('FAILED_CANDIDATE')

    const meter = start({ fuelPolicy: 'lifetime', maxFuel: 12 })
    meter.debit({ kind: 'user', units: 10, taskId: 1 })
    meter.finishTransition()
    const predecessor = frozen(meter.snapshot())
    const continued = createContinuationWorkMeter({ ...policy, fuelPolicy: 'lifetime', maxFuel: 12 }, predecessor)
    continued.beginTransition({ quantumFuel: 3 })
    expect(() => continued.debit({ kind: 'host', units: 3 })).toThrow('HARD_FUEL')
    expect(predecessor.cumulativeFuelUsed).toBe('10')
  })

  it('renews only the transition cap and preserves task scheduling debt', () => {
    const meter = start({ maxFuel: 50 })
    meter.debit({ kind: 'user', units: 45, taskId: 1 })
    meter.finishTransition()
    const resumed = createContinuationWorkMeter({ ...policy, maxFuel: 50 }, meter.snapshot())
    resumed.beginTransition({ quantumFuel: 50 })
    expect(resumed.debit({ kind: 'user', units: 40, taskId: 1 })).toEqual({
      yieldRequested: false, taskPreemptionRequested: true,
    })
    expect(resumed.task(1).sliceFuelUsed).toBe(85n)
    expect(resumed.debit({ kind: 'kernel', units: 1, taskId: 1 }).taskPreemptionRequested).toBe(true)
    resumed.acknowledgeTaskSlice(1)
    expect(resumed.task(1)).toMatchObject({ userFuelUsed: 85n, sliceFuelUsed: 0n, completedSlices: 1n })
    expect(resumed.finishTransition()).toMatchObject({ fuelUsed: 41, cumulativeFuelUsed: 86n, transitionIndex: 2n })
    expect(resumed.snapshot().tasks).toEqual([{ id: 1, userFuelUsed: '85', sliceFuelUsed: '0', completedSlices: '1' }])
  })

  it('charges restoration and serialization without spending the soft execution allowance', () => {
    const meter = start({ maxFuel: 100 })
    expect(meter.debit({ kind: 'restore', units: 70 })).toEqual({ yieldRequested: false, taskPreemptionRequested: false })
    expect(meter.debit({ kind: 'kernel', units: 9 }).yieldRequested).toBe(false)
    expect(meter.debit({ kind: 'host', units: 1 }).yieldRequested).toBe(true)
    expect(meter.debit({ kind: 'snapshot', units: 20 }).yieldRequested).toBe(true)
    expect(meter.finishTransition()).toMatchObject({ fuelUsed: 100, quantumFuelUsed: 10,
      byKind: { kernel: 9, user: 0, host: 1, restore: 70, snapshot: 20 } })

    const failure = start({ maxFuel: 50 })
    failure.debit({ kind: 'restore', units: 49 })
    failure.debit({ kind: 'user', units: 1, taskId: 1 })
    expect(() => failure.debit({ kind: 'snapshot', units: 1 })).toThrow('HARD_FUEL')
    expect(() => failure.snapshot()).toThrow('FAILED_CANDIDATE')
  })

  it('preserves accounting and task schedule when only machine checkpoint boundaries change', async () => {
    type Debit = { readonly kind: 'kernel' | 'user' | 'host'; readonly units: number; readonly taskId: number }
    const run = (debits: readonly Debit[], schedule: readonly number[]) => {
      let meter = createContinuationWorkMeter(policy), index = 0
      meter.beginTransition({ quantumFuel: schedule[0]! })
      for (const [position, debit] of debits.entries()) {
        meter.debit(debit)
        // This is a fixed scheduling-boundary sequence, independent of the
        // frequency at which a host pauses and restores the whole machine.
        if (meter.task(debit.taskId).preemptionRequested) meter.acknowledgeTaskSlice(debit.taskId)
        if (meter.shouldYield() && position + 1 < debits.length) {
          meter.finishTransition()
          meter = createContinuationWorkMeter(policy, frozen(meter.snapshot()))
          index++
          meter.beginTransition({ quantumFuel: schedule[index % schedule.length]! })
        }
      }
      meter.finishTransition()
      const { transitions: _transitions, ...semantic } = meter.snapshot()
      return semantic
    }
    await fc.assert(fc.asyncProperty(
      fc.array(fc.record({ kind: fc.constantFrom('kernel' as const, 'user' as const, 'host' as const),
        units: fc.integer({ min: 1, max: 30 }), taskId: fc.integer({ min: 0, max: 4 }) }), { minLength: 1, maxLength: 120 }),
      fc.array(fc.integer({ min: 1, max: 90 }), { minLength: 1, maxLength: 8 }),
      async (debits, schedule) => {
        const a = run(debits, [1]), b = run(debits, schedule)
        expect(a).toEqual(b)
        expect(BigInt(a.cumulativeFuelUsed)).toBe(BigInt(debits.reduce((sum, debit) => sum + debit.units, 0)))
        expect(a.tasks.reduce((sum, task) => sum + BigInt(task.userFuelUsed), 0n)).toBe(BigInt(a.byKind.user))
      },
    ), { seed: 0x7469636b, numRuns: 120 })
  })

  it('captures policy and snapshot inputs without retaining caller-owned mutable objects', () => {
    const mutablePolicy = { ...policy }
    const meter = createContinuationWorkMeter(mutablePolicy)
    mutablePolicy.maxFuel = 1
    meter.beginTransition({ quantumFuel: 10 })
    meter.debit({ kind: 'user', units: 9, taskId: 1 }); meter.finishTransition()
    const snapshot = copy(meter.snapshot())
    const restored = createContinuationWorkMeter(policy, snapshot)
    Object.assign(snapshot.policy, { maxFuel: 99 })
    Object.assign(snapshot.byKind, { user: '999' })
    Object.assign(snapshot.tasks[0]!, { userFuelUsed: '0' })
    expect(restored.snapshot()).toEqual(meter.snapshot())
    const outward = restored.snapshot()
    Object.assign(outward.tasks[0]!, { sliceFuelUsed: '0' })
    expect(restored.task(1).sliceFuelUsed).toBe(9n)
  })

  it('rejects policy substitution, counter corruption, task aliases and accounting omissions', () => {
    const meter = start()
    meter.debit({ kind: 'user', units: 15, taskId: 1 }); meter.finishTransition()
    const snapshot = meter.snapshot()
    for (const override of [
      { fuelPolicy: 'lifetime' as const }, { maxFuel: 1_001 }, { taskSliceFuel: 81 }, { maxCounterBytes: 9 }, { maxTasks: 6 },
    ]) expect(() => createContinuationWorkMeter({ ...policy, ...override }, snapshot)).toThrow('SNAPSHOT_BINDING')
    for (const value of ['01', '-1', '+1', '1e3', '1.0', '18446744073709551616']) {
      const changed = { ...snapshot, transitions: value }
      expect(() => createContinuationWorkMeter(policy, changed)).toThrow('SNAPSHOT_COUNTER')
    }
    expect(() => createContinuationWorkMeter(policy, { ...snapshot, tasks: [] })).toThrow('SNAPSHOT_ACCOUNTING')
    expect(() => createContinuationWorkMeter(policy, { ...snapshot, tasks: [...snapshot.tasks, ...snapshot.tasks] })).toThrow('SNAPSHOT_TASK')
    expect(() => createContinuationWorkMeter(policy, { ...snapshot,
      tasks: [{ ...snapshot.tasks[0]!, completedSlices: '1' }] })).toThrow('SNAPSHOT_ACCOUNTING')
  })

  it('bounds unsigned counters and poisons failures without mutating the predecessor', () => {
    const empty = createContinuationWorkMeter(policy).snapshot()
    const largest = ((1n << 64n) - 1n).toString()
    const predecessor = frozen({ ...empty, cumulativeFuelUsed: largest, byKind: { ...empty.byKind, host: largest } })
    const meter = createContinuationWorkMeter(policy, predecessor)
    meter.beginTransition({ quantumFuel: 10 })
    expect(() => meter.debit({ kind: 'host', units: 1 })).toThrow('COUNTER_EXHAUSTED')
    expect(() => meter.snapshot()).toThrow('FAILED_CANDIDATE')
    expect(predecessor.cumulativeFuelUsed).toBe(largest)
    const noMoreTransitions = createContinuationWorkMeter(policy, { ...empty, transitions: largest })
    expect(() => noMoreTransitions.beginTransition({ quantumFuel: 1 })).toThrow('COUNTER_EXHAUSTED')
  })

  it('requires explicit scheduling acknowledgment and bounds task metadata', () => {
    const early = start()
    early.debit({ kind: 'user', units: 3, taskId: 0 })
    expect(() => early.acknowledgeTaskSlice(0)).toThrow('SLICE_NOT_EXHAUSTED')
    const bounded = start({ maxTasks: 1 })
    bounded.debit({ kind: 'user', units: 3, taskId: 0 })
    expect(() => bounded.debit({ kind: 'user', units: 3, taskId: 1 })).toThrow('TASK_LIMIT')
    for (const taskId of [-2, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN]) {
      expect(() => start().debit({ kind: 'user', units: 1, taskId })).toThrow('DEBIT')
    }
    expect(() => start().debit({ kind: 'user', units: 1 })).toThrow('DEBIT')
    expect(() => start().debit({ kind: 'network' as ContinuationWorkKind, units: 1 })).toThrow('DEBIT')
    for (const units of [-1, 0.1, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() => start().debit({ kind: 'host', units })).toThrow('DEBIT')
    }
  })

  it('cannot snapshot an unfinished transition or manufacture a successful result after failure', () => {
    const meter = start()
    meter.debit({ kind: 'user', units: 3, taskId: 0 })
    expect(() => meter.snapshot()).toThrow('UNFINISHED_TRANSITION')
    expect(() => meter.finishTransition()).toThrow('FAILED_CANDIDATE')
    const missing = createContinuationWorkMeter(policy)
    expect(() => missing.finishTransition()).toThrow('NO_TRANSITION')
  })

  it('poisons malformed commands without running argument getters', () => {
    let getterCalls = 0
    const accessor = { get quantumFuel() { getterCalls++; return 1 } }
    const trapped = new Proxy({}, { getPrototypeOf() { throw new Error('caller trap') } })
    for (const command of [undefined, null, [], {}, { quantumFuel: 1, extra: true }, accessor, trapped]) {
      const meter = createContinuationWorkMeter(policy)
      expect(() => meter.beginTransition(command as Parameters<typeof meter.beginTransition>[0])).toThrow('QUANTUM')
      expect(() => meter.snapshot()).toThrow('FAILED_CANDIDATE')
    }
    const debitAccessor = { kind: 'host', get units() { getterCalls++; return 1 } }
    for (const command of [undefined, null, [], {}, { kind: 'host', units: 1, bypass: true }, debitAccessor, trapped]) {
      const meter = start()
      expect(() => meter.debit(command as Parameters<typeof meter.debit>[0])).toThrow('DEBIT')
      expect(() => meter.finishTransition()).toThrow('FAILED_CANDIDATE')
      expect(() => meter.snapshot()).toThrow('FAILED_CANDIDATE')
    }
    expect(getterCalls).toBe(0)
  })
})
