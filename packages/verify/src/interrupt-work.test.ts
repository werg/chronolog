import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import {
  createContinuationWorkMeter, createInterruptWorkMeter, MAX_INTERRUPT_DEPTH,
  type InterruptWorkSnapshot,
} from '../../../tools/prototypes/continuation-work.mjs'

const policy = { fuelPolicy: 'per-transition', maxFuel: 100_000, taskSliceFuel: 20,
  maxCounterBytes: 8, maxTasks: 3 } as const
const begin = (snapshot?: InterruptWorkSnapshot) => {
  const meter = createInterruptWorkMeter(policy, snapshot)
  meter.beginTransition({ quantumFuel: 100 })
  return meter
}

describe('Layer 3 — reentrant scheduling work', () => {
  it('preserves nested reservations and callback debt through a cold checkpoint', () => {
    const first = begin()
    first.debit({ kind: 'user', units: 23, taskId: 1 })
    const outer = first.reserveTaskSlice(1)
    first.debit({ kind: 'kernel', units: 4, taskId: 1 })
    first.debit({ kind: 'user', units: 25, taskId: 1 })
    const inner = first.reserveTaskSlice(1)
    first.debit({ kind: 'user', units: 12, taskId: 1 })
    first.finishTransition()
    const predecessor = first.snapshot()
    expect(predecessor.tasks[0]).toEqual({ id: 1, userFuelUsed: '60', sliceFuelUsed: '12',
      completedSlices: '0', reservations: [{ eventId: '1', userFuel: '23' }, { eventId: '2', userFuel: '48' }] })
    const resumed = begin(predecessor)
    resumed.acknowledgeTaskSlice(1, inner.eventId)
    resumed.debit({ kind: 'user', units: 9, taskId: 1 })
    const another = resumed.reserveTaskSlice(1)
    expect(another).toEqual({ eventId: 3n, userFuel: 69n })
    resumed.finishTransition()
    const next = begin(resumed.snapshot())
    expect(next.task(1).reservations).toEqual([outer, another])
    next.acknowledgeTaskSlice(1, another.eventId)
    next.debit({ kind: 'user', units: 7, taskId: 1 })
    next.acknowledgeTaskSlice(1, outer.eventId)
    expect(next.task(1)).toMatchObject({ completedSlices: 3n, userFuelUsed: 76n, sliceFuelUsed: 7n, reservations: [] })
    expect(first.snapshot()).toEqual(predecessor)
    expect(() => next.acknowledgeTaskSlice(1, outer.eventId)).toThrow('INTERRUPT_RETURN')
    expect(() => next.finishTransition()).toThrow('FAILED_CANDIDATE')
  })

  it('rejects out-of-order returns, unsupported nesting and forged reservation history', () => {
    const meter = begin()
    for (let i = 0; i < 2; ++i) {
      meter.debit({ kind: 'user', taskId: 1, units: 21 })
      meter.reserveTaskSlice(1)
    }
    meter.finishTransition()
    const saved = meter.snapshot()
    expect(() => begin(saved).acknowledgeTaskSlice(1, 1n)).toThrow('INTERRUPT_RETURN')
    expect(() => begin(saved).acknowledgeTaskSlice(2, 2n)).toThrow('INTERRUPT_RETURN')
    const original = saved.tasks[0]!
    for (const reservations of [
      [], [...original.reservations].reverse(), [original.reservations[0]!, original.reservations[0]!],
      [original.reservations[0]!, { eventId: '2', userFuel: '41' }],
      [{ eventId: '1', userFuel: '19' }, original.reservations[1]!],
      [{ eventId: '01', userFuel: '21' }, original.reservations[1]!],
      [original.reservations[0]!, { eventId: '3', userFuel: '42' }],
    ]) expect(() => begin({ ...saved, tasks: [{ ...original, reservations }] })).toThrow('SNAPSHOT_')
    expect(() => createContinuationWorkMeter(policy, saved as never)).toThrow('SNAPSHOT_BINDING')
    expect(() => begin(createContinuationWorkMeter(policy).snapshot() as never)).toThrow('SNAPSHOT_BINDING')
    const full = begin()
    for (let i = 0; i < MAX_INTERRUPT_DEPTH; i++) {
      full.debit({ kind: 'user', taskId: 1, units: 20 })
      full.reserveTaskSlice(1)
    }
    full.debit({ kind: 'user', taskId: 1, units: 20 })
    expect(() => full.reserveTaskSlice(1)).toThrow('INTERRUPT_DEPTH')
    expect(() => full.snapshot()).toThrow('FAILED_CANDIDATE')
  })

  it('replays generated nested callbacks under arbitrary checkpoint boundaries', async () => {
    await fc.assert(fc.asyncProperty(fc.array(fc.record({ units: fc.integer({ min: 1, max: 35 }),
      taskId: fc.integer({ min: 0, max: 2 }), returns: fc.boolean(), pause: fc.boolean() }),
    { minLength: 1, maxLength: 100 }), async steps => {
      const run = (pause: boolean) => {
        let meter = begin()
        const tasks = Array.from({ length: 3 }, () => ({ total: 0, debt: 0, issued: 0, stack: [] as number[] }))
        for (const step of steps) {
          const id = step.taskId, task = tasks[id]!
          if (task.stack.length && (step.returns || task.stack.length === MAX_INTERRUPT_DEPTH)) {
            meter.acknowledgeTaskSlice(id, BigInt(task.stack.pop()!))
          }
          meter.debit({ kind: 'user', taskId: id, units: step.units })
          task.total += step.units; task.debt += step.units
          if (task.debt >= policy.taskSliceFuel) {
            task.stack.push(++task.issued); task.debt = 0
            expect(meter.reserveTaskSlice(id)).toEqual({ eventId: BigInt(task.issued), userFuel: BigInt(task.total) })
          }
          if (pause && step.pause) {
            meter.finishTransition()
            meter = begin(JSON.parse(JSON.stringify(meter.snapshot())) as InterruptWorkSnapshot)
          }
          const live = meter.task(id)
          expect(live.sliceFuelUsed).toBe(BigInt(task.debt))
          expect(live.completedSlices).toBe(BigInt(task.issued - task.stack.length))
          expect(live.reservations.map(event => Number(event.eventId))).toEqual(task.stack)
        }
        meter.finishTransition()
        const { transitions: _ignored, ...semantic } = meter.snapshot()
        return semantic
      }
      expect(run(true)).toEqual(run(false))
    }), { seed: 0x517a1, numRuns: 80 })
  })
})
