import { describe, expect, it } from 'vitest'
import { entryBy } from './entry.fixture.js'
import { DEFAULT_COST_SCHEDULE } from './fuel.js'
import { DomainFoldEngine, ProgramRejectedError, type AuthorityOracle, type DomainProgram } from './domain-fold.js'

const LOG_ID = 'b'.repeat(64)
const PROG_HASH = '1'.repeat(64)

function makeOracle(): AuthorityOracle {
  return {
    can: () => true,
    isSealed: () => false,
    fuelBudget: () => ({ mode: 'metered', max: 10_000 }),
  }
}

describe('Phase 2A: DomainFoldEngine staged atomic multipart transactions', () => {
  it('rolls back earlier parts (state and bindings) atomically when a later part fails', async () => {
    const seed = new Uint8Array(32).fill(9)
    const seen: string[] = []

    const prog: DomainProgram = {
      hash: PROG_HASH,
      reduce(state, command, input, ctx) {
        seen.push(ctx.request.id)
        const cur = (state as { count: number; seenA?: number } | undefined) ?? { count: 0 }
        if (command === 'inc') {
          const delta = (input as { by: number }).by
          return {
            state: { count: cur.count + delta },
          }
        }
        if (command === 'readA_and_fail') {
          const aState = ctx.readTopic('topicA') as { count: number }
          if (aState.count !== 5) throw new Error(`EXPECTED_STAGED_A_5_GOT_${aState.count}`)
          throw new ProgramRejectedError('PART_2_INTENTIONAL_FAILURE')
        }
        if (command === 'readA_and_commit') {
          const aState = ctx.readTopic('topicA') as { count: number }
          return {
            state: { count: cur.count + 1, seenA: aState.count },
          }
        }
        throw new ProgramRejectedError(`UNKNOWN:${command}`)
      },
    }

    const engine = new DomainFoldEngine({
      domain: 'default',
      label: 'public',
      topics: ['topicA', 'topicB', 'topicC'],
      logId: LOG_ID,
      costSchedule: DEFAULT_COST_SCHEDULE,
    })
    engine.registerProgram(prog)
    engine.bindInitial('topicA', PROG_HASH, { count: 0 })
    engine.bindInitial('topicB', PROG_HASH, { count: 0 })
    engine.bindInitial('topicC', PROG_HASH, { count: 0 })

    // 1. Failing 3-part fact: part 0 succeeds in staging, part 1 observes part 0's staged state and fails, part 2 is skipped.
    const failingFact = entryBy(seed, 1000, { commands: [{ topic: 'topicA', command: 'inc', input: { by: 5 } }, { topic: 'topicB', command: 'readA_and_fail', input: {} }, { topic: 'topicC', command: 'inc', input: { by: 99 } }] })

    const failRes = await engine.fold([{ entry: failingFact, authority: makeOracle(), authorityPosition: 1 }])

    // Zero state mutations committed from ANY part!
    expect(engine.getTopicState('topicA')).toEqual({ count: 0 })
    expect(engine.getTopicState('topicB')).toEqual({ count: 0 })
    expect(engine.getTopicState('topicC')).toEqual({ count: 0 })

    expect(failRes).toHaveLength(3)
    expect(failRes[0]?.status).toBe('rejected')
    expect(failRes[0]?.reason).toBe('ATOMIC_FACT_ROLLED_BACK')
    expect(failRes[0]?.totalFuel).toBeGreaterThan(0)
    expect(failRes[1]?.status).toBe('rejected')
    expect(failRes[1]?.reason).toBe('PART_2_INTENTIONAL_FAILURE')
    expect(failRes[2]?.status).toBe('rejected')
    expect(failRes[2]?.reason).toBe('ATOMIC_FACT_SKIPPED_AFTER_FAILURE')
    expect(failRes[2]?.totalFuel).toBe(0)

    // 2. Passing 2-part fact with a note beside it: commits whole, and the program sees the request it answers
    const okFact = entryBy(seed, 2000, { commands: [{ topic: 'topicA', command: 'inc', input: { by: 7 } }, { topic: 'topicB', command: 'readA_and_commit', input: {} }], notes: [{ relation: 'claim', value: { kind: 'execution', result: 'c'.repeat(64) } }] })
    const okRes = await engine.fold([{ entry: okFact, authority: makeOracle(), authorityPosition: 2 }])

    expect(okRes).toHaveLength(2)
    expect(okRes[0]?.status).toBe('accepted')
    expect(okRes[1]?.status).toBe('accepted')
    expect(engine.getTopicState('topicA')).toEqual({ count: 7 })
    expect(engine.getTopicState('topicB')).toEqual({ count: 1, seenA: 7 })
    expect(seen.at(-1)).toBe(okFact.request!.id)
  })

  it('commits cooperative yielded outcomes with DurableContinuation', async () => {
    const seed = new Uint8Array(32).fill(11)
    const prog: DomainProgram = {
      hash: PROG_HASH,
      reduce(_state, _command, _input, ctx) {
        return {
          state: { step: 1, ramRoot: 'e'.repeat(64) },
          continuation: {
            incarnation: 'inc-1',
            branchId: LOG_ID,
            expectedCheckpointRoot: 'e'.repeat(64),
            inputCursor: 100,
            consumedStepId: ctx.request.id,
            kind: 'machine-snapshot',
            wakeAtMs: 5000,
          },
        }
      },
    }
    const engine = new DomainFoldEngine({
      domain: 'default',
      label: 'public',
      topics: ['vm'],
      logId: LOG_ID,
      costSchedule: DEFAULT_COST_SCHEDULE,
    })
    engine.registerProgram(prog)
    engine.bindInitial('vm', PROG_HASH, { step: 0 })

    const fact = entryBy(seed, 3000, { commands: [{ topic: 'vm', command: 'step', input: {} }] })
    const res = await engine.fold([{ entry: fact, authority: makeOracle(), authorityPosition: 1 }])

    expect(res[0]?.status).toBe('yielded')
    expect(res[0]?.continuation?.expectedCheckpointRoot).toBe('e'.repeat(64))
    expect(engine.getTopicState('vm')).toEqual({ step: 1, ramRoot: 'e'.repeat(64) })
  })
})
