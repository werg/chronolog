import { describe, expect, it } from 'vitest'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeIntentId, signFact, type FactPart } from './codec.js'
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
    const author = { seed, pub: mldsa65PublicKeyFromSeedSync(seed) }
    const seenIntents: string[] = []

    const prog: DomainProgram = {
      hash: PROG_HASH,
      reduce(state, command, input, ctx) {
        seenIntents.push(ctx.intentId)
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
    const failingFact = signFact(
      {
        v: 1,
        author: author.pub,
        authorTime: 1000,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [
          { kind: 'command', topic: 'topicA', command: 'inc', input: { by: 5 } },
          { kind: 'command', topic: 'topicB', command: 'readA_and_fail', input: {} },
          { kind: 'command', topic: 'topicC', command: 'inc', input: { by: 99 } },
        ],
      },
      author.seed,
    )

    const failRes = await engine.fold([{ fact: failingFact, authority: makeOracle(), authorityPosition: 1, timeMs: 1000 }])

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

    // 2. Passing 2-part fact with an optional evidence part attached: commits atomically and passes invariant intentId
    const claimPart: FactPart = {
      kind: 'assertion',
      relation: 'claim',
      tuple: ['execution', 'c'.repeat(64), 'd'.repeat(64), 2, 'esm-quickjs', null, null],
    }
    const okFact = signFact(
      {
        v: 1,
        author: author.pub,
        authorTime: 2000,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [
          { kind: 'command', topic: 'topicA', command: 'inc', input: { by: 7 } },
          { kind: 'command', topic: 'topicB', command: 'readA_and_commit', input: {} },
          claimPart,
        ],
      },
      author.seed,
    )
    const okRes = await engine.fold([{ fact: okFact, authority: makeOracle(), authorityPosition: 2, timeMs: 2000 }])

    expect(okRes).toHaveLength(2)
    expect(okRes[0]?.status).toBe('accepted')
    expect(okRes[1]?.status).toBe('accepted')
    expect(engine.getTopicState('topicA')).toEqual({ count: 7 })
    expect(engine.getTopicState('topicB')).toEqual({ count: 1, seenA: 7 })
    expect(seenIntents.at(-1)).toBe(computeIntentId(okFact))
  })

  it('commits cooperative yielded outcomes with DurableContinuation', async () => {
    const seed = new Uint8Array(32).fill(11)
    const author = { seed, pub: mldsa65PublicKeyFromSeedSync(seed) }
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
            consumedStepId: ctx.intentId,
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

    const fact = signFact(
      {
        v: 1,
        author: author.pub,
        authorTime: 3000,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [{ kind: 'command', topic: 'vm', command: 'step', input: {} }],
      },
      author.seed,
    )
    const res = await engine.fold([{ fact: fact, authority: makeOracle(), authorityPosition: 1, timeMs: 3000 }])

    expect(res[0]?.status).toBe('yielded')
    expect(res[0]?.continuation?.expectedCheckpointRoot).toBe('e'.repeat(64))
    expect(engine.getTopicState('vm')).toEqual({ step: 1, ramRoot: 'e'.repeat(64) })
  })
})
