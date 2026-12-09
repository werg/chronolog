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
  it('rolls back earlier parts (state, bindings, and emitted effects) atomically when a later part fails', async () => {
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
            effects: [{ effectId: `${ctx.intentId}:${ctx.topic}`, kind: 'notify', payload: { delta } }],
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
            effects: [{ effectId: `${ctx.intentId}:b`, kind: 'notify', payload: { seenA: aState.count } }],
          }
        }
        throw new ProgramRejectedError(`UNKNOWN:${command}`)
      },
    }

    const engine = new DomainFoldEngine({
      domain: 'default',
      label: 'public',
      isDefaultDomain: true,
      topics: ['topicA', 'topicB', 'topicC'],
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

    const failRes = await engine.applyBatch({
      facts: [failingFact],
      authorityPosition: 1,
      authority: makeOracle(),
      statementTimeMs: 1000,
      isSettled: true,
      height: 1,
    })

    // Zero state mutations and zero effects committed from ANY part!
    expect(engine.getTopicState('topicA')).toEqual({ count: 0 })
    expect(engine.getTopicState('topicB')).toEqual({ count: 0 })
    expect(engine.getTopicState('topicC')).toEqual({ count: 0 })
    expect(engine.listEffects()).toHaveLength(0)

    expect(failRes.outcomes).toHaveLength(3)
    expect(failRes.outcomes[0]?.status).toBe('rejected')
    expect(failRes.outcomes[0]?.reason).toBe('ATOMIC_FACT_ROLLED_BACK')
    expect(failRes.outcomes[0]?.totalFuel).toBeGreaterThan(0)
    expect(failRes.outcomes[1]?.status).toBe('rejected')
    expect(failRes.outcomes[1]?.reason).toBe('PART_2_INTENTIONAL_FAILURE')
    expect(failRes.outcomes[2]?.status).toBe('rejected')
    expect(failRes.outcomes[2]?.reason).toBe('ATOMIC_FACT_SKIPPED_AFTER_FAILURE')
    expect(failRes.outcomes[2]?.totalFuel).toBe(0)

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
    const okRes = await engine.applyBatch({
      facts: [okFact],
      authorityPosition: 2,
      authority: makeOracle(),
      statementTimeMs: 2000,
      isSettled: true,
      height: 2,
    })

    expect(okRes.outcomes).toHaveLength(2)
    expect(okRes.outcomes[0]?.status).toBe('accepted')
    expect(okRes.outcomes[1]?.status).toBe('accepted')
    expect(engine.getTopicState('topicA')).toEqual({ count: 7 })
    expect(engine.getTopicState('topicB')).toEqual({ count: 1, seenA: 7 })
    expect(engine.listEffects()).toHaveLength(2)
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
      isDefaultDomain: true,
      topics: ['vm'],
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
    const res = await engine.applyBatch({
      facts: [fact],
      authorityPosition: 1,
      authority: makeOracle(),
      statementTimeMs: 3000,
      isSettled: true,
      height: 1,
    })

    expect(res.outcomes[0]?.status).toBe('yielded')
    expect(res.outcomes[0]?.continuation?.expectedCheckpointRoot).toBe('e'.repeat(64))
    expect(engine.getTopicState('vm')).toEqual({ step: 1, ramRoot: 'e'.repeat(64) })
  })

  it('supports prefix-authorized dynamic topic creation (bindPrefix) with atomic rollback on later failure', async () => {
    const seed = new Uint8Array(32).fill(13)
    const author = { seed, pub: mldsa65PublicKeyFromSeedSync(seed) }
    const procProg: DomainProgram = {
      hash: PROG_HASH,
      reduce(state, command, input) {
        const cur = (state as { pid?: number; status?: string } | undefined) ?? {}
        if (command === 'spawn') {
          return { state: { ...cur, pid: (input as { pid: number }).pid, status: 'running' } }
        }
        if (command === 'boom') {
          throw new ProgramRejectedError('SPAWN_INVARIANT_FAILED')
        }
        throw new ProgramRejectedError(`UNKNOWN:${command}`)
      },
    }

    const engine = new DomainFoldEngine({
      domain: 'default',
      label: 'public',
      isDefaultDomain: true,
      topics: ['proc'],
      costSchedule: DEFAULT_COST_SCHEDULE,
    })
    engine.registerProgram(procProg)
    engine.bindInitial('proc', PROG_HASH, { count: 0 })
    engine.bindPrefix('proc/', PROG_HASH)

    // 1. Unauthorized bind fails cleanly without adding topic
    const denyBindOracle: AuthorityOracle = {
      can: (_actor, action) => action !== 'bind',
      isSealed: () => false,
      fuelBudget: () => ({ mode: 'metered', max: 10_000 }),
    }
    const deniedFact = signFact(
      {
        v: 1,
        author: author.pub,
        authorTime: 4000,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [{ kind: 'command', topic: 'proc/42', command: 'spawn', input: { pid: 42 } }],
      },
      author.seed,
    )
    const deniedRes = await engine.applyBatch({
      facts: [deniedFact],
      authorityPosition: 1,
      authority: denyBindOracle,
      statementTimeMs: 4000,
      isSettled: true,
      height: 1,
    })
    expect(deniedRes.outcomes[0]?.status).toBe('rejected')
    expect(deniedRes.outcomes[0]?.reason).toBe('UNAUTHORIZED_DYNAMIC_TOPIC_BIND:proc/42')
    expect(engine.topics.has('proc/42')).toBe(false)

    // 2. Authorized dynamic bind rolled back if part 2 fails atomically
    const rollbackFact = signFact(
      {
        v: 1,
        author: author.pub,
        authorTime: 4100,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [
          { kind: 'command', topic: 'proc/42', command: 'spawn', input: { pid: 42 } },
          { kind: 'command', topic: 'proc/42', command: 'boom', input: {} },
        ],
      },
      author.seed,
    )
    const rollbackRes = await engine.applyBatch({
      facts: [rollbackFact],
      authorityPosition: 2,
      authority: makeOracle(),
      statementTimeMs: 4100,
      isSettled: true,
      height: 2,
    })
    expect(rollbackRes.outcomes[0]?.status).toBe('rejected')
    expect(rollbackRes.outcomes[0]?.reason).toBe('ATOMIC_FACT_ROLLED_BACK')
    expect(engine.topics.has('proc/42')).toBe(false)
    expect(engine.getTopicState('proc/42')).toBeUndefined()

    // 3. Authorized dynamic bind commits atomically and is preserved across clone()
    const okFact = signFact(
      {
        v: 1,
        author: author.pub,
        authorTime: 4200,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [{ kind: 'command', topic: 'proc/42', command: 'spawn', input: { pid: 42 } }],
      },
      author.seed,
    )
    const okRes = await engine.applyBatch({
      facts: [okFact],
      authorityPosition: 3,
      authority: makeOracle(),
      statementTimeMs: 4200,
      isSettled: true,
      height: 3,
    })
    expect(okRes.outcomes[0]?.status).toBe('accepted')
    expect(engine.topics.has('proc/42')).toBe(true)
    expect(engine.getTopicState('proc/42')).toEqual({ pid: 42, status: 'running' })
    const cloned = engine.clone()
    expect(cloned.resolvePrefixBinding('proc/99')).toBe(PROG_HASH)
    expect(cloned.getTopicState('proc/42')).toEqual({ pid: 42, status: 'running' })
  })
})
