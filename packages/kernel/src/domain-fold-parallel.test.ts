import { describe, expect, it } from 'vitest'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeFactId, signFact, type SignedFact } from './codec.js'
import { DomainFoldEngine, ProgramRejectedError, type AuthorityOracle, type DomainProgram } from './domain-fold.js'
import { DEFAULT_COST_SCHEDULE } from './fuel.js'

// The parallel window and derived applies (docs/PARALLEL_FOLDS.md): whatever the schedule, a fold
// ends with the state, outcomes and fuel of folding its facts one by one in log order.

const LOG_ID = 'b'.repeat(64)
const PROG = '2'.repeat(64)
const SRC = '3'.repeat(64)
const DST = '4'.repeat(64)
const seed = new Uint8Array(32).fill(33)
const author = mldsa65PublicKeyFromSeedSync(seed)
const oracle = (writable: (topic: string) => boolean = () => true): AuthorityOracle => ({
  can: (_p, action, resource) => action !== 'write' || writable(resource),
  isSealed: () => false,
  fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }),
})

const fact = (n: number, parts: readonly { topic: string; command: string; input?: unknown }[]): SignedFact => signFact({
  v: 1, author, authorTime: 1000 + n, target: { kind: 'log', logId: LOG_ID }, label: 'public',
  parts: parts.map(p => ({ kind: 'command' as const, topic: p.topic, command: p.command, input: p.input ?? { n } })),
  nonce: new TextEncoder().encode(`p${n}`),
}, seed)

const batch = (facts: readonly SignedFact[], authority = oracle(), statementFuelUsed = 0) =>
  ({ facts, authorityPosition: 0, authority, statementTimeMs: 0, isSettled: true, height: 1, statementFuelUsed })

/** An engine over `topics` whose one program appends each command (`starts` records the order calls begin). */
function appending(topics: readonly string[], flags: { parallel: boolean; memoized?: boolean }, costSchedule = DEFAULT_COST_SCHEDULE) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics, logId: LOG_ID, costSchedule })
  const starts: string[] = []
  const program: DomainProgram = {
    hash: PROG, ...flags,
    async reduce(state, command, _input, ctx) {
      starts.push(command)
      // Later calls get ahead of earlier ones: the window's schedule must not matter
      await new Promise(resolve => setTimeout(resolve, command.startsWith('slow') ? 5 : 0))
      ctx.meter.charge('wasmOps', Number(command.split(':')[1] ?? 1))
      return { state: [...(state as unknown[]), command] }
    },
  }
  e.registerProgram(program)
  for (const t of topics) e.bindInitial(t, PROG, [])
  return { e, starts }
}

describe('DomainFoldEngine: the parallel window', () => {
  it('runs the facts after a conflicting one while it waits for its turn, as serial folding would end', async () => {
    const facts = [fact(1, [{ topic: 'a', command: 'slow-a1' }]), fact(2, [{ topic: 'a', command: 'a2' }]), fact(3, [{ topic: 'b', command: 'b3' }])]
    const par = appending(['a', 'b'], { parallel: true }), ser = appending(['a', 'b'], { parallel: false })
    expect(await par.e.applyBatch(batch(facts))).toEqual(await ser.e.applyBatch(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(par.e.computeStateRoot()).toBe(ser.e.computeStateRoot())
    // b3 started before a2, which waited for a1 to commit, and each ran once
    expect(par.starts.indexOf('b3')).toBeLessThan(par.starts.indexOf('a2'))
    expect(par.starts.filter(c => c === 'a2')).toHaveLength(1)
    expect(par.e.getTopicState('a')).toEqual(['slow-a1', 'a2'])
  })

  it('tries a memoized program behind a write to its topic and folds it again at its turn', async () => {
    const facts = [fact(1, [{ topic: 'a', command: 'slow-a1' }]), fact(2, [{ topic: 'a', command: 'a2' }])]
    const par = appending(['a'], { parallel: true, memoized: true }), ser = appending(['a'], { parallel: false })
    expect(await par.e.applyBatch(batch(facts))).toEqual(await ser.e.applyBatch(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    // Both started at once; a2's trial read a stale `a` and ran again on a1's state
    expect(par.starts.slice(0, 2)).toEqual(['slow-a1', 'a2'])
    expect(par.starts.filter(c => c === 'a2')).toHaveLength(2)
    expect(par.e.getTopicState('a')).toEqual(['slow-a1', 'a2'])
  })

  it('commits a trial exactly when its gas checks pass on the statement fuel at its turn', async () => {
    const costSchedule = { ...DEFAULT_COST_SCHEDULE, weights: { ...DEFAULT_COST_SCHEDULE.weights, wasmOps: 1, jsTicks: 1 }, perFactMaxFuel: 1000, perStatementMaxFuel: 2100 }
    // Each fact uses 600 (595 + 5 for the call): the third needs 1200 + 1000 > 2100 and is refused
    const facts = [1, 2, 3].map(n => fact(n, [{ topic: `t${n}`, command: `c${n}:595` }]))
    const par = appending(['t1', 't2', 't3'], { parallel: true }, costSchedule), ser = appending(['t1', 't2', 't3'], { parallel: false }, costSchedule)
    const parRes = await par.e.applyBatch(batch(facts))
    expect(parRes).toEqual(await ser.e.applyBatch(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(parRes.outcomes.map(o => [o.topic, o.status, o.reason])).toEqual([
      ['t1', 'accepted', undefined], ['t2', 'accepted', undefined], ['t3', 'rejected', 'STATEMENT_GAS_LIMIT_EXCEEDED'],
    ])
    expect(parRes.statementFuelUsed).toBe(1200)
    // No worst-case gate kept them apart: all three started at once, and the first two ran once
    expect(par.starts.slice(0, 3)).toEqual(['c1:595', 'c2:595', 'c3:595'])
    expect(par.starts.filter(c => c !== 'c3:595')).toHaveLength(2)
    // With room for all three, all three commit from their trials
    const roomy = appending(['t1', 't2', 't3'], { parallel: true }, { ...costSchedule, perStatementMaxFuel: 2800 })
    const roomyRes = await roomy.e.applyBatch(batch(facts))
    expect(roomyRes.outcomes.every(o => o.status === 'accepted')).toBe(true)
    expect(roomy.starts).toHaveLength(3)
  })
})

/** `src` runs stage `{ applies, value }`; `dst` applies what its source staged, or refuses `deny`. */
function applying(flags: { parallel: boolean }) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['src', 'dst', 'other'], logId: LOG_ID })
  const calls: string[] = []
  e.registerProgram({
    hash: SRC, ...flags,
    async reduce(state, command, input, ctx) {
      calls.push(`src:${command}`)
      await Promise.resolve()
      ctx.meter.charge('wasmOps', 3)
      const { applies, value } = input as { applies?: string[]; value: unknown }
      return { state: { last: value, opId: ctx.intentId, staged: value, n: ((state as { n?: number }).n ?? 0) + 1 }, ...(applies !== undefined ? { applies } : {}) }
    },
  })
  e.registerProgram({
    hash: DST, ...flags,
    async reduce(state, command, input, ctx) {
      calls.push(`${ctx.topic}:${command}`)
      await Promise.resolve()
      ctx.meter.charge('wasmOps', 2)
      const list = state as unknown[]
      if (command === 'applyFrom') {
        const source = (input as { arguments: { topic: string } }).arguments.topic
        const staged = ctx.readTopic(source) as { staged: unknown; opId: string }
        if (staged.opId !== ctx.intentId) throw new ProgramRejectedError('dst:nothing_to_apply')
        if (staged.staged === 'deny') throw new ProgramRejectedError('dst:denied')
        expect(ctx.updates[ctx.updateIndex]).toMatchObject({ topic: ctx.topic, command: 'applyFrom' })
        return { state: [...list, staged.staged] }
      }
      return { state: [...list, command] }
    },
  })
  e.bindInitial('src', SRC, {})
  e.bindInitial('dst', DST, [])
  e.bindInitial('other', DST, [])
  return { e, calls }
}

describe('DomainFoldEngine: derived applies', () => {
  it('applies the topics a part names right after it, as its author, and records them as its writes', async () => {
    const { e, calls } = applying({ parallel: false })
    const f = fact(1, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'v1' } }])
    const res = await e.applyBatch(batch([f]))
    expect(res.outcomes).toHaveLength(1)
    expect(res.outcomes[0]).toMatchObject({ topic: 'src', status: 'accepted', partIndex: 0 })
    // The part's fuel covers its apply: 5 + 3 for the run, 5 + 2 for the apply
    expect(res.outcomes[0]!.totalFuel).toBe(res.statementFuelUsed)
    expect(calls).toEqual(['src:run', 'dst:applyFrom'])
    expect(e.getTopicState('dst')).toEqual(['v1'])
    expect(e.getTopicLastOp('dst')).toBe(computeFactId(f))
    expect(e.getTopicLastOp('other')).toBeNull()
  })

  it('refuses the part, and commits nothing of it, when an apply refuses or its author may not write the topic', async () => {
    const cases = [
      ['dst refuses', fact(1, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'deny' } }]), oracle(), 'dst:denied'],
      ['no write on dst', fact(2, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'v' } }]), oracle(t => t !== 'dst'), 'UNAUTHORIZED_WRITE:dst'],
      ['unknown topic', fact(3, [{ topic: 'src', command: 'run', input: { applies: ['nowhere'], value: 'v' } }]), oracle(), 'UNKNOWN_TOPIC_IN_DOMAIN:nowhere'],
      ['its own topic', fact(4, [{ topic: 'src', command: 'run', input: { applies: ['src'], value: 'v' } }]), oracle(), 'APPLY_INVALID: src'],
    ] as const
    for (const [name, f, authority, reason] of cases) {
      const { e } = applying({ parallel: false })
      const before = e.computeStateRoot()
      const res = await e.applyBatch(batch([f], authority))
      expect(res.outcomes.map(o => [o.status, o.reason]), name).toEqual([['rejected', reason]])
      expect(e.computeStateRoot(), name).toBe(before)
      expect(e.getTopicState('src'), name).toEqual({})
      expect(e.getTopicState('dst'), name).toEqual([])
      expect(e.getTopicLastOp('dst'), name).toBeNull()
    }
  })

  it('a later trial on a topic an earlier fact applied to folds again on the applied state', async () => {
    const facts = [
      fact(1, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'v1' } }]),
      fact(2, [{ topic: 'dst', command: 'direct' }]),
      fact(3, [{ topic: 'other', command: 'free' }]),
    ]
    const par = applying({ parallel: true }), ser = applying({ parallel: false })
    expect(await par.e.applyBatch(batch(facts))).toEqual(await ser.e.applyBatch(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(par.e.getTopicState('dst')).toEqual(['v1', 'direct'])
    // `dst` was not among fact 1's parts: fact 2 was tried at once, then folded again at its turn
    expect(par.calls.filter(c => c === 'dst:direct')).toHaveLength(2)
    expect(par.calls.filter(c => c === 'other:free')).toHaveLength(1)
  })
})

/**
 * `os` has `slots: { results: 3 }`: `run:<n>` appends a result and keeps the rest, `account:<n>`
 * changes the rest (a counter the runs read into their results); `peek` reads `os` whole.
 */
function slotted(flags: { parallel: boolean }) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['os', 'peek'], logId: LOG_ID })
  const calls: string[] = []
  e.registerProgram({
    hash: SRC, ...flags, memoized: true, slots: { results: 3 },
    async reduce(state, command, _input, ctx) {
      calls.push(command)
      await new Promise(resolve => setTimeout(resolve, command.startsWith('slow') ? 5 : 0))
      ctx.meter.charge('wasmOps', 1)
      const s = state as { accounts: number; results?: unknown }
      // The fold never hands it its slots
      if (s.results !== undefined) throw new ProgramRejectedError('SAW_SLOTS')
      if (command.includes('account')) return { state: { ...s, accounts: s.accounts + 1 } }
      return { state: null, keep: true, append: { results: [{ op: ctx.intentId.slice(0, 8), command, accounts: s.accounts }] } }
    },
  })
  e.registerProgram({
    hash: DST, ...flags,
    async reduce(_state, command, _input, ctx) {
      calls.push(command)
      return { state: (ctx.readTopic('os') as { results: unknown[] }).results.length }
    },
  })
  e.bindInitial('os', SRC, { accounts: 0, results: [] })
  e.bindInitial('peek', DST, 0)
  return { e, calls }
}

describe('DomainFoldEngine: slots', () => {
  it('commits runs that only append from their trials, in log order, and keeps the newest records', async () => {
    const facts = [1, 2, 3, 4].map(n => fact(n, [{ topic: 'os', command: n === 1 ? 'slow-run' : `run${n}` }]))
    const par = slotted({ parallel: true }), ser = slotted({ parallel: false })
    expect(await par.e.applyBatch(batch(facts))).toEqual(await ser.e.applyBatch(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(par.e.computeStateRoot()).toBe(ser.e.computeStateRoot())
    // Appends commute: no run was folded again behind an earlier one
    expect(par.calls.filter(c => c !== 'slow-run').sort()).toEqual(['run2', 'run3', 'run4'])
    expect((par.e.getTopicState('os') as { results: { command: string }[] }).results.map(r => r.command)).toEqual(['run2', 'run3', 'run4'])
  })

  it('folds a run again behind a change to the rest of the state, and a whole read again behind an append', async () => {
    const facts = [fact(1, [{ topic: 'os', command: 'slow-account' }]), fact(2, [{ topic: 'os', command: 'run2' }]),
      fact(3, [{ topic: 'os', command: 'run3' }]), fact(4, [{ topic: 'peek', command: 'peek4' }])]
    const par = slotted({ parallel: true }), ser = slotted({ parallel: false })
    expect(await par.e.applyBatch(batch(facts))).toEqual(await ser.e.applyBatch(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    // Both runs read the account count the first fact changed; the peek counted the runs' records
    expect((par.e.getTopicState('os') as { results: { accounts: number }[] }).results.map(r => r.accounts)).toEqual([1, 1])
    expect(par.e.getTopicState('peek')).toBe(2)
    expect(par.calls.filter(c => c === 'run2')).toHaveLength(2)
    expect(par.calls.filter(c => c === 'peek4')).toHaveLength(2)
    // Behind an append alone, with the rest of the state as it was: the whole read still ran again
    const appended = [fact(5, [{ topic: 'os', command: 'slow-run5' }]), fact(6, [{ topic: 'peek', command: 'peek6' }])]
    expect(await par.e.applyBatch(batch(appended))).toEqual(await ser.e.applyBatch(batch(appended)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(par.e.getTopicState('peek')).toBe(3)
    expect(par.calls.filter(c => c === 'slow-run5')).toHaveLength(1)
    expect(par.calls.filter(c => c === 'peek6')).toHaveLength(2)
  })

  it('refuses an append to a field the program does not declare, and a state that carries its slots', async () => {
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['os'], logId: LOG_ID })
    e.registerProgram({
      hash: SRC, parallel: true, slots: { results: 2 },
      reduce: (state, command) => command === 'other'
        ? { state: null, keep: true, append: { other: [1] } }
        : { state: { ...(state as object), results: [] } },
    })
    e.bindInitial('os', SRC, { results: [] })
    const res = await e.applyBatch(batch([fact(1, [{ topic: 'os', command: 'other' }]), fact(2, [{ topic: 'os', command: 'state' }])]))
    expect(res.outcomes.map(o => o.reason)).toEqual(['APPEND_INVALID: os', 'SLOT_IN_STATE: os'])
    expect(e.getTopicState('os')).toEqual({ results: [] })
  })
})
