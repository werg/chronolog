import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeFactId, signFact, type SignedFact } from './codec.js'
import { DomainFoldEngine, type FoldRow, ProgramRejectedError, RESULT_MAX_BYTES, type AuthorityOracle, type DomainProgram } from './domain-fold.js'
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

const batch = (facts: readonly SignedFact[], authority = oracle()): FoldRow[] => facts.map(fact => ({ fact, authority, authorityPosition: 0, timeMs: 0 }))

/** An engine over `topics` whose one program appends each command (`starts` records the order calls begin). */
function appending(topics: readonly string[], flags: { parallel: boolean }, costSchedule = DEFAULT_COST_SCHEDULE) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics, logId: LOG_ID, costSchedule })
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
  it('hashes an author\'s key once, not in every plan and fold', async () => {
    const mine = new Uint8Array(32).fill(77), key = mldsa65PublicKeyFromSeedSync(mine)
    const facts = [1, 2, 3].map(n => signFact({ v: 1, author: key, authorTime: 1000 + n, target: { kind: 'log', logId: LOG_ID }, label: 'public',
      parts: [{ kind: 'command', topic: 'a', command: `a${n}`, input: {} }], nonce: new TextEncoder().encode(`k${n}`) }, mine))
    const { e } = appending(['a'], { parallel: true })
    resetPerfCounters()
    await e.fold(batch(facts))
    expect(e.getTopicState('a')).toEqual(['a1', 'a2', 'a3'])
    const bytes = perfCounters()['sha256Sync.bytes'] ?? 0
    expect(bytes).toBeGreaterThan(key.length)
    expect(bytes).toBeLessThan(2 * key.length)
  })

  it('runs the facts after a conflicting one while it waits for its turn, as serial folding would end', async () => {
    const facts = [fact(1, [{ topic: 'a', command: 'slow-a1' }]), fact(2, [{ topic: 'a', command: 'a2' }]), fact(3, [{ topic: 'b', command: 'b3' }])]
    const par = appending(['a', 'b'], { parallel: true }), ser = appending(['a', 'b'], { parallel: false })
    expect(await par.e.fold(batch(facts))).toEqual(await ser.e.fold(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    // b3 started before a2, which waited for a1 to commit, and each ran once
    expect(par.starts.indexOf('b3')).toBeLessThan(par.starts.indexOf('a2'))
    expect(par.starts.filter(c => c === 'a2')).toHaveLength(1)
    expect(par.e.getTopicState('a')).toEqual(['slow-a1', 'a2'])
  })

  it('a program that took the last writes before another fact changed them, and reads them after, runs again', async () => {
    const facts = [fact(1, [{ topic: 'a', command: 'write' }]), fact(2, [{ topic: 'b', command: 'look' }])]
    const run = async (parallel: boolean) => {
      const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a', 'b'], logId: LOG_ID })
      e.registerProgram({ hash: PROG, parallel, async reduce(_state, command, _input, ctx) {
        const { topics } = ctx.foldHeads(), programs = ctx.readableTopics()
        await new Promise(resolve => setTimeout(resolve, command === 'look' ? 20 : 0))
        return { state: command === 'look' ? [topics.get('a') ?? null, programs.a] : command }
      } })
      for (const t of ['a', 'b']) e.bindInitial(t, PROG, null)
      await e.fold(batch(facts))
      return e.getTopicState('b')
    }
    expect(await run(true)).toEqual([computeFactId(facts[0]!), 'write'])
    expect(await run(true)).toEqual(await run(false))
  })

  it('judges each fact at its own position, whichever others run with it', async () => {
    const facts = [1, 2, 3].map(n => fact(n, [{ topic: `t${n}`, command: `c${n}` }]))
    // The author may write until position 2: the third fact is refused, the first two are not
    const until: AuthorityOracle = { ...oracle(), can: (_p, action, _r, position) => action !== 'write' || position <= 2 }
    const rows = facts.map((f, i): FoldRow => ({ fact: f, authority: until, authorityPosition: i + 1, timeMs: 0 }))
    const par = appending(['t1', 't2', 't3'], { parallel: true }), one = appending(['t1', 't2', 't3'], { parallel: true })
    const together = await par.e.fold(rows)
    const apart = []
    for (const row of rows) apart.push(...await one.e.fold([row]))
    expect(together).toEqual(apart)
    expect(together.map(o => [o.status, o.reason])).toEqual([['accepted', undefined], ['accepted', undefined], ['rejected', 'UNAUTHORIZED_WRITE:t3']])
    expect(par.e.exportState()).toEqual(one.e.exportState())
  })
})

/** `src` runs stage `{ applies, value }`; `dst` applies what its source staged, or refuses `deny`. */
function applying(flags: { parallel: boolean }) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['src', 'dst', 'other', 'bare'], logId: LOG_ID })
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
    const res = await e.fold(batch([f]))
    expect(res).toHaveLength(1)
    expect(res[0]).toMatchObject({ topic: 'src', status: 'accepted', partIndex: 0 })
    // The part's fuel covers its apply: 5 + 3 for the run, 5 + 2 for the apply
    expect(calls).toEqual(['src:run', 'dst:applyFrom'])
    expect(e.getTopicState('dst')).toEqual(['v1'])
    expect(e.getTopicLastOp('dst')).toBe(computeFactId(f))
    expect(e.getTopicLastOp('other')).toBeNull()
  })

  it('refuses the part, and commits nothing of it, when an apply refuses or its author may not write the topic', async () => {
    const cases = [
      ['dst refuses', fact(1, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'deny' } }]), oracle(), 'dst:denied: topic dst'],
      ['no write on dst', fact(2, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'v' } }]), oracle(t => t !== 'dst'), 'UNAUTHORIZED_WRITE:dst'],
      ['unknown topic', fact(3, [{ topic: 'src', command: 'run', input: { applies: ['nowhere'], value: 'v' } }]), oracle(), 'UNKNOWN_TOPIC_IN_DOMAIN:nowhere'],
      ['a topic nothing is bound to', fact(5, [{ topic: 'src', command: 'run', input: { applies: ['bare'], value: 'v' } }]), oracle(), 'TOPIC_UNBOUND_AT_TIME:bare'],
      ['its own topic', fact(4, [{ topic: 'src', command: 'run', input: { applies: ['src'], value: 'v' } }]), oracle(), 'APPLY_INVALID: src'],
    ] as const
    for (const [name, f, authority, reason] of cases) {
      const { e } = applying({ parallel: false })
      const before = e.exportState()
      const res = await e.fold(batch([f], authority))
      expect(res.map(o => [o.status, o.reason]), name).toEqual([['rejected', reason]])
      expect(e.exportState(), name).toEqual(before)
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
    expect(await par.e.fold(batch(facts))).toEqual(await ser.e.fold(batch(facts)))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(par.e.getTopicState('dst')).toEqual(['v1', 'direct'])
    // `dst` was not among fact 1's parts: fact 2 was tried at once, then folded again at its turn
    expect(par.calls.filter(c => c === 'dst:direct')).toHaveLength(2)
    expect(par.calls.filter(c => c === 'other:free')).toHaveLength(1)
  })
})

/**
 * `os` keeps 3 results: `run:<n>` answers with one and leaves the state as it was, `account:<n>`
 * changes the state (a counter the runs read into their results).
 */
function answering(flags: { parallel: boolean }) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['os'], logId: LOG_ID })
  const calls: string[] = []
  e.registerProgram({
    hash: SRC, ...flags, results: 3,
    async reduce(state, command, input, ctx) {
      const { n } = input as { n: number }
      calls.push(`${command}${n}`)
      await new Promise(resolve => setTimeout(resolve, command.startsWith('slow') ? 5 : 0))
      ctx.meter.charge('wasmOps', 1)
      const s = state as { accounts: number }
      if (command.includes('account')) return { state: { accounts: s.accounts + 1 } }
      if (command === 'large') return { state: null, keep: true, result: 'x'.repeat(RESULT_MAX_BYTES) }
      return { state: null, keep: true, result: { command: `${command}${n}`, accounts: s.accounts } }
    },
  })
  e.bindInitial('os', SRC, { accounts: 0 })
  return { e, calls }
}

describe('DomainFoldEngine: results', () => {
  const run = (n: number, command = 'run') => fact(n, [{ topic: 'os', command }])
  const both = async (...folds: SignedFact[][]) => {
    const par = answering({ parallel: true }), ser = answering({ parallel: false })
    for (const facts of folds) {
      par.calls.length = 0
      expect(await par.e.fold(batch(facts))).toEqual(await ser.e.fold(batch(facts)))
      expect(par.e.exportState()).toEqual(ser.e.exportState())
      expect(par.e.exportState()).toEqual(ser.e.exportState())
    }
    return par
  }

  it('commands that leave the state as it was run at once, and the topic keeps their newest results in log order', async () => {
    const facts = [run(10, 'slowrun'), run(11), run(12), run(13)]
    // What a command does to the state is known once it ran
    const { e, calls } = await both([run(1), run(2, 'slowrun')], facts)
    expect([...calls].sort()).toEqual(['run11', 'run12', 'run13', 'slowrun10'])
    expect(calls.indexOf('run13')).toBeGreaterThan(-1)
    expect(e.getTopicResults('os').map(r => (r.result as { command: string }).command)).toEqual(['run11', 'run12', 'run13'])
    expect(e.getTopicState('os')).toEqual({ accounts: 0 })
    // Part of the outcome while the topic keeps it
    expect(e.getOutcome(computeFactId(facts[3]!), 0)).toMatchObject({ status: 'accepted', result: { command: 'run13' } })
    expect(e.getOutcome(computeFactId(facts[0]!), 0)).not.toHaveProperty('result')
    // An engine that goes on from the exported state has them, under the same root
    const next = answering({ parallel: true }).e
    next.importState(e.exportState())
    expect(next.getTopicResults('os')).toEqual(e.getTopicResults('os'))
    expect(next.exportState()).toEqual(e.exportState())
    next.importState({ ...e.exportState(), results: [] })
    expect(next.exportState()).not.toEqual(e.exportState())
  })

  it('runs a command again behind a change of the state it read, however it went before', async () => {
    const { e, calls } = await both([run(1), run(2, 'slowaccount')], [run(3, 'slowaccount'), run(4), run(5)])
    expect(e.getTopicResults('os').map(r => (r.result as { accounts: number }).accounts)).toEqual([0, 2, 2])
    expect(calls.filter(c => c === 'run4')).toHaveLength(1)
  })

  it('a run that doubts what it read waits for every fact before it, one that does not goes on beside them', async () => {
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['os'], logId: LOG_ID })
    const worked: string[] = []
    e.registerProgram({
      hash: SRC, parallel: true, results: 3,
      async reduce(state, command, input, ctx) {
        const { n } = input as { n: number }, s = state as { accounts: number }
        if (command === 'odd') {
          await new Promise(resolve => setTimeout(resolve, 5))
          // It leaves the state as it was, until it does not
          return n < 10 ? { state: null, keep: true } : { state: { accounts: s.accounts + 1 } }
        }
        ctx.beforeWork(command === 'doubt')
        worked.push(`${command}${n} on ${s.accounts}`)
        return { state: null, keep: true, result: s.accounts }
      },
    })
    e.bindInitial('os', SRC, { accounts: 0 })
    await e.fold(batch([run(1, 'odd'), run(2, 'sure'), run(3, 'doubt')]))
    worked.length = 0
    await e.fold(batch([run(11, 'odd'), run(12, 'sure'), run(13, 'doubt'), run(14, 'odd'), run(15, 'doubt')]))
    expect(worked.filter(w => w.startsWith('sure'))).toEqual(['sure12 on 0', 'sure12 on 1'])
    expect(worked.filter(w => w.startsWith('doubt'))).toEqual(['doubt13 on 1', 'doubt15 on 2'])
    expect(e.getTopicResults('os').map(r => r.result)).toEqual([1, 1, 2])
  })

  it('refuses a result too large to keep, and it changes nothing', async () => {
    const large = run(2, 'large')
    const { e } = await both([run(1), large])
    expect(e.getOutcome(computeFactId(large), 0)).toMatchObject({ status: 'rejected', reason: 'RESULT_TOO_LARGE: os' })
    expect(e.getTopicResults('os')).toHaveLength(1)
  })
})
