import { openRules } from './log-rules.fixture.js'
import { describe, expect, it } from 'vitest'
import { entryBy } from './entry.fixture.js'
import type { LogEntry } from './log-entry.js'
import { DomainFoldEngine, FoldInterruptedError, type FoldRow, ProgramRejectedError, RESULT_MAX_BYTES, type DomainProgram } from './domain-fold.js'
import type { LogRules } from './log-rules.js'
import { DEFAULT_COST_SCHEDULE } from './fuel.js'

// The parallel window and derived applies (docs/PARALLEL_FOLDS.md): whatever the schedule, a fold
// ends with the state, outcomes and fuel of folding its facts one by one in log order.

const LOG_ID = 'b'.repeat(64)
const PROG = '2'.repeat(64)
const SRC = '3'.repeat(64)
const DST = '4'.repeat(64)
const seed = new Uint8Array(32).fill(33)
const oracle = (writable: (topic: string) => boolean = () => true): LogRules => openRules({ admit: (_, topic) => (writable(topic) ? {} : null) })

const fact = (n: number, parts: readonly { topic: string; command: string; input?: unknown }[]): LogEntry => entryBy(seed, 1000 + n, { commands: parts.map(p => ({ topic: p.topic, command: p.command, input: p.input ?? { n } })) })

const batch = (facts: readonly LogEntry[], authority = oracle()): FoldRow[] => facts.map(entry => ({ entry, rules: authority }))

/** An engine over `topics` whose one program appends each command (`starts` records the order calls begin). */
function appending(topics: readonly string[], flags: { parallel: boolean }, costSchedule = DEFAULT_COST_SCHEDULE) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID, costSchedule })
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
  it('goes only through what a write made: the rest of a state is the same object before and after it', async () => {
    let looked = 0
    const items = new Proxy({ a: { n: 1 } }, { ownKeys: of => { looked++; return Reflect.ownKeys(of) } }), given: unknown[] = []
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
    e.registerProgram({
      hash: PROG, wellFormed: true,
      reduce(state, command, _input, ctx) {
        given.push(state, ctx.readTopic('t'), ctx.readableTopics()['t'])
        return { state: command === 'put' ? { items, n: 0 } : { ...state as { n: number }, n: (state as { n: number }).n + 1 } }
      },
    })
    e.bindInitial('t', PROG, {})
    await e.fold(batch([fact(1, [{ topic: 't', command: 'put' }])]))
    const before = e.getTopicState('t')
    await e.fold(batch([2, 3, 4].map(n => fact(n, [{ topic: 't', command: 'add' }]))))
    expect(looked).toBe(1)
    expect(given.slice(3, 6).map(state => state === before)).toEqual([true, true, true])
    expect(e.getTopicState('t')).toEqual({ items: { a: { n: 1 } }, n: 3 })
    expect((e.getTopicState('t') as { items: unknown }).items).toBe(items)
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

  // Every fold applies the finished facts to a new copy: what a later one read of them is still the same
  it.each<[string, (n: number) => object]>([
    ['a deadline', n => ({ deadlines: { set: [10_000_000 + n], relied: [] } })],
    ['an outbox row', n => ({ outbox: [{ to: { domain: 'other', topic: 'in' }, slot: 'x', payload: n }] })],
  ])('runs a fact once that read %s an earlier finished one left, while the first still runs', async (_, sends) => {
    const facts = [fact(1, [{ topic: 'a', command: 'hold' }]), fact(2, [{ topic: 'b', command: '2' }]), fact(3, [{ topic: 'b', command: '3' }])]
    let release = (): void => {}
    const held = new Promise<void>(resolve => { release = resolve })
    const engine = (parallel: boolean) => {
      const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID }), runs: string[] = []
      e.registerProgram({ hash: PROG, parallel, async reduce(_state, command) {
        // A fold that runs one fact over and over never yields: let the first go, so this fails instead of hanging
        if (runs.push(command) > 20) release()
        if (command === 'hold') await held
        return { state: command, ...(command === 'hold' ? {} : sends(Number(command))) }
      } })
      for (const t of ['a', 'b']) e.bindInitial(t, PROG, null)
      return { e, runs }
    }
    const par = engine(true), folded = par.e.fold(batch(facts))
    await new Promise(resolve => setTimeout(resolve, 10))
    release()
    const outcomes = await folded
    expect(par.runs).toEqual(['hold', '2', '3'])
    const ser = engine(false)
    expect(await ser.e.fold(batch(facts))).toEqual(outcomes)
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    expect(outcomes.map(o => o.status)).toEqual(['accepted', 'accepted', 'accepted'])
  })

  it('a program that took the last writes before another fact changed them, and reads them after, runs again', async () => {
    const facts = [fact(1, [{ topic: 'a', command: 'write' }]), fact(2, [{ topic: 'b', command: 'look' }])]
    const run = async (parallel: boolean) => {
      const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
      e.registerProgram({ hash: PROG, parallel, async reduce(_state, command, _input, ctx) {
        const { topics } = ctx.foldHeads(), programs = ctx.readableTopics()
        await new Promise(resolve => setTimeout(resolve, command === 'look' ? 20 : 0))
        return { state: command === 'look' ? [topics.get('a') ?? null, programs.a] : command }
      } })
      for (const t of ['a', 'b']) e.bindInitial(t, PROG, null)
      await e.fold(batch(facts))
      return e.getTopicState('b')
    }
    expect(await run(true)).toEqual([facts[0]!.id, 'write'])
    expect(await run(true)).toEqual(await run(false))
  })

  it('says when nothing is left to fold but given facts and what rests on them, as its command or its reads show', async () => {
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
    let finish!: () => void
    const held = new Promise<void>(resolve => { finish = resolve })
    e.registerProgram({ hash: PROG, parallel: true, async reduce(state, command, _input, ctx) {
      if (command === 'long') await held
      const seen = command === 'look' ? [ctx.readTopic('a')] : []
      return { state: [...state as unknown[], command, ...seen] }
    } })
    for (const t of ['a', 'b', 'c']) e.bindInitial(t, PROG, [])
    const facts = [['a', 'long'], ['a', 'after'], ['b', 'look'], ['c', 'free']].map(([topic, command], i) => fact(i + 1, [{ topic: topic!, command: command! }]))
    const long = new Set([facts[0]!.id]), said: boolean[] = []
    expect(e.restsOn(long)).toBe(false)
    e.moved = () => { said.push(e.restsOn(long)) }
    const done = e.fold(batch(facts))
    expect(e.restsOn(long)).toBe(false)
    await expect.poll(() => e.restsOn(long)).toBe(true)
    // It told so when it came to that
    expect(said.at(-1)).toBe(true)
    expect(e.ahead.getTopicState('c')).toEqual(['free'])
    // The one that read it rests on it; the second alone holds up nothing before it
    expect([new Set<string>(), new Set([facts[1]!.id])].map(ids => e.restsOn(ids))).toEqual([false, false])
    finish()
    await done
    expect(e.restsOn(long)).toBe(false)
    expect(e.getTopicState('b')).toEqual(['look', ['long', 'after']])
  })

  it('halted, it keeps what is finished behind a long run, and goes on without what still runs', async () => {
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
    const held: (() => void)[] = [], ran: string[] = []
    e.registerProgram({ hash: PROG, parallel: true, async reduce(state, command) {
      ran.push(command)
      if (command === 'long') await new Promise<void>(resolve => { held.push(resolve) })
      if (command === 'fails') throw new FoldInterruptedError({ reason: 'host-fault', detail: 'gone' })
      return { state: [...state as unknown[], command] }
    } })
    for (const t of ['a', 'b', 'c']) e.bindInitial(t, PROG, [])
    const long = fact(1, [{ topic: 'a', command: 'long' }]), free = fact(2, [{ topic: 'b', command: 'free' }])
    const rows = (all: readonly LogEntry[]) => batch(all).map(r => ({ ...r, basis: 1 }))
    const first = e.fold(rows([long, free]))
    await expect.poll(() => e.ahead.getTopicState('b')).toEqual(['free'])
    e.halt()
    await expect(first).rejects.toMatchObject({ reason: 'fact-unfinished', factId: long.id })
    expect([e.folding, e.getTopicState('b'), e.ahead.getTopicState('b')]).toEqual([false, [], ['free']])
    // One that fails now ends its fold, though the first run still lasts
    await expect(e.fold(rows([fact(1, [{ topic: 'a', command: 'fails' }])]))).rejects.toMatchObject({ reason: 'host-fault' })
    const again = e.fold(rows([long, free]))
    await expect.poll(() => held.length).toBe(2)
    // What the halted run comes to is nobody's
    held[0]!()
    await new Promise(resolve => setTimeout(resolve, 5))
    expect([e.folding, e.getTopicState('a')]).toEqual([true, []])
    held[1]!()
    expect(await again).toMatchObject([{ factId: long.id, status: 'accepted' }, { factId: free.id, status: 'accepted' }])
    expect([e.getTopicState('a'), e.getTopicState('b')]).toEqual([['long'], ['free']])
  })

  it('judges each fact at its own position, whichever others run with it', async () => {
    const facts = [1, 2, 3].map(n => fact(n, [{ topic: `t${n}`, command: `c${n}` }]))
    // The author may write until position 2: the third fact is refused, the first two are not
    const rows = facts.map((f, i): FoldRow => ({ entry: f, rules: oracle(() => i < 2) }))
    const par = appending(['t1', 't2', 't3'], { parallel: true }), one = appending(['t1', 't2', 't3'], { parallel: true })
    const together = await par.e.fold(rows)
    const apart = []
    for (const row of rows) apart.push(...await one.e.fold([row]))
    expect(together).toEqual(apart)
    expect(together.map(o => [o.status, o.reason])).toEqual([['accepted', undefined], ['accepted', undefined], ['rejected', 'AUTHORITY_ASK:write@topic:t3']])
    expect(par.e.exportState()).toEqual(one.e.exportState())
  })
})

/** `src` sends `value` to each topic of `applies`; `dst` takes it from `src` alone, or refuses `deny`. */
function applying(flags: { parallel: boolean }) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
  const calls: string[] = [], senders = new Set<string>()
  e.registerProgram({
    hash: SRC, ...flags,
    async reduce(state, command, input, ctx) {
      calls.push(`src:${command}`)
      senders.add(ctx.opId)
      await Promise.resolve()
      ctx.meter.charge('wasmOps', 3)
      const { applies, value } = input as { applies?: string[]; value: unknown }
      return { state: { n: ((state as { n?: number }).n ?? 0) + 1 }, ...(applies !== undefined ? { applies: applies.map(topic => ({ topic, commands: [{ command: 'add', arguments: value }] })) } : {}) }
    },
  })
  e.registerProgram({
    hash: DST, ...flags, takesFrom: ['src'],
    async reduce(state, command, input, ctx) {
      calls.push(`${ctx.topic}:${command}`)
      await Promise.resolve()
      ctx.meter.charge('wasmOps', 2)
      const list = state as unknown[]
      if (command === 'applyFrom') {
        const values = (input as { arguments: { commands: { arguments: unknown }[] } }).arguments.commands.map(c => c.arguments)
        if (values.includes('deny')) throw new ProgramRejectedError('dst:denied')
        expect(ctx.updates[ctx.updateIndex]).toMatchObject({ topic: ctx.topic, command: 'applyFrom' })
        expect(ctx.from).toEqual({ topic: 'src', program: SRC, opId: expect.any(String) as string })
        expect(senders).toContain(ctx.from!.opId)
        expect(ctx.opId).not.toBe(ctx.from!.opId)
        return { state: [...list, ...values] }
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
    expect(res[0]).toMatchObject({ topic: 'src', status: 'accepted', index: 0 })
    // The part's fuel covers its apply: 5 + 3 for the run, 5 + 2 for the apply
    expect(calls).toEqual(['src:run', 'dst:applyFrom'])
    expect(e.getTopicState('dst')).toEqual(['v1'])
    expect(e.getTopicLastOp('dst')).toBe(f.id)
    expect(e.getTopicLastOp('other')).toBeNull()
  })

  it('refuses the part, and commits nothing of it, when an apply refuses or its author may not write the topic', async () => {
    const cases = [
      ['dst refuses', fact(1, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'deny' } }]), oracle(), 'dst:denied: topic dst'],
      ['no write on dst', fact(2, [{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'v' } }]), oracle(t => t !== 'dst'), 'AUTHORITY_ASK:write@topic:dst'],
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

  it('hands on nothing that is not sent with this very write, and only to a topic that takes it from there', async () => {
    const { e } = applying({ parallel: false })
    const said = async (parts: Parameters<typeof fact>[1], n: number) => (await e.fold(batch([fact(n, parts)]))).map(o => o.reason ?? o.status)
    expect(await said([{ topic: 'src', command: 'run', input: { applies: ['dst'], value: 'v1' } }], 1)).toEqual(['accepted'])
    // Nothing of it stayed in the state, and no entry can ask for it: not by itself, not behind something harmless
    expect(e.getTopicState('src')).toEqual({ n: 1 })
    const asked = { topic: 'dst', command: 'applyFrom', input: { command: 'applyFrom', arguments: { commands: [{ command: 'add', arguments: 'v2' }] } } }
    expect(await said([asked], 2)).toEqual(['APPLY_ONLY_BY_FOLD:dst'])
    expect(await said([{ topic: 'src', command: 'run', input: { value: 'harmless' } }, asked], 3)).toEqual(['ATOMIC_FACT_ROLLED_BACK', 'APPLY_ONLY_BY_FOLD:dst'])
    // `dst` takes from `src`, and `src` from nobody
    e.rebind('other', SRC)
    expect(await said([{ topic: 'other', command: 'run', input: { applies: ['dst'], value: 'v' } }], 4)).toEqual(['APPLY_NOT_TAKEN:dst: from other'])
    expect(await said([{ topic: 'other', command: 'run', input: { applies: ['src'], value: 'v' } }], 5)).toEqual(['APPLY_NOT_TAKEN:src: from other'])
    expect(e.getTopicState('dst')).toEqual(['v1'])
  })

  it('goes one step far, to at most 64 topics, and refuses anything but commands', async () => {
    const send = async (applies: unknown, back = false) => {
      const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
      e.registerProgram({ hash: SRC, reduce: () => ({ state: {}, applies: applies as never }) })
      // A topic that sends something on when it is sent something
      e.registerProgram({ hash: DST, takesFrom: ['src'], reduce: (_s, _c, _i, ctx) => ({ state: { opId: ctx.opId }, ...(back ? { applies: [{ topic: 'src', commands: [{ command: 'add', arguments: {} }] }] } : {}) }) })
      e.bindInitial('src', SRC, {})
      e.bindInitial('dst', DST, {})
      return (await e.fold(batch([fact(1, [{ topic: 'src', command: 'run' }])]))).map(o => o.reason ?? o.status)
    }
    const add = { command: 'add', arguments: {} }
    expect(await send([{ topic: 'dst', commands: [add] }, { topic: 'dst', commands: [add] }])).toEqual(['accepted'])
    expect(await send([{ topic: 'dst', commands: [] }])).toEqual(['accepted'])
    expect(await send([{ topic: 'dst', commands: [add] }], true)).toEqual(['APPLY_NOT_FINAL: dst'])
    for (const wrong of ['dst', ['dst'], [null], [{ topic: 'dst' }], [{ topic: '', commands: [] }], [{ topic: 'dst', commands: [null] }], [{ topic: 'dst', commands: [{ command: 'applyFrom', arguments: {} }] }],
      Array.from({ length: 65 }, (_, i) => ({ topic: `t${i}`, commands: [add] }))]) {
      expect(await send(wrong), JSON.stringify(wrong).slice(0, 60)).toEqual(['APPLY_INVALID: src'])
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
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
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
  const both = async (...folds: LogEntry[][]) => {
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
    expect(e.getTopicResults('os').map(r => (r.result as { command: string }).command)).toEqual(['run11', 'run12', 'run13'])
    expect(e.getTopicState('os')).toEqual({ accounts: 0 })
    // Part of the outcome while the topic keeps it
    expect(e.getOutcome(facts[3]!.id, 0)).toMatchObject({ status: 'accepted', result: { command: 'run13' } })
    expect(e.getOutcome(facts[0]!.id, 0)).not.toHaveProperty('result')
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
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG_ID })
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
    expect(e.getOutcome(large.id, 0)).toMatchObject({ status: 'rejected', reason: 'RESULT_TOO_LARGE: os' })
    expect(e.getTopicResults('os')).toHaveLength(1)
  })
})
