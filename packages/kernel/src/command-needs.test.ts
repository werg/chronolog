import { openRules } from './log-rules.fixture.js'
import { describe, expect, it } from 'vitest'
import { ACK_OUTBOX } from './outbox.js'
import { type DomainFoldContext, DomainFoldEngine, type DomainProgram, FoldInterruptedError, lacking, ProgramRejectedError, type ShownCheck } from './domain-fold.js'
import { entryBy } from './entry.fixture.js'
import type { EntryDraft, LogEntry } from './log-entry.js'
import type { LogRules, Standing, WhoMay } from './log-rules.js'
import type { BatchDomainProgram } from './topic-tree.js'

/** What a program declares of its commands, asked before it runs, and how a missing right is told (docs/POWERS.md §4). */
const LOG = 'c'.repeat(64), WORK = '5'.repeat(64), TAKES = '6'.repeat(64), TOP = '7'.repeat(64), BATCH = '8'.repeat(64), ann = new Uint8Array(32).fill(41)
const NEEDS: Readonly<Record<string, readonly string[]>> = { retire: ['bind'], both: ['moderate', 'bind'], odd: ['crm.sales'] }
/** Rules under which everybody has every word but for `word`, anywhere or at `at`. */
const without = (word: string, at?: string, more: Partial<LogRules> = {}): LogRules => openRules({ can: (_, w, place) => w !== word || (at !== undefined && place !== at), ...more })

let clock = 1_000
const fact = (draft: EntryDraft): LogEntry => entryBy(ann, ++clock, { log: LOG, ...draft })
const does = (...of: [topic: string, command: string, input?: unknown][]): LogEntry => fact({ commands: of.map(([topic, command, input = {}]) => ({ topic, command, input })) })

/** `t` and `a` run one program, `b` another that takes what `a` sends. */
function engine({ needs = ({ needsOf: command => NEEDS[command] ?? [] }), takes = {}, shown }: { needs?: Pick<DomainProgram, 'needsOf'>; takes?: Partial<DomainProgram>; shown?: ShownCheck } = {}) {
  const ran: string[] = [], seen: DomainFoldContext[] = []
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG, ...(shown === undefined ? {} : { shown }) })
  const reduce: DomainProgram['reduce'] = (state, command, input, ctx) => {
    ran.push(`${ctx.topic}:${command}`); seen.push(ctx)
    ctx.meter.charge('wasmOps', 3)
    const sends = command === 'send' ? { applies: [{ topic: 'b', commands: [{ command: 'add', arguments: {} }, { command: String(input), arguments: { n: 1 } }] }] } : {}
    return { state: [...state as string[], command], ...sends }
  }
  e.registerProgram({ hash: WORK, reduce, ...needs })
  e.registerProgram({ hash: TAKES, takesFrom: ['a'], reduce, needsOf: command => NEEDS[command] ?? [], ...takes })
  for (const t of ['t', 'a']) e.bindInitial(t, WORK, [])
  e.bindInitial('b', TAKES, [])
  const fold = (entry: LogEntry, rules: LogRules) => e.fold([{ entry, rules }])
  return { e, ran, seen, fold }
}

describe('a need that a program declares', () => {
  it('is asked at the topic before the program runs, and costs nothing', async () => {
    const { e, ran, fold } = engine()
    const [out] = await fold(does(['t', 'retire']), without('bind'))
    expect(out).toMatchObject({ status: 'rejected', reason: 'AUTHORITY_ASK:bind@topic:t', lacks: { word: 'bind', at: 'topic:t' }, totalFuel: 0 })
    expect([ran, e.getTopicState('t')]).toEqual([[], []])
    // Elsewhere the word helps nobody here, and its lack harms nobody here
    expect(await fold(does(['t', 'retire']), without('bind', 'topic:a'))).toMatchObject([{ status: 'accepted' }])
    expect(await fold(does(['t', 'add']), without('bind'))).toMatchObject([{ status: 'accepted' }])
    expect(e.getTopicState('t')).toEqual(['retire', 'add'])
  })

  it('is met by all words or not at all, and the first missing one is told', async () => {
    const { ran, fold } = engine()
    expect(await fold(does(['t', 'both']), without('bind'))).toMatchObject([{ reason: 'AUTHORITY_ASK:bind@topic:t' }])
    expect(await fold(does(['t', 'both']), openRules({ can: () => false }))).toMatchObject([{ reason: 'AUTHORITY_ASK:moderate@topic:t' }])
    expect(ran).toEqual([])
  })

  it('costs the same fuel where it is held as where none is declared', async () => {
    const fuel = async (needs: Pick<DomainProgram, 'needsOf'>) => (await engine({ needs }).fold(does(['t', 'retire']), openRules()))[0]!.totalFuel
    expect(await fuel({ needsOf: async () => { await Promise.resolve(); return ['bind'] } })).toBe(await fuel({}))
  })

  it('takes the other commands of the entry back with it', async () => {
    const { e, fold } = engine()
    expect((await fold(does(['a', 'add'], ['t', 'retire'], ['b', 'add']), without('bind'))).map(o => [o.reason, o.lacks]))
      .toEqual([['ATOMIC_FACT_ROLLED_BACK', undefined], ['AUTHORITY_ASK:bind@topic:t', { word: 'bind', at: 'topic:t' }], ['ATOMIC_FACT_SKIPPED_AFTER_FAILURE', undefined]])
    expect(e.getTopicState('a')).toEqual([])
  })

  it('refuses a word that the log doesn\'t know, which is nobody\'s to grant', async () => {
    const { ran, fold } = engine()
    const [out] = await fold(does(['t', 'odd']), openRules({ can: (_, word) => (word === 'crm.sales' ? null : true) }))
    expect(out).toMatchObject({ status: 'rejected', reason: 'COMMAND_NEED_UNKNOWN:crm.sales: t', totalFuel: 0 })
    expect([out!.lacks, ran]).toEqual([undefined, []])
  })

  it('refuses where the program can\'t say what it needs, and stops the fold where this device can\'t find out', async () => {
    const unreadable = engine({ needs: { needsOf: () => { throw new ProgramRejectedError('COMMAND_NEEDS_INVALID', 't') } } })
    expect(await unreadable.fold(does(['t', 'add']), openRules())).toMatchObject([{ status: 'rejected', reason: 'COMMAND_NEEDS_INVALID: t', totalFuel: 0 }])
    const broken = engine({ needs: { needsOf: () => { throw new Error('no sandbox') } } })
    await expect(broken.fold(does(['t', 'add']), openRules())).rejects.toBeInstanceOf(FoldInterruptedError)
    expect([unreadable.ran, broken.ran]).toEqual([[], []])
  })

  it('isn\'t asked of what the fold does by itself, nor of a batch program', async () => {
    const asked: string[] = [], { e, fold } = engine({ needs: { needsOf: command => { asked.push(command); return ['bind'] } } })
    const batch: BatchDomainProgram & Pick<DomainProgram, 'needsOf'> = {
      hash: BATCH,
      needsOf: command => { asked.push(command); return ['bind'] },
      bound: () => [{ fuel: 10, uses: [{ name: 'book', how: 'write' }], signers: [] }],
      async run(_commands, _topics, _sinceMs, done) { done({ code: 'accepted', stage: '', fuel: 10, answer: new Uint8Array(0), states: [['book', { root: new Uint8Array(32).fill(9), top: {} }]], adds: [] }) },
      async merge(_topic, state) { return state },
    }
    e.registerProgram(batch)
    e.bindBatch(['book'], BATCH)
    expect((await fold(does(['t', ACK_OUTBOX, { items: [] }]), without('bind')))[0]!.lacks).toBeUndefined()
    expect(await fold(does(['book', 'run', new Uint8Array([1])]), without('bind'))).toMatchObject([{ status: 'accepted' }])
    expect(asked).toEqual([])
  })
})

describe('a need of what one topic sends another', () => {
  it('is the author\'s to meet at the topic that gets it, and the whole entry goes back', async () => {
    const { e, ran, fold } = engine()
    const out = await fold(does(['t', 'add'], ['a', 'send', 'retire']), without('bind', 'topic:b'))
    expect(out.map(o => [o.topic, o.reason, o.lacks])).toEqual([['t', 'ATOMIC_FACT_ROLLED_BACK', undefined], ['a', 'AUTHORITY_ASK:bind@topic:b', { word: 'bind', at: 'topic:b' }]])
    expect(ran).toEqual(['t:add', 'a:send'])
    expect(['t', 'a', 'b'].map(t => e.getTopicState(t))).toEqual([[], [], []])
    // Lacking it where it is sent from is no matter
    expect(await fold(does(['a', 'send', 'retire']), without('bind', 'topic:a'))).toMatchObject([{ status: 'accepted' }])
  })

  it('may stand on taking anything in at all', async () => {
    const asked: [string, unknown][] = [], { ran, fold } = engine({ takes: { needsOf: (command, input) => { asked.push([command, input]); return command === 'applyFrom' ? ['bind'] : [] } } })
    expect(await fold(does(['a', 'send', 'x']), without('bind'))).toMatchObject([{ reason: 'AUTHORITY_ASK:bind@topic:b' }])
    expect(ran).toEqual(['a:send'])
    expect(await fold(does(['a', 'send', 'x']), openRules())).toMatchObject([{ status: 'accepted' }])
    expect(asked.slice(1)).toEqual([['applyFrom', null], ['add', {}], ['x', { n: 1 }]])
  })

  it('is met by a narrowed right only where the command and what takes it in both read its kind', async () => {
    const narrow: LogRules['can'] = (_who, word, _at, reads = []) => word !== 'bind' || reads.includes('path'), ends: unknown[] = []
    for (const [sent, taking] of [[['path'], []], [[], ['path']], [['path'], ['host']], [['host', 'path'], ['path']]] as const) {
      const { fold } = engine({ takes: { readsOf: command => (command === 'applyFrom' ? taking : command === 'retire' ? sent : []) } })
      ends.push((await fold(does(['a', 'send', 'retire']), openRules({ can: narrow })))[0]!.status)
    }
    expect(ends).toEqual(['rejected', 'rejected', 'rejected', 'accepted'])
  })

  it('that its program asks for while it runs is told with the word and the place alone', async () => {
    const lacks = { word: 'govern', at: 'page', by: 'b' }, { fold } = engine({ takes: { reduce: () => { throw lacking(lacks) } } })
    expect(await fold(does(['a', 'send', 'x']), openRules())).toMatchObject([{ topic: 'a', reason: 'AUTHORITY_ASK:govern@page', lacks }])
  })
})

it('a missing right to write is told the same for a command, for what a topic sends, and for an entry that only shows something', async () => {
  const shown: ShownCheck = { seated: () => false, source: () => null, take: ({ of, root }, record) => ({ given: { of, root, by: null, rows: [] }, record, takes: [], ended: false }) }
  const { ran, fold } = engine({ shown }), barred = (topic: string) => without('write', `topic:${topic}`, { admit: (_, name) => (name === topic ? null : {}) })
  const lacks = (at: string) => ({ status: 'rejected', reason: `AUTHORITY_ASK:write@${at}`, lacks: { word: 'write', at } })
  expect(await fold(does(['t', 'add']), barred('t'))).toMatchObject([lacks('topic:t')])
  expect(ran).toEqual([])
  expect(await fold(does(['a', 'send', 'x']), barred('b'))).toMatchObject([lacks('topic:b')])
  const shows = fact({ commands: [], shown: [{ of: 'shop', root: new Uint8Array(32), word: null, rows: [], proof: new Uint8Array() }] })
  expect(await fold(shows, barred('source/shop'))).toMatchObject([lacks('topic:source/shop')])
})

describe('whom a program asks about', () => {
  /** What an entry's own sign-in gives: `write` and `read`, anywhere. The registers know nothing of its author, and `bob` holds everything. */
  const bob = 'b0'.repeat(32), may: Pick<WhoMay, 'can' | 'via' | 'words' | 'only'> = { only: () => [], can: (_, word) => word === 'write' || word === 'read', words: () => ['read', 'write'], via: () => null }
  const strangers = (standing: Standing): LogRules => openRules({ admit: () => standing, can: who => who === bob, words: who => (who === bob ? ['bind'] : []), holders: () => [bob], inCircle: who => who === bob })

  it('gets the author\'s rights from the entry\'s sign-in where the key hasn\'t joined, for declared needs too', async () => {
    const { seen, fold } = engine(), rules = strangers({ joins: true, may, account: 'acct', agent: true, confirmed: true })
    const entry = does(['t', 'add'])
    expect(await fold(entry, rules)).toMatchObject([{ status: 'accepted' }])
    const { whoMay, account, agent, confirmed } = seen[0]!, me = entry.by, at = 'topic:t'
    expect([account, agent, confirmed]).toEqual(['acct', true, true])
    expect([whoMay.can(me, 'write', at), whoMay.can(me, 'bind', at), whoMay.can(bob, 'bind', at), whoMay.can('00'.repeat(32), 'write', at)]).toEqual([true, false, true, false])
    expect([whoMay.words(me, at), whoMay.words(bob, at)]).toEqual([['read', 'write'], ['bind']])
    expect([whoMay.holders('write', at), whoMay.holders('bind', at)]).toEqual([[bob, me].sort(), [bob]])
    expect([whoMay.inCircle(me, 'c'), whoMay.inCircle(bob, 'c')]).toEqual([false, true])
    expect(await fold(does(['t', 'retire']), rules)).toMatchObject([{ reason: 'AUTHORITY_ASK:bind@topic:t' }])
  })

  it('leaves out what doesn\'t hold of the author', async () => {
    const { seen, fold } = engine()
    await fold(does(['t', 'add']), openRules())
    expect(['account', 'agent', 'confirmed', 'guest'].filter(name => name in seen[0]!)).toEqual([])
  })

  it('tells those above who the author is where they may not write there, and hands on what those miss', async () => {
    for (const phase of ['admit', 'settle'] as const) {
      const { e, fold } = engine(), seen: DomainFoldContext[] = [], lacks = { word: 'bind', at: 'topic:top', by: 'top' }
      e.registerProgram({ hash: TOP, phases: [phase], needsOf: () => ['govern'], reduce: (_state, _command, _input, ctx) => { seen.push(ctx); throw lacking(lacks) } })
      e.bindInitial('top', TOP, {})
      e.bindInitial('top/t', WORK, [])
      const entry = does(['top/t', 'add'], ['t', 'add']), out = await fold(entry, openRules({ admit: (_, topic) => (topic === 'top' ? null : {}), standsAs: () => ({ account: 'acct', may, agent: true }), can: () => false }))
      // Nobody chose to call a phase, so nothing is declared for it: the program itself was asked
      expect(seen).toHaveLength(1)
      expect([seen[0]!.account, seen[0]!.agent, seen[0]!.whoMay.can(entry.by, 'write', 'topic:top')]).toEqual(['acct', true, true])
      const reason = `${phase === 'admit' ? 'NOT_ADMITTED' : 'NOT_SETTLED'}:top: AUTHORITY_ASK:bind@topic:top`
      expect(out.map(o => [o.reason, o.lacks])).toEqual([[reason, lacks], [reason, lacks]])
    }
  })
})
