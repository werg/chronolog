import { openRules } from './log-rules.fixture.js'
import { describe, expect, it } from 'vitest'
import { entryBy } from './entry.fixture.js'
import type { EntryDraft, LogEntry } from './log-entry.js'
import { templateOf } from '@chronolog/canonical'
import { DomainFoldEngine, ProgramRejectedError, type DomainProgram, type FoldRow } from './domain-fold.js'
import type { LogRules } from './log-rules.js'
import { SET_REDUCER } from './own-topics.js'

const LOG_ID = 'a1'.repeat(32), OLD = 'b1'.repeat(32), NEW = 'b2'.repeat(32), PLAIN = 'b3'.repeat(32)
const seed = new Uint8Array(32).fill(7)
const authority: LogRules = openRules({ reserved: name => name === 'account/house' })

let running = 0, most = 0
const adds = (hash: string, by: number, instanceCommands?: readonly string[]): DomainProgram => ({
  hash, parallel: true, takesFrom: ['account/*'], ...(instanceCommands ? { instanceCommands } : {}),
  async reduce(state, command, input, ctx) {
    most = Math.max(most, ++running)
    try {
      await new Promise(resolve => setTimeout(resolve, 2))
      const n = (state as { n?: number }).n ?? 0
      if (command === 'refuse') throw new ProgramRejectedError('NO')
      if (command === 'names') return { state: { seen: Object.keys(ctx.readableTopics()).sort() } }
      if (command === 'pay') return { state: { n: n - by }, applies: [{ topic: input as string, commands: [{ command: 'add', arguments: {} }] }] }
      return { state: { n: n + by } }
    } finally { running-- }
  },
})

function engine(): DomainFoldEngine {
  const e = new DomainFoldEngine({ domain: 'd', label: 'public', logId: LOG_ID })
  for (const p of [adds(OLD, 1, ['add', 'pay', 'refuse', 'applyFrom']), adds(NEW, 100, ['add']), adds(PLAIN, 1)]) e.registerProgram(p)
  e.bindInitial('list', PLAIN, {})
  e.bindTemplate('account/*', OLD)
  e.bindTemplate('totals/*/*', OLD)
  running = most = 0
  return e
}
let at = 1_000
const fact = (topic: string, command: string, input: unknown = null, more: Pick<EntryDraft, 'expects'> = {}, time = at++): LogEntry =>
  entryBy(seed, time, { commands: [{ topic, command, input }], ...more })
const row = (f: LogEntry): FoldRow => ({ entry: f, rules: authority })
const fold = async (e: DomainFoldEngine, ...facts: LogEntry[]) => (await e.fold(facts.map(row))).map(o => o.reason ?? o.status)

describe('topics made by their first command', () => {
  it('fit the binding that has as many parts, all but the first `*`', () => {
    expect(['account/7f', 'totals/7f/2a', 'a/b/c/d', `a/${'x'.repeat(64)}/${'x'.repeat(64)}/${'x'.repeat(64)}`].map(topic => templateOf(topic, '/'))).toEqual(['account/*', 'totals/*/*', 'a/*/*/*', 'a/*/*/*'])
    expect(['account', 'account/', '/x', 'account//x', 'account/*', 'account/..', 'account/a b', `account/${'x'.repeat(65)}`, `a/${Array(8).fill('x'.repeat(64)).join('/')}`].map(topic => templateOf(topic, '/'))).toEqual(Array(9).fill(undefined))
  })

  it('are there from the first accepted command on, at any depth, and only by a command that may make them', async () => {
    const e = engine()
    expect(await fold(e, fact('account/ada', 'add'), fact('account/ada', 'add'), fact('totals/ada/eur', 'add'))).toEqual(['accepted', 'accepted', 'accepted'])
    expect([...e.topics].sort()).toEqual(['account/ada', 'list', 'totals/ada/eur'])
    expect(e.getTopicState('account/ada')).toEqual({ n: 2 })
    expect(await fold(e, fact('account/ben', 'names'), fact('account/house', 'add'), fact('account/ada/eur', 'add'), fact('totals/ada', 'add'), fact('account/*', 'add'), fact('other', 'add'))).toEqual([
      'UNAUTHORIZED_DYNAMIC_TOPIC_BIND:account/ben', 'UNAUTHORIZED_DYNAMIC_TOPIC_BIND:account/house',
      'TOPIC_UNBOUND_AT_TIME:account/ada/eur', 'TOPIC_UNBOUND_AT_TIME:totals/ada', 'TOPIC_UNBOUND_AT_TIME:account/*', 'TOPIC_UNBOUND_AT_TIME:other',
    ])
    expect(e.topics.size).toBe(3)
  })

  it('are the family\'s from its first binding on where somebody introduced them before with the same program; with another they stay theirs', async () => {
    const hashes: Readonly<Record<string, string>> = { 'account/ada': OLD, 'account/ben': NEW, 'account/cyd': OLD }, programs = [adds(OLD, 1, ['add']), adds(NEW, 100, ['add'])]
    const e = new DomainFoldEngine({ domain: 'd', label: 'public', logId: LOG_ID, introducer: {
      decide: ({ topic }) => ({ own: { programHash: hashes[topic]!, program: null, owner: 'pid:x', with: null, revision: 0, sealed: false, below: 'owner' }, state: { n: 5 } }),
      program: own => programs.find(p => p.hash === own.programHash)!,
    } })
    for (const p of programs) e.registerProgram(p)
    expect(await fold(e, ...Object.keys(hashes).map(topic => fact(topic, SET_REDUCER, {})))).toEqual(['accepted', 'accepted', 'accepted'])
    // One that a binding names goes by that
    e.bindTemplate('account/*', OLD, new Set(['account/cyd']))
    expect([...e.ownTopics().keys()].sort()).toEqual(['account/ben', 'account/cyd'])
    expect(['account/ada', 'account/ben'].map(topic => [e.getBinding(topic), e.getTopicState(topic)])).toEqual([[OLD, { n: 5 }], [NEW, { n: 5 }]])
    // And follows it
    e.bindTemplate('account/*', NEW)
    expect(e.getBinding('account/ada')).toBe(NEW)
  })

  it('fit the template of the domain they are in, and are nowhere in another: before a domain began its names were in the one above, and from there on they are only in it', async () => {
    // `team/ledger` begins at 5,000
    const domainOf = (name: string, position: number): string => (position >= 5_000 && `${name}/`.startsWith('team/ledger/') ? 'team/ledger' : '/')
    const open = (domain: string, ...templates: string[]): DomainFoldEngine => {
      const e = new DomainFoldEngine({ domain, label: 'public', logId: LOG_ID })
      e.registerProgram(adds(OLD, 1, ['add', 'applyFrom']))
      e.registerProgram(adds(NEW, 1))
      for (const template of templates) e.bindTemplate(template, OLD)
      return e
    }
    const run = async (e: DomainFoldEngine, ...facts: LogEntry[]) => (await e.fold(facts.map(f => ({ entry: f, rules: { ...authority, domainOf: name => domainOf(name, f.head.at!) } })))).map(o => o.reason ?? o.status)
    const old = open('/', 'team/*/*'), begun = open('team/ledger', 'team/ledger/*')
    const early = fact('team/ledger/x', 'add', null, {}, 4_999), first = fact('team/ledger/x', 'add', null, {}, 5_000), beside = fact('team/plans/x', 'add', null, {}, 5_001)
    expect(await run(old, early, first, beside)).toEqual(['accepted', 'TOPIC_IN_DOMAIN:team/ledger/x:team/ledger', 'accepted'])
    expect(await run(begun, early, first, beside)).toEqual(['TOPIC_IN_DOMAIN:team/ledger/x:/', 'accepted', 'TOPIC_IN_DOMAIN:team/plans/x:/'])
    // What was made there before stays readable where it was
    expect([old.getTopicState('team/ledger/x'), begun.getTopicState('team/ledger/x')]).toEqual([{ n: 1 }, { n: 1 }])
    // Nor does another command reach there
    const paying = open('/', 'team/*/*')
    paying.bindInitial('account/ada', NEW, {})
    expect(await run(paying, fact('account/ada', 'pay', 'team/plans/x', {}, 5_002), fact('account/ada', 'pay', 'team/ledger/x', {}, 5_003))).toEqual(['accepted', 'TOPIC_IN_DOMAIN:team/ledger/x:team/ledger'])
  })

  it('are refused alike before they are bound, whether a device knows of the later binding or not; one that has not read the rules or lacks the program can not say', async () => {
    const late = fact('ledger/ada', 'add', null, {}, 500), knows = engine(), other = engine()
    knows.setBoundSince('ledger/*', 600)
    knows.setBoundSince('book', 600)
    expect([await fold(knows, late), await fold(other, late)]).toEqual([['TOPIC_UNBOUND_AT_TIME:ledger/ada'], ['TOPIC_UNBOUND_AT_TIME:ledger/ada']])
    expect(await fold(knows, fact('book', 'add', null, {}, 501))).toEqual(['TOPIC_UNBOUND_AT_TIME:book'])
    // Bound by then, without a program here: that is this device's lack and no answer
    await expect(fold(knows, fact('ledger/ada', 'add', null, {}, 700))).rejects.toThrow('TOPIC_PROGRAM_MISSING:ledger/ada@unbound')
    await expect(fold(knows, fact('book', 'add', null, {}, 701))).rejects.toThrow('TOPIC_PROGRAM_MISSING:book@unbound')
    const early = fact('book', 'add', null, {}, 702)
    await expect(other.fold([{ ...row(early), rules: { ...authority, unread: true } }])).rejects.toThrow('TOPIC_PROGRAM_MISSING:book@unbound')
    expect([...knows.topics, ...other.topics].sort()).toEqual(['list', 'list'])
  })

  it('leave nothing behind when the first command is refused, alone or with others in its fact', async () => {
    const e = engine(), exported = e.exportState()
    const two = entryBy(seed, at++, { commands: [{ topic: 'account/ada', command: 'add', input: null }, { topic: 'account/ben', command: 'refuse', input: null }] })
    expect(await fold(e, fact('account/ada', 'refuse'), two, fact('account/ada', 'pay', 'account/house'))).toEqual(['NO', 'ATOMIC_FACT_ROLLED_BACK', 'NO', 'UNAUTHORIZED_DYNAMIC_TOPIC_BIND:account/house'])
    expect([e.exportState(), [...e.topics]]).toEqual([exported, ['list']])
  })

  it('are made by a derived apply too', async () => {
    const e = engine()
    expect(await fold(e, fact('account/ada', 'pay', 'account/ben'))).toEqual(['accepted'])
    expect([e.getTopicState('account/ada'), e.getTopicState('account/ben')]).toEqual([{ n: -1 }, { n: 1 }])
  })

  it('hold up nobody but the next command on them and whoever lists all topics', async () => {
    const e = engine()
    expect(new Set(await fold(e, ...Array.from({ length: 16 }, (_, i) => fact(`account/${i}`, 'add'))))).toEqual(new Set(['accepted']))
    expect(most).toBe(16)
    const twice = engine()
    await fold(twice, fact('account/ada', 'add'), fact('account/ada', 'add'), fact('list', 'names'), fact('account/later', 'add'))
    expect(twice.getTopicState('account/ada')).toEqual({ n: 2 })
    expect(twice.getTopicState('list')).toEqual({ seen: ['account/ada', 'list'] })
  })

  it('have no last write before: a command may name that', async () => {
    const e = engine(), none = { expects: [{ topic: 'account/ada', entry: null }] }
    const first = fact('account/ada', 'add', null, none), other = fact('totals/x', 'add', null, { expects: [{ topic: 'totals/x', entry: null }] })
    expect(await fold(e, first, fact('account/ada', 'add', null, none), other)).toEqual(['accepted', 'ASSUMPTION_FAILED:account/ada', 'ASSUMPTION_FAILED:totals/x'])
    expect(await fold(e, fact('account/ada', 'add', null, { expects: [{ topic: 'account/ada', entry: first.id }] }))).toEqual(['accepted'])
  })

  it('go on with the program their template is bound to anew, unless they run another one or are bound themselves', async () => {
    const e = engine()
    await fold(e, ...['ada', 'ben', 'cyd'].map(n => fact(`account/${n}`, 'add')))
    e.rebind('account/ben', PLAIN)
    e.bindTemplate('account/*', NEW, new Set(['account/cyd']))
    expect(['ada', 'ben', 'cyd'].map(n => e.getBinding(`account/${n}`))).toEqual([NEW, PLAIN, OLD])
    await fold(e, ...['ada', 'ben', 'cyd', 'dan'].map(n => fact(`account/${n}`, 'add')))
    expect(['ada', 'ben', 'cyd', 'dan'].map(n => e.getTopicState(`account/${n}`))).toEqual([{ n: 101 }, { n: 2 }, { n: 2 }, { n: 100 }])
  })
})
