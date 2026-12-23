import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { describe, expect, it } from 'vitest'
import { computeFactId, signFact, type SignedFact } from './codec.js'
import { templateOf } from '@chronolog/canonical'
import { DomainFoldEngine, ProgramRejectedError, type AuthorityOracle, type DomainProgram, type FoldRow } from './domain-fold.js'

const LOG_ID = 'a1'.repeat(32), OLD = 'b1'.repeat(32), NEW = 'b2'.repeat(32), PLAIN = 'b3'.repeat(32)
const seed = new Uint8Array(32).fill(7), author = mldsa65PublicKeyFromSeedSync(seed)
const authority: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }), reservedTopic: name => name === 'account/house' }

let running = 0, most = 0
const adds = (hash: string, by: number, instanceCommands?: readonly string[]): DomainProgram => ({
  hash, parallel: true, ...(instanceCommands ? { instanceCommands } : {}),
  async reduce(state, command, input, ctx) {
    most = Math.max(most, ++running)
    try {
      await new Promise(resolve => setTimeout(resolve, 2))
      const n = (state as { n?: number }).n ?? 0
      if (command === 'refuse') throw new ProgramRejectedError('NO')
      if (command === 'names') return { state: { seen: Object.keys(ctx.readableTopics()).sort() } }
      if (command === 'pay') return { state: { n: n - by }, applies: [input as string] }
      return { state: { n: n + by } }
    } finally { running-- }
  },
})

function engine(): DomainFoldEngine {
  const e = new DomainFoldEngine({ domain: 'd', label: 'public', topics: ['list'], logId: LOG_ID })
  for (const p of [adds(OLD, 1, ['add', 'pay', 'refuse', 'applyFrom']), adds(NEW, 100, ['add']), adds(PLAIN, 1)]) e.registerProgram(p)
  e.bindInitial('list', PLAIN, {})
  e.bindTemplate('account/*', OLD)
  e.bindTemplate('totals/*/*', OLD)
  running = most = 0
  return e
}
let at = 1_000
const fact = (topic: string, command: string, input: unknown = null, more: Partial<Pick<SignedFact, 'assumes'>> = {}, time = at++): SignedFact =>
  signFact({ v: 1, author: author, authorTime: time, target: { kind: 'log', logId: LOG_ID }, label: 'public', parts: [{ kind: 'command', topic, command, input }], ...more }, seed)
const row = (f: SignedFact): FoldRow => ({ fact: f, authority, authorityPosition: f.authorTime!, timeMs: f.authorTime! })
const fold = async (e: DomainFoldEngine, ...facts: SignedFact[]) => (await e.fold(facts.map(row))).map(o => o.reason ?? o.status)

describe('topics made by their first command', () => {
  it('fit the binding that has as many parts, all but the first `*`', () => {
    expect(['account/7f', 'totals/7f/2a', 'a/b/c/d'].map(templateOf)).toEqual(['account/*', 'totals/*/*', 'a/*/*/*'])
    expect(['account', 'account/', '/x', 'account//x', 'account/*', 'account/..', 'account/a b', `account/${'x'.repeat(65)}`, `a/${'x'.repeat(64)}/${'x'.repeat(64)}/${'x'.repeat(64)}`].map(templateOf)).toEqual(Array(9).fill(undefined))
  })

  it('are there from the first accepted command on, at any depth, and only by a command that may make them', async () => {
    const e = engine()
    expect(await fold(e, fact('account/ada', 'add'), fact('account/ada', 'add'), fact('totals/ada/eur', 'add'))).toEqual(['accepted', 'accepted', 'accepted'])
    expect([...e.topics].sort()).toEqual(['account/ada', 'list', 'totals/ada/eur'])
    expect(e.getTopicState('account/ada')).toEqual({ n: 2 })
    expect(await fold(e, fact('account/ben', 'names'), fact('account/house', 'add'), fact('account/ada/eur', 'add'), fact('totals/ada', 'add'), fact('account/*', 'add'), fact('other', 'add'))).toEqual([
      'UNAUTHORIZED_DYNAMIC_TOPIC_BIND:account/ben', 'UNAUTHORIZED_DYNAMIC_TOPIC_BIND:account/house',
      'UNKNOWN_TOPIC_IN_DOMAIN:account/ada/eur', 'UNKNOWN_TOPIC_IN_DOMAIN:totals/ada', 'UNKNOWN_TOPIC_IN_DOMAIN:account/*', 'UNKNOWN_TOPIC_IN_DOMAIN:other',
    ])
    expect(e.topics.size).toBe(3)
  })

  it('leave nothing behind when the first command is refused, alone or with others in its fact', async () => {
    const e = engine(), before = e.computeStateRoot(), exported = e.exportState()
    const two = signFact({ v: 1, author: author, authorTime: at++, target: { kind: 'log', logId: LOG_ID }, label: 'public', parts: [
      { kind: 'command', topic: 'account/ada', command: 'add', input: null }, { kind: 'command', topic: 'account/ben', command: 'refuse', input: null }] }, seed)
    expect(await fold(e, fact('account/ada', 'refuse'), two, fact('account/ada', 'pay', 'account/house'))).toEqual(['NO', 'ATOMIC_FACT_ROLLED_BACK', 'NO', 'UNAUTHORIZED_DYNAMIC_TOPIC_BIND:account/house'])
    expect([e.exportState(), e.computeStateRoot(), [...e.topics]]).toEqual([exported, before, ['list']])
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
    const e = engine(), none = { assumes: [{ topic: 'account/ada', lastOpId: null }] }
    const first = fact('account/ada', 'add', null, none), other = fact('totals/x', 'add', null, { assumes: [{ topic: 'totals/x', lastOpId: null }] })
    expect(await fold(e, first, fact('account/ada', 'add', null, none), other)).toEqual(['accepted', 'ASSUMPTION_FAILED:account/ada', 'ASSUMPTION_FAILED:totals/x'])
    expect(await fold(e, fact('account/ada', 'add', null, { assumes: [{ topic: 'account/ada', lastOpId: computeFactId(first) }] }))).toEqual(['accepted'])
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
