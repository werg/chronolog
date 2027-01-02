import { PAGE } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, utf8 } from '@chronolog/canonical'
import { SET_REDUCER } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { authorityPrincipals, signsAs } from './authority-asked.js'
import { createAuthorityEntry } from './authority-fold.js'
import { introducing } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { admitAs, agentOf, grant, lend, loan, page, pid, revoke, saying, wordsIn, type Told } from './authority-page.fixture.js'
import { handIn, written } from './entries.fixture.js'
import { LogApplicationSession } from './log-application.js'
import { LogAuthorityView } from './log-authority-view.js'
import { stateRootOf } from './domain-tree.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { DEFAULT_INTERPRETER } from './program-registry.js'
import { admitPrincipal, buildLogGenesis, createLog, createLogIdentity, LogSession, type DomainLogGenesis, type LogPrincipalIdentity, type SetReducerParams } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'

/** Whoever may write may give a new topic a reducer of its own (docs/TOPIC_TREE.md). */
const counter = (by: number) => utf8(`export default {
  reduce(state, tx) { return { ok: true, state: { n: (state?.n ?? 0) + ${by} } }; },
  query(state) { return state; },
};`)

async function device(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = await LogSession.open({ logId: genesis.logId, identity: who, orderingKey: orderingKeyOf(who), host, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  await session.bootFromHost()
  await session.syncWithHost()
  const module = async (by: number) => `cas:sha256-${await cas.put(counter(by), [], 'public')}`
  return {
    session, module,
    bind: async (topic: string, by = 1, more: { readonly config?: unknown } = {}) => session.bindTopic({ topic, module: await module(by), initialState: null, ...more }),
    set: async (topic: string, by?: number, more: Omit<SetReducerParams, 'topic'> = {}) => {
      const { provisionalOutcome: o } = await session.setReducer({ topic, ...(by === undefined ? {} : { module: await module(by) }), ...more })
      return o?.status === 'rejected' ? o.reason : o?.status
    },
    say: (...assertions: AuthorityAssertion[]) => session.submitAuthority(assertions),
    count: async (topic: string) => (await session.authorCommand({ topic, command: 'add', input: {} })).provisionalOutcome?.status,
    n: (topic: string) => (session.getEngine().getTopicState(topic) as { readonly n: number } | null)?.n,
  }
}

async function setup() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), [owner, ada, bob, eve] = Array.from({ length: 4 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
  const genesis = await createLog(host, { creator: owner, settings: { money: { readers: 'public' }, 'crew/own': { readers: 'public' } } })
  for (const [who, role] of [[ada, 'writer'], [bob, 'writer'], [eve, 'reader']] as const) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: who.id, role })
  const [o, a, b, e] = [await device(host, genesis, owner), await device(host, genesis, ada), await device(host, genesis, bob), await device(host, genesis, eve)]
  const sync = async () => { for (const d of [o, a, b, e, o, a, b, e]) await d.session.syncWithHost() }
  return { host, genesis, ada, o, a, b, e, sync }
}

describe('a writer gives a new topic a reducer of its own', () => {
  it('which every device runs, and which its introducer changes and nobody else does but who has `bind`', async () => {
    const { host, genesis, ada, o, a, b, sync } = await setup()
    expect(await a.set('duel', 1)).toBe('accepted')
    // At once, before anybody else has heard of it
    expect(await a.count('duel')).toBe('accepted')
    await sync()
    expect(await b.count('duel')).toBe('accepted')
    await sync()
    expect([o, a, b].map(d => d.n('duel'))).toEqual([2, 2, 2])
    expect(await b.set('duel', 100)).toBe('REDUCER_UNAUTHORIZED:duel')
    expect(await a.set('duel', 10)).toBe('accepted')
    expect(await a.count('duel')).toBe('accepted')
    await sync()
    expect([o, a, b].map(d => d.n('duel'))).toEqual([12, 12, 12])
    // An administrator may, and it stays Ada's
    expect(await o.set('duel', 5)).toBe('accepted')
    await sync()
    expect(await a.set('duel', 7)).toBe('accepted')
    await sync()
    const cold = await device(host, genesis, ada), own = a.session.getEngine().ownTopic('duel')
    expect(own).toMatchObject({ revision: 3, sealed: false, with: null })
    expect(cold.session.getEngine().ownTopic('duel')).toEqual(own)
    expect(stateRootOf(cold.session.getEngine())).toBe(stateRootOf(a.session.getEngine()))
    expect(await cold.count('duel')).toBe('accepted')
    expect(cold.n('duel')).toBe(19)
  }, 120_000)

  it('without a word in the log\'s authority, however many there are', async () => {
    const { o, a, b, sync } = await setup(), facts = () => o.session.authority!.latest().registers, before = [facts().bindingsOf(['duel/0', 'duel/1']).length, o.session.bindings().length]
    await Promise.all([a, b].map(async (d, i) => { for (let k = 0; k < 5; k++) expect(await d.set(`duel${i}/${k}`, 1)).toBe('accepted') }))
    await sync()
    for (const d of [o, a, b]) expect(d.session.getEngine().ownTopics().size).toBe(10)
    expect([facts().bindingsOf(['duel/0', 'duel/1']).length, o.session.bindings().length]).toEqual(before)
  }, 120_000)

  it('and the first command with it in one write, or neither', async () => {
    const { a } = await setup(), program = { module: await a.module(3), exportName: 'default', imports: {}, builtins: {}, interpreter: DEFAULT_INTERPRETER }
    const both = await a.session.authorCommand({ topic: 'duel', command: SET_REDUCER, input: { program, state: { n: 4 } }, more: [{ topic: 'duel', command: 'add', input: {} }] })
    expect([both.provisionalOutcomes.map(x => x.status), a.n('duel')]).toEqual([['accepted', 'accepted'], 7])
    const neither = await a.session.authorCommand({ topic: 'other', command: SET_REDUCER, input: { program }, more: [{ topic: 'lobby', command: 'add', input: {} }] })
    expect(neither.provisionalOutcomes.at(-1)?.status).not.toBe('accepted')
    expect(a.session.getEngine().hasTopic('other')).toBe(false)
    expect(a.session.getEngine().ownTopic('other')).toBeUndefined()
  }, 120_000)

  it('through an application too, at a name that nothing knows yet; a name that is only misspelt stays unknown', async () => {
    const { host, genesis, ada } = await setup(), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const app = await LogApplicationSession.open({ genesis, identity: ada, orderingKey: orderingKeyOf(ada), host, cas, store: new MemoryBytesStore() })
    await app.sync()
    const module = `cas:sha256-${await cas.put(counter(2), [], 'public')}`
    const made = await app.setReducer({ topic: 'arena/one', module, then: [{ topic: 'arena/one', command: 'add', input: {} }] })
    const done = await made.materialized()
    expect(done.outcome).toBe('accepted')
    expect(await app.query('arena/one', null)).toEqual({ n: 2 })
    expect((await (await app.submit({ updates: [{ topic: 'arena/one', command: 'add', input: {} }] })).materialized()).outcome).toBe('accepted')
    await expect(app.submit({ updates: [{ topic: 'arena/two', command: 'add', input: {} }] })).rejects.toThrow('UNKNOWN_TOPIC:arena/two')
    await app.close()
  }, 120_000)

  it('and seals it for everybody, the owner of the log too', async () => {
    const { o, a, b, sync } = await setup()
    await a.set('escrow', 1)
    await sync()
    expect(await b.set('escrow', undefined, { sealed: true })).toBe('REDUCER_UNAUTHORIZED:escrow')
    expect(await a.set('escrow', undefined, { sealed: true })).toBe('accepted')
    await sync()
    for (const d of [a, o]) expect(await d.set('escrow', 2)).toBe('REDUCER_SEALED:escrow')
    expect(await b.count('escrow')).toBe('accepted')
  }, 120_000)

  it('and hands it on: then it is theirs, and no longer its introducer\'s', async () => {
    const { a, b, sync } = await setup()
    await a.set('duel', 1)
    expect(await a.set('duel', undefined, { owner: `pid:${b.session.identity.id}` })).toBe('accepted')
    await sync()
    expect(await a.set('duel', 2)).toBe('REDUCER_UNAUTHORIZED:duel')
    expect(await b.set('duel', 3)).toBe('accepted')
  }, 120_000)

  it('one for each topic: of two at once the branch\'s order picks one, on every device', async () => {
    const { o, a, b, sync } = await setup()
    expect([await a.set('duel', 1), await b.set('duel', 2)]).toEqual(['accepted', 'accepted'])
    await sync()
    const owners = [o, a, b].map(d => d.session.getEngine().ownTopic('duel')?.programHash)
    expect(new Set(owners).size).toBe(1)
    expect(new Set([o, a, b].map(d => stateRootOf(d.session.getEngine()))).size).toBe(1)
    expect((await Promise.all([a.set('duel', 1), b.set('duel', 2)])).filter(x => x === 'accepted')).toHaveLength(1)
  }, 120_000)

  it('of two changes at once the second is refused, not silently on top', async () => {
    const { o, a, sync } = await setup()
    await a.set('duel', 1)
    await sync()
    expect([await a.set('duel', 2), await o.set('duel', 3)]).toEqual(['accepted', 'accepted'])
    await sync()
    expect(a.session.getEngine().ownTopic('duel')).toMatchObject({ revision: 1 })
    expect(stateRootOf(o.session.getEngine())).toBe(stateRootOf(a.session.getEngine()))
  }, 120_000)

  it('a reader brings none', async () => {
    const { a, e, sync } = await setup()
    await a.set('duel', 1)
    await sync()
    const program = { module: await a.module(1), exportName: 'default', imports: {}, builtins: {}, interpreter: DEFAULT_INTERPRETER }
    expect((await e.session.authorCommand({ topic: 'mine', command: SET_REDUCER, input: { program } })).provisionalOutcome).toMatchObject({ status: 'rejected', reason: 'AUTHORITY_ASK:write@topic:mine', lacks: { word: 'write', at: 'topic:mine' } })
  }, 120_000)

  it('no name that is the log\'s, or by which another topic knows whose commands it takes', async () => {
    const { o, a, sync } = await setup()
    await o.bind('lobby')
    await o.bind('drive', 1, { config: { takesFrom: ['os/*', 'mail'], takesOutboxFrom: ['self:money/*', '//post'] } })
    await o.bind('account/*', 1, { config: { instanceCommands: ['open'] } })
    await o.bind('jobs/*', 1, { config: { introduce: true } })
    await sync()
    // Bound, or named by the settings that the log started with
    for (const topic of ['lobby', 'drive', 'money']) expect(await a.set(topic, 1)).toBe(`REDUCER_IS_THE_LOGS:${topic}`)
    for (const topic of ['mail', 'post', 'account/1']) expect([topic, await a.set(topic, 1)]).toEqual([topic, `REDUCER_UNAUTHORIZED:${topic}`])
    expect(await a.set('account/*', 1)).toBe('REDUCER_MALFORMED:account/*')
    expect(await a.set('money/coins', 1)).toBe('REDUCER_UNAUTHORIZED:money/coins')
    // A family whose binding leaves its names free
    expect(await a.set('jobs/1', 1)).toBe('accepted')
    expect(await a.set('osprey', 1)).toBe('accepted')
  }, 120_000)

  it('no name twice: each is in the one domain that its name says, whatever a device writes', async () => {
    const { host, genesis, ada, o, a, b, sync } = await setup(), program = { module: await a.module(1), exportName: 'default', imports: {}, builtins: {}, interpreter: DEFAULT_INTERPRETER }
    await o.bind('crew/*/*', 1, { config: { instanceCommands: ['open'] } })
    expect([await a.set('money/till', 1), await a.set('duel', 1)]).toEqual(['accepted', 'accepted'])
    await sync()
    // A device of our own making says it beside: the same names in the other domain, by introducing them and by a family that is bound there
    const beside = async (domain: string, topic: string, command: string, input: object) => {
      const entry = written(ada, { logId: genesis.logId, domain, at: a.session.nowMs(), commands: [{ topic, command, input }] })
      expect(await handIn(host, genesis.logId, { domain, ...entry })).toMatchObject({ ok: true })
      await sync()
      const [mine, other] = [o, b].map(d => d.session.getEngine(domain).getOutcome(entry.said.id, 0))
      expect(other).toEqual(mine)
      return mine?.reason ?? mine?.status
    }
    expect(await beside('/', 'money/till', SET_REDUCER, { program })).toBe('TOPIC_IN_DOMAIN:money/till:money')
    expect(await beside('money', 'duel', SET_REDUCER, { program })).toBe('TOPIC_IN_DOMAIN:duel:/')
    expect(await beside('/', 'crew/own/x', 'open', {})).toBe('TOPIC_IN_DOMAIN:crew/own/x:crew/own')
    expect(await beside('/', 'crew/a/x', 'open', {})).toBe('accepted')
    for (const d of [o, a, b]) {
      expect([...d.session.getEngine().ownTopics().keys()]).toEqual(['duel'])
      expect([...d.session.getEngine('money').ownTopics().keys()]).toEqual(['money/till'])
    }
  }, 120_000)

  it('that says it takes commands only of topics which are there, or below it', async () => {
    const { o, a } = await setup()
    expect(await a.set('bank', 1, { config: { takesFrom: ['shop'] } })).toBe('REDUCER_TAKES_UNKNOWN:bank')
    // Who may bind names any, as a binding does
    expect(await o.set('vault', 1, { config: { takesFrom: ['shop'] } })).toBe('accepted')
    expect(await a.set('shop', 1)).toBe('accepted')
    expect(await a.set('bank', 1, { config: { takesFrom: ['shop', 'bank/till'] } })).toBe('accepted')
  }, 120_000)

  it('that runs processes, also where none ran before', async () => {
    const { a, b, sync } = await setup()
    expect(await a.set('job', 1, { config: { derive: { descriptors: [await a.module(9)] } } })).toBe('accepted')
    await sync()
    expect([await a.count('job'), await b.count('job')]).toEqual(['accepted', 'accepted'])
  }, 120_000)

  it('unless the log keeps that to its administrators; what somebody introduced before is then no longer theirs to change', async () => {
    const { o, a, sync } = await setup()
    await a.set('duel', 1)
    await sync()
    expect(await o.say({ relation: 'words', at: '/', name: 'writer', may: ['decide', 'read', 'write'] })).toMatchObject({ ok: true })
    await sync()
    expect(await a.set('other', 1)).toBe('REDUCER_UNAUTHORIZED:other')
    expect(await a.set('duel', 2)).toBe('REDUCER_UNAUTHORIZED:duel')
    expect(await a.count('duel')).toBe('accepted')
    expect(await o.set('other', 1)).toBe('accepted')
  }, 120_000)
})

describe('topics below an introduced one', () => {
  it('are its owner\'s to introduce, or any writer\'s where the owner says so', async () => {
    const { o, a, b, sync } = await setup()
    await a.set('club', 1)
    await sync()
    expect([await b.set('club/room', 1), await b.set('club/a/b', 1)]).toEqual(['REDUCER_UNAUTHORIZED:club/room', 'REDUCER_UNAUTHORIZED:club/a/b'])
    expect(await a.set('club/hall', 1)).toBe('accepted')
    expect(await a.set('club', undefined, { below: 'writers' })).toBe('accepted')
    await sync()
    expect(await b.set('club/room', 2)).toBe('accepted')
    await sync()
    // What is below that one is Bob's again
    expect(await a.set('club/room/desk', 1)).toBe('REDUCER_UNAUTHORIZED:club/room/desk')
    expect(await o.set('club/room/desk', 1)).toBe('accepted')
    await sync()
    expect([o, a, b].map(d => [...d.session.getEngine().ownTopics().keys()].sort())).toEqual(Array.from({ length: 3 }, () => ['club', 'club/hall', 'club/room', 'club/room/desk']))
  }, 120_000)

  it('are not made somebody else\'s by a topic above them: nobody but who has `bind` introduces one over what is there', async () => {
    const { o, a, b, sync } = await setup()
    await b.set('club/room', 1)
    await o.bind('hall/desk')
    await o.bind('guild/*', 1, { config: { instanceCommands: ['add'] } })
    await sync()
    expect([await a.set('club', 1), await a.set('hall', 1), await a.set('guild', 1), await b.set('club', 1)]).toEqual(['club', 'hall', 'guild', 'club'].map(t => `REDUCER_ABOVE_OTHERS:${t}`))
    expect(await a.set('clubs', 1)).toBe('accepted')
    expect(await o.set('club', 1)).toBe('accepted')
    // Both at once: the order decides, and either way the room is Bob's or isn't there
    const both = await Promise.all([a.set('game', 1), b.set('game/one', 1)])
    expect(both).toEqual(['accepted', 'accepted'])
    await sync()
    const there = [o, a, b].map(d => ['game', 'game/one'].filter(t => d.session.getEngine().hasTopic(t)))
    expect(there[0]).toHaveLength(1)
    expect(there).toEqual([there[0], there[0], there[0]])
  }, 120_000)
})

const MODULE = `cas:sha256-${'a'.repeat(64)}`
const bind = (topic: string | readonly string[], config?: unknown): AuthorityAssertion =>
  ({ relation: 'bind', topics: [topic].flat(), module: MODULE, exportName: 'default', imports: {}, builtins: {}, initialState: null, ...(config === undefined ? {} : { config }) })

describe('whose an introduced topic is', () => {
  const start = () => page({ settings: { authority: { order: { verifier: 'none', policy: 'none' } }, '/': { order: { verifier: 'none', policy: 'none' } } } })
  const says = (p: ReturnType<typeof page>, who: LogPrincipalIdentity, account: string | null = null, topic = 'duel') => introducing(p.genesis, p.regs(), who.id, account, topic, '/', p.now())

  it('is the person, whatever device of theirs it was; one that only signed in may change what it introduced itself and nothing else of theirs', () => {
    const p = start(), [laptop, phone] = [createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, admitAs(laptop.publicKeyHex, 'writer', 'ann'))
    p.join(phone, 'ann')
    expect(says(p, laptop)).toEqual({ holds: true, free: true, binds: false, owner: 'acct:ann', trusted: true, key: pid(laptop) })
    expect(says(p, phone)).toMatchObject({ holds: true, owner: 'acct:ann', trusted: false, key: pid(phone) })
    expect(says(p, p.owner)).toMatchObject({ holds: true, binds: true })
    p.ok(p.owner, [bind('lists/*')])
    expect(says(p, laptop, null, 'lists/1')).toMatchObject({ free: false })
  })

  it('is the agent that does it with what it was lent, or its person where the loan is tied, and its key may change only its own', () => {
    const p = start(), [laptop, agent] = [createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, admitAs(laptop.publicKeyHex, 'writer', 'ann'))
    p.ok(laptop, lend(agent, 'ann', ['writer']))
    expect(says(p, agent)).toMatchObject({ holds: true, owner: `acct:${agentOf(agent)}`, trusted: false, key: pid(agent) })
    const tied = createLogIdentity()
    p.ok(laptop, [...lend(tied, 'ann'), loan(`acct:${agentOf(tied)}`, wordsIn('writer'), PAGE, { tied: true })])
    expect(says(p, tied)).toMatchObject({ holds: true, owner: 'acct:ann', trusted: false, key: pid(tied) })
  })

  it('and somebody with no right here introduces nothing', () => {
    const p = start(), reader = createLogIdentity()
    p.ok(p.owner, admitAs(reader.publicKeyHex, 'reader'))
    for (const who of [reader, createLogIdentity()]) expect(says(p, who)).toMatchObject({ holds: false, binds: false })
  })
})

it('who signs is the same as worked out for every fact, with topics introduced between rights that come, go and run out', () => {
  const owner = createLogIdentity(), [ada, ben] = [createLogIdentity(), createLogIdentity()], t = 1_800_000_000_000
  const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: t, powers: [] })
  const facts: readonly (readonly Told[])[] = [
    [bind('a')], admitAs(ada.publicKeyHex, 'reader'), [bind('b')], [grant(pid(ada), 'admin', 'page', t + 65)], [bind('c')], [bind('d')], [bind('e')], [bind('f')],
    admitAs(ben.publicKeyHex, 'admin'), [bind('g')], [revoke(pid(ben), 'admin')], [bind('h')], [bind('i')],
  ]
  const view = new LogAuthorityView(genesis)
  // What takes a role back names the ids of its powers: another view says them, entry by entry
  const names = new LogAuthorityView(genesis)
  view.ingest(facts.map((told, i) => {
    const entry = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: t + 10 * (i + 1), assertions: saying(names.latest().registers, told) }).said
    names.ingest([entry])
    return entry
  }))
  expect(view.latest().registers.bindings.size).toBe(9)
  const policy = { holders: ['anchor'] as const, keys: [], weights: new Map<string, number>(), weight: 1, oneLiarIn: null }
  const segments = view.signerSegments(AUTHORITY_DOMAIN, policy, Number.NEGATIVE_INFINITY)
  const rules = authorityGenesisOf(genesis)
  for (let i = 1; i <= facts.length; i++) {
    const at = t + 10 * i, regs = view.registersAt(at)
    const signs = [...authorityPrincipals(regs)].filter(key => signsAs(rules, regs, key, policy.holders, PAGE, at)).sort()
    expect([i, segments.findLast(s => s.from <= at + 1)!.signers]).toEqual([i, signs])
  }
  expect(segments.map(s => s.signers.length)).toEqual([1, 2, 1, 2, 1])
})
