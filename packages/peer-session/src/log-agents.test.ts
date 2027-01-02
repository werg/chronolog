/** Agents that a person answers for, on a page whose content is encrypted. */
import { epochNo, newestNo } from './log-testing.js'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { agentKeyOf } from './authority-credentials.js'
import { wordsIn } from './authority-page.fixture.js'
import type { AgentSignIn } from './authority-statements.js'
import { standingOf } from './authority-standing.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

const TEAM = 'ab'.repeat(32), ANN = 'acct:ann', BEN = 'acct:ben'
const NOTES = `export default {
  reduce(state, tx) { return { ok: true, state: [...state, tx.payload.arguments ?? tx.payload] } },
  query(state) { return state },
}`
const codeOf = (p: Promise<unknown>): Promise<string> => p.then(() => 'done', (e: { code?: string; message: string }) => e.code ?? e.message)

async function page(held: ReadonlySet<string> = new Set()) {
  const service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore(), suspendedAccount: (_, account) => held.has(account) }), [owner, key] = [createLogIdentity(), generateEpochKey()]
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 2_500, intervalMs: 0 }), creator: owner, creatorAccountId: 'acct:owner', trustedIssuers: [service.publicKeyHex],
    powers: [{ who: `acct:${ANN}`, may: ['role:writer'], at: '/' }, { who: `acct:${BEN}`, may: ['role:writer'], at: '/' }],
    settings: { '/': { readers: { group: TEAM } } }, initialGroups: [groupEpoch(TEAM, key)],
  })
  const all: LogApplicationSession[] = []
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    all.push(app)
    if (identity === owner) app.session.setGroupKey(TEAM, key)
    await app.sync()
    return app
  }
  const attest = (identity: LogPrincipalIdentity, accountId: string, agent?: AgentSignIn) =>
    host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now(), ...(agent !== undefined ? { agent } : {}) })
  const signIn = async (accountId: string, makes?: AgentSignIn & { readonly id: string }, identity = createLogIdentity()) => {
    const app = await open(identity), { id, ...signIn } = makes ?? { id: undefined, lends: [] }
    await app.join({ accountId, attestation: attest(identity, accountId, id === undefined ? undefined : signIn), ...(id === undefined ? {} : { agent: { id } }) })
    return app
  }
  const boss = await open(owner)
  const module = 'cas:sha256-' + await boss.cas.put(utf8(NOTES), [], 'public')
  for (const topic of ['notes', 'plans']) { const bound = await boss.session.bindTopic({ topic, module, initialState: [] }); if (!bound.ok) throw new Error(bound.code) }
  await boss.sync()
  const sync = async (...apps: LogApplicationSession[]) => { for (let i = 0; i < 2; i++) for (const app of apps) await app.sync() }
  return { host, genesis, boss, open, signIn, sync, close: async () => { for (const app of all) await app.close() } }
}
const write = (app: LogApplicationSession, topic: string, say: string) => app.write(topic, 'say', { say })
const epochOf = (app: LogApplicationSession) => app.session.authority!.latest().registers.groups.get(TEAM)!.currentEpoch

describe('an agent', () => {
  const ID = 'agent:choir', WHO = `acct:${ID}`
  it('is made and ended by its person alone, reads what it is lent to read, and writes nowhere else', async () => {
    const p = await page(), ann = await p.signIn(ANN), agent = createLogIdentity()
    await p.sync(p.boss, ann)
    await write(ann, 'notes', 'before')
    const { loans } = await ann.agent({ id: ID, page: 'choir.example', key: agentKeyOf(agent, p.genesis.logId, ID, ANN), lends: [{ may: ['read'] }, { may: [...wordsIn('writer')], at: 'notes' }] })
    const app = await p.open(agent)
    await p.sync(ann, app)
    expect([app.isMember(), app.can('write'), app.can('admit'), app.holdsGroup(TEAM)]).toEqual([true, false, false, true])
    expect(ann.members().find(m => m.principalHex === agent.id)).toMatchObject({ accountId: ID, worksFor: { person: ANN, page: 'choir.example' } })
    expect(ann.agents()).toMatchObject([{ id: ID, person: ANN, key: agent.id, page: 'choir.example' }])
    expect(ann.powers({ who: WHO }).map(({ id, from }) => [id, from])).toEqual(loans.map(id => [id, 'me']))
    expect(standingOf(p.genesis, ann.session.authority!.latest().registers, agent.id, Date.now())).toMatchObject({ reads: true, accountId: ID, worksFor: { person: ANN, page: 'choir.example' } })
    await write(app, 'notes', 'from the agent')
    await write(app, 'plans', 'no')
    await p.sync(app, ann)
    expect(await ann.query('plans', null)).toEqual([])
    expect(await ann.query('notes', null)).toEqual([{ say: 'before' }, { say: 'from the agent' }])
    // To give it something is for whoever gives anybody something, and Ann lends it more by herself
    expect(await codeOf(ann.give({ who: WHO, may: ['role:writer'], at: '/' }))).not.toBe('done')
    const { id } = await ann.lend({ to: WHO, may: [...wordsIn('writer')] })
    await p.sync(ann, app)
    expect(app.can('write')).toBe(true)
    await ann.end(id)
    await p.sync(ann, app)
    expect(app.can('write')).toBe(false)
    // Without a key it rests, and has none of what comes after
    await ann.rekey(ID, null)
    expect([ann.members().some(m => m.principalHex === agent.id), ann.agents()[0]]).toMatchObject([false, { person: ANN, key: null }])
    expect(await codeOf(app.setDisplayName('still here'))).not.toBe('done')
    // Whoever may start an epoch does it next
    await p.sync(p.boss, ann)
    await p.sync(p.boss, ann)
    await write(ann, 'notes', 'unseen')
    expect([epochOf(ann), app.session.getGroupKey(TEAM, epochOf(ann))]).toEqual([epochNo(ann.session, TEAM, 2), null])
    await p.close()
  }, 120_000)

  it('comes in by its person\'s sign-in with every other device off, and reads what is encrypted once somebody hands it the key', async () => {
    const p = await page()
    const app = await p.signIn(ANN, { id: ID, lends: [{ who: '@guest', may: ['read'], at: '/', from: 'me' }], page: 'choir.example' })
    expect([app.isMember(), app.can('read'), app.can('write'), app.holdsGroup(TEAM)]).toEqual([true, true, false, true])
    // (the seat is the agent's, and its person, who was never here, has none)
    expect([app.session.getGroupKey(TEAM, epochNo(app.session, TEAM, 1)), [WHO, `acct:${ANN}`].map(who => (app.session.authority!.latest().registers.seats.get(who)?.since ?? 0) > 0)]).toEqual([null, [true, false]])
    await p.sync(p.boss, app)
    expect(app.session.getGroupKey(TEAM, epochNo(app.session, TEAM, 1))).not.toBe(null)
    await p.close()
  }, 120_000)

  it('makes a device by a loan, which connects, reads and writes as far as that goes', async () => {
    const p = await page(), ann = await p.signIn(ANN), [agent, tool] = [createLogIdentity(), createLogIdentity()]
    await p.boss.sync()
    await p.sync(p.boss, ann)
    // (Ann's phone came by a sign-in, and `device` is for one that somebody confirmed)
    const phone = ann.members().find(m => m.accountId === ANN)!.principalHex
    await p.boss.admit({ key: phone, as: { account: ANN }, gives: [] })
    await p.sync(ann)
    await ann.agent({ id: ID, key: agentKeyOf(agent, p.genesis.logId, ID, ANN), lends: [{ may: ['device', ...wordsIn('writer')].sort(), at: 'notes' }, { may: ['device', 'read'] }] })
    const app = await p.open(agent)
    await p.sync(ann, app)
    await app.admit({ key: tool.id, as: { device: true }, gives: [] })
    const its = await p.open(tool)
    await p.sync(p.boss, app, its)
    expect([its.isMember(), its.can('read'), its.can('write')]).toEqual([true, true, false])
    expect(await p.host.canReadLog(p.genesis.logId, tool.id)).toBe(true)
    await app.removeDevice(tool.id)
    await p.sync(p.boss, app)
    expect(await p.host.canReadLog(p.genesis.logId, tool.id)).toBe(false)
    await p.close()
  }, 120_000)

  it('rests when its person goes, and while the service holds their account back', async () => {
    const held = new Set<string>(), p = await page(held), ann = await p.signIn(ANN), agent = createLogIdentity()
    await p.sync(p.boss, ann)
    await ann.agent({ id: ID, key: agentKeyOf(agent, p.genesis.logId, ID, ANN), lends: [{ may: [...wordsIn('writer')] }] })
    const app = await p.open(agent)
    await p.sync(ann, app)
    held.add(ANN)
    const reads = () => p.host.canReadLog(p.genesis.logId, agent.id)
    expect(await reads()).toBe(false)
    held.clear()
    expect(await reads()).toBe(true)
    await p.boss.sync()
    await p.boss.removePerson(ANN)
    expect([p.boss.members().some(m => m.principalHex === agent.id), newestNo(p.boss.session, TEAM), p.boss.agents()[0]]).toMatchObject([false, 2, { person: null, key: null }])
    await p.close()
  }, 120_000)

  it('goes from one person to the next, each with a key of their own, and rests where nobody answers for it', async () => {
    const TIDY = 'agent:tidy', p = await page(), ann = await p.signIn(ANN), ben = await p.signIn(BEN), [one, two] = [createLogIdentity(), createLogIdentity()]
    await p.boss.sync()
    await p.boss.agent({ id: TIDY, person: ANN })
    await p.boss.give({ who: `acct:${TIDY}`, may: ['role:writer'], at: '/' })
    await p.sync(ann, ben)
    await ann.rekey(TIDY, agentKeyOf(one, p.genesis.logId, TIDY, ANN))
    const first = await p.open(one)
    await p.sync(p.boss, first)
    expect([first.can('write'), first.agents()]).toMatchObject([true, [{ id: TIDY, person: ANN, key: one.id }]])
    await write(first, 'notes', 'one')
    // Ben is asked. Until he says yes the first key works on, so it changes hands without a rest
    await p.sync(first, p.boss)
    await p.boss.agent({ id: TIDY, person: BEN })
    await p.sync(first, ben)
    expect([first.can('write'), p.boss.agents()[0]]).toMatchObject([true, { person: ANN, offer: { person: BEN } }])
    await ben.rekey(TIDY, agentKeyOf(two, p.genesis.logId, TIDY, BEN))
    const second = await p.open(two)
    await p.sync(p.boss, second, first)
    expect([first.can('write'), second.can('write'), p.boss.agents()[0]]).toMatchObject([false, true, { id: TIDY, person: BEN, key: two.id }])
    expect(first.session.getGroupKey(TEAM, epochOf(p.boss))).toBe(null)
    await write(second, 'notes', 'two')
    await p.sync(second, p.boss)
    await p.boss.agent({ id: TIDY, person: null })
    expect(p.boss.agents()).toMatchObject([{ id: TIDY, person: null, key: null }])
    await p.sync(p.boss)
    expect(await p.boss.query('notes', null)).toEqual([{ say: 'one' }, { say: 'two' }])
    await p.close()
  }, 120_000)
})
