/** Keys and jobs that work for a person, on a page whose content is encrypted. */
import { epochNo, newestNo } from './log-testing.js'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { offerForJob } from './authority-credentials.js'
import type { KeyLimit } from './authority-statements.js'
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
    grants: [{ subject: `acct:${ANN}`, role: 'writer', target: 'page' }, { subject: `acct:${BEN}`, role: 'writer', target: 'page' }],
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
  const attest = (identity: LogPrincipalIdentity, accountId: string, limit?: KeyLimit) =>
    host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now(), ...(limit !== undefined ? { limit } : {}) })
  const signIn = async (accountId: string, limit?: KeyLimit, identity = createLogIdentity()) => {
    const app = await open(identity)
    await app.join({ accountId, attestation: attest(identity, accountId, limit) })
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

describe('a key that works for a person', () => {
  it('is let in and taken back by them alone, reads what it was given to read, and writes nowhere else', async () => {
    const p = await page(), ann = await p.signIn(ANN), agent = createLogIdentity()
    await p.sync(p.boss, ann)
    await write(ann, 'notes', 'before')
    await ann.admitLimited({ principalHex: agent.id, grants: [{ role: 'reader' }, { role: 'writer', target: 'topic:notes' }], page: 'choir.example' })
    const app = await p.open(agent)
    await p.sync(ann, app)
    expect([app.isMember(), app.can('write'), app.can('admit'), app.holdsGroup(TEAM)]).toEqual([true, false, false, true])
    expect(ann.members().find(m => m.principalHex === agent.id)).toMatchObject({ worksFor: { person: ANN, page: 'choir.example' }, role: 'reader' })
    expect(ann.members().find(m => m.principalHex === agent.id)!.accountId).toBeUndefined()
    expect(standingOf(p.genesis, ann.session.authority!.latest().registers, agent.id, Date.now())).toMatchObject({ reads: true, accountId: null, worksFor: { person: ANN, page: 'choir.example' } })
    await write(app, 'notes', 'from the agent')
    await write(app, 'plans', 'no')
    await p.sync(app, ann)
    expect(await ann.query('plans', null)).toEqual([])
    expect(await ann.query('notes', null)).toEqual([{ say: 'before' }, { say: 'from the agent' }])
    // More is not possible, taking it back is
    expect(await codeOf(ann.grant({ subject: `pid:${agent.id}`, role: 'writer' }))).toBe('AUTHORITY_WORKS_FOR')
    await ann.removeDevice(agent.id)
    expect(ann.members().some(m => m.principalHex === agent.id)).toBe(false)
    expect(await codeOf(app.setDisplayName('still here'))).not.toBe('done')
    // Whoever may start an epoch does it next, and the agent has no key of that
    await p.sync(p.boss, ann)
    await p.sync(p.boss, ann)
    await write(ann, 'notes', 'unseen')
    expect([epochOf(ann), app.session.getGroupKey(TEAM, epochOf(ann))]).toEqual([epochNo(ann.session, TEAM, 2), null])
    await p.close()
  }, 120_000)

  it('comes in by its person\'s sign-in with every other device off, and reads what is encrypted once somebody hands it the key', async () => {
    const p = await page()
    const app = await p.signIn(ANN, { grants: [{ role: 'reader', target: 'page' }], page: 'choir.example' })
    expect([app.isMember(), app.can('read'), app.can('write'), app.holdsGroup(TEAM)]).toEqual([true, true, false, true])
    expect([app.session.getGroupKey(TEAM, epochNo(app.session, TEAM, 1)), app.session.authority!.latest().registers.seats.has(`acct:${ANN}`)]).toEqual([null, false])
    await p.sync(p.boss, app)
    expect(app.session.getGroupKey(TEAM, epochNo(app.session, TEAM, 1))).not.toBe(null)
    await p.close()
  }, 120_000)

  it('goes with its person, and rests while the service holds their account back', async () => {
    const held = new Set<string>(), p = await page(held), ann = await p.signIn(ANN), agent = createLogIdentity()
    await p.sync(p.boss, ann)
    await ann.admitLimited({ principalHex: agent.id, grants: [{ role: 'writer' }] })
    const app = await p.open(agent)
    await p.sync(ann, app)
    held.add(ANN)
    const reads = () => p.host.canReadLog(p.genesis.logId, agent.id)
    expect(await reads()).toBe(false)
    held.clear()
    expect(await reads()).toBe(true)
    await p.boss.sync()
    await p.boss.removePerson(ANN)
    expect([p.boss.members().some(m => m.principalHex === agent.id), newestNo(p.boss.session, TEAM)]).toEqual([false, 2])
    await p.close()
  }, 120_000)
})

describe('a job', () => {
  it('goes from one person to the next, each with a key of their own, and rests in between', async () => {
    const p = await page(), ann = await p.signIn(ANN), ben = await p.signIn(BEN), [one, two] = [createLogIdentity(), createLogIdentity()]
    await p.boss.sync()
    await p.boss.setResponsible('job-tidy', ANN)
    await p.boss.grant({ subject: 'acct:job-tidy', role: 'writer', target: 'page' })
    await p.sync(ann, ben)
    await ann.acceptJob('job-tidy', offerForJob(one, p.genesis.logId, 'job-tidy', ANN))
    const first = await p.open(one)
    await p.sync(p.boss, first)
    expect([first.can('write'), first.jobs()]).toEqual([true, [{ job: 'job-tidy', person: ANN, principalHex: one.id, waiting: [] }]])
    await write(first, 'notes', 'one')
    // Ben says yes before he has it: it changes hands without a rest
    await ben.acceptJob('job-tidy', offerForJob(two, p.genesis.logId, 'job-tidy', BEN))
    await p.boss.sync()
    expect(p.boss.jobs()[0]).toMatchObject({ person: ANN, waiting: [{ person: BEN, principalHex: two.id }] })
    await p.boss.setResponsible('job-tidy', BEN)
    const second = await p.open(two)
    await p.sync(p.boss, second, first)
    expect([first.can('write'), second.can('write'), p.boss.jobs()]).toEqual([false, true, [{ job: 'job-tidy', person: BEN, principalHex: two.id, waiting: [] }]])
    expect(first.session.getGroupKey(TEAM, epochOf(p.boss))).toBe(null)
    await write(second, 'notes', 'two')
    await p.boss.setResponsible('job-tidy', null)
    expect(p.boss.jobs()).toEqual([{ job: 'job-tidy', person: null, principalHex: null, waiting: [] }])
    await p.sync(p.boss)
    expect(await p.boss.query('notes', null)).toEqual([{ say: 'one' }, { say: 'two' }])
    await p.close()
  }, 120_000)
})
