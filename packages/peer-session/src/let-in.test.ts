/** What people have who come in by themselves, and who is let in on purpose (docs/POWERS.md §3.3). */
import { MemoryBytesStore } from '@chronolog/records'
import type { Power } from '@chronolog/authority'
import { afterEach, describe, expect, it } from 'vitest'
import { agentKeyOf } from './authority-credentials.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogService } from './log-service-runtime.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, type LogPrincipalIdentity } from './log-session.js'

const GROUP = 'd4'.repeat(32), ADMIN = ['admit', 'bind', 'moderate', 'write']
const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

/** Ann's log, public or under a key, and whoever comes. */
async function world({ sealed = false, powers }: { readonly sealed?: boolean; readonly powers?: readonly Power[] } = {}) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity(), key = generateEpochKey()
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'ann', finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 200, intervalMs: 0 }), trustedIssuers: [host.identity.publicKeyHex],
    ...(powers === undefined ? {} : { powers }), ...(sealed ? { settings: { '/': { readers: { group: GROUP } } }, initialGroups: [groupEpoch(GROUP, key)] } : {}),
  })
  const device = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    if (sealed && identity === owner) app.session.setGroupKey(GROUP, key)
    await app.sync()
    return app
  }
  /** Somebody with nothing but a sign-in of the service that the log trusts. */
  const signsIn = async (accountId: string, identity = createLogIdentity()) => {
    const app = await device(identity)
    await app.join({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now() }) }).catch(() => undefined)
    return { app, reads: () => host.canReadLog(genesis.logId, identity.id) }
  }
  const ann = await device(owner)
  return { host, genesis, ann, device, signsIn }
}
const has = (app: LogApplicationSession, who: string, words: readonly string[] = ADMIN): readonly string[] => words.filter(word => app.can(word, { who }))

describe('a sign-in alone', () => {
  it('lets nobody into a private page, unless the page says so', async () => {
    const shut = await (await world({ sealed: true })).signsIn('stranger')
    expect([await shut.reads(), shut.app.isMember(), shut.app.can('read')]).toEqual([false, false, false])
    const said = await (await world({ sealed: true, powers: [{ who: 'grp:accounts', may: ['role:reader'], at: '/' }] })).signsIn('stranger')
    expect([await said.reads(), said.app.can('read'), said.app.can('write')]).toEqual([true, true, false])
  }, 60_000)

  it('makes a writer of a public page, and no admin', async () => {
    const { app } = await (await world()).signsIn('guest')
    expect(has(app, app.id)).toEqual(['write'])
  }, 60_000)
})

describe('whoever is let in on purpose', () => {
  it('is an admin: a key, an account, and whoever takes an invitation or is answered', async () => {
    const { ann, device, signsIn } = await world({ sealed: true }), [key, phone, guest] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    await ann.admit({ key: key.id })
    await ann.admit({ key: phone.id, as: { account: 'ben' } })
    const { token } = await ann.createInvite()
    const g = await device(guest)
    await g.join({ inviteToken: token })
    await ann.sync()
    for (const who of [key.id, 'acct:ben', guest.id]) expect([who, has(ann, who), ann.can('govern', { who })]).toEqual([who, ADMIN, false])
    // Another device of Ben's is Ben, and is given nothing of its own
    const powers = ann.powers().length
    await ann.admit({ key: createLogIdentity().id, as: { account: 'ben' } })
    expect(ann.powers().length).toBe(powers)
    await ann.approveNewcomers('every')
    const { app } = await signsIn('cem')
    await ann.sync()
    await ann.answerJoin(app.id, true)
    expect(has(ann, 'acct:cem')).toEqual(ADMIN)
  }, 60_000)

  it('has less where that is said, and never more than whoever lets them in can give', async () => {
    const { ann, device } = await world({ powers: [] }), [reader, nobody, lead, next] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    await ann.admit({ key: reader.id, gives: [{ may: ['role:reader'] }] })
    await ann.admit({ key: nobody.id, gives: [] })
    await ann.admit({ key: lead.id, gives: [{ may: ['admit', 'read', 'write'] }] })
    expect([[reader, ['read', ...ADMIN]], [nobody, ['read', ...ADMIN]]].map(([key, words]) => has(ann, (key as LogPrincipalIdentity).id, words as string[]))).toEqual([['read'], []])
    await (await device(lead)).admit({ key: next.id })
    await ann.sync()
    expect(has(ann, next.id)).toEqual(['admit', 'write'])
  }, 60_000)
})

describe('a new agent', () => {
  it('may all that its person may, and lets others in by it, unless it was lent less', async () => {
    const { genesis, ann, device } = await world(), [key, other, friend] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const { loans } = await ann.agent({ id: 'agent:helper', key: agentKeyOf(key, genesis.logId, 'agent:helper', 'ann') })
    await ann.agent({ id: 'agent:idle', key: agentKeyOf(other, genesis.logId, 'agent:idle', 'ann'), lends: [] })
    expect([loans.length, ann.can('govern', { who: 'agent:helper' }), ann.can('bind', { who: 'agent:idle' })]).toEqual([1, true, false])
    const helper = await device(key)
    await helper.admit({ key: friend.id })
    await ann.sync()
    expect(has(ann, friend.id)).toEqual(ADMIN)
    // What it did stays when its loan ends
    await ann.end(loans[0]!)
    expect([ann.can('bind', { who: 'agent:helper' }), has(ann, friend.id)]).toEqual([false, ADMIN])
  }, 60_000)
})
