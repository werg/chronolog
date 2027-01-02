/** People named in the call itself (docs/POWERS.md §2.5), and that whoever asks about somebody gets one answer everywhere. */
import { ACCOUNTS, type Enough, type Place } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { InlineGroups } from './inline-groups.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { LogService } from './log-service-runtime.js'
import { agree, ruleStatements } from './log-session-rules.js'
import { createLog, createLogIdentity } from './log-session.js'

const ANN = 'acct:ann', BEN = 'acct:ben', CEM = 'acct:cem'
const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

/** Ann, who owns the log, and Ben and Cem, who read it. */
async function world() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), key = createLogIdentity()
  const genesis = await createLog(host, { creator: key, creatorAccountId: 'ann', finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 200, intervalMs: 0 }), trustedIssuers: [host.identity.publicKeyHex], powers: [] })
  const device = async (identity = createLogIdentity()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    await app.sync()
    return app
  }
  const ann = await device(key), reader = async (account: string) => {
    const identity = createLogIdentity()
    await ann.admit({ key: identity.id, gives: [{ may: ['role:reader'] }], as: { account } })
    return device(identity)
  }
  const ben = await reader('ben'), cem = await reader('cem')
  const sync = async () => { for (let i = 0; i < 2; i++) for (const app of open) await app.sync() }
  await sync()
  return { host, genesis, ann, ben, cem, device, sync }
}
const membersOf = (app: LogApplicationSession, group: string): readonly string[] => app.groupMembers().filter(m => m.group === group).map(m => m.member).sort()
const enoughOf = (app: LogApplicationSession, at: Place): Enough => { const way = app.rules(at)[0]!.ways[0]!; if (typeof way !== 'object') throw new Error('no agree'); return way.agree }

describe('people named in the call', () => {
  it('are a group that the same entry makes, once for the same people, and the rule holds its name', async () => {
    const { ann } = await world()
    const { groups: [first, ...more], warnings, proposal } = await ann.rule({ at: 'games', may: ['bind'], ways: [agree({ of: [BEN, ANN], need: 2, waitMs: 60_000, stop: [CEM] })] })
    expect([proposal, warnings, more]).toEqual([null, [], []])
    expect(enoughOf(ann, 'games')).toMatchObject({ of: first, stop: CEM })
    expect(first).toMatch(/^grp:deciders-[0-9a-f]{16}@games$/u)
    expect(membersOf(ann, first!)).toEqual([ANN, BEN])
    // The same people in any order
    const before = ann.groupMembers().length
    expect((await ann.rule({ at: 'games', may: ['moderate'], ways: [agree({ of: [ANN, BEN], need: 2 })] })).groups).toEqual([first])
    expect(ann.groupMembers().length).toBe(before)
    // Once somebody else is in it, it is no longer the group of these two
    const gift = await ann.give({ who: [ANN, BEN], may: ['write'], at: '/' })
    await ann.addGroupMember(gift.who, CEM)
    const next = await ann.give({ who: [ANN, BEN], may: ['write'], at: '/' })
    expect([membersOf(ann, gift.who), membersOf(ann, next.who), next.who === gift.who]).toEqual([[ANN, BEN, CEM], [ANN, BEN], false])
  }, 60_000)

  it('change only as the rule itself asks', async () => {
    const { ann, ben, sync } = await world()
    const { groups: [board] } = await ann.rule({ at: '/', may: ['govern'], ways: [agree({ of: [ANN, BEN], need: 2 })] })
    await sync()
    await expect(ann.addGroupMember(board!, CEM)).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    // (one alone could never agree, so that isn't even asked)
    await expect(ann.removeGroupMember(board!, BEN)).rejects.toMatchObject({ code: 'AUTHORITY_TOO_FEW_DECIDE' })
    await expect(ann.fillGroup(board!, { signIn: true })).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    const asked = await ann.decided(() => ann.addGroupMember(board!, CEM))
    await sync()
    expect(await ben.voice(asked!.proposalId, 'yes')).toMatchObject({ applied: true })
    await sync()
    expect(membersOf(ann, board!)).toEqual([ANN, BEN, CEM])
  }, 60_000)

  it('come along where a topic begins, where laws are checked, and before there is a log', async () => {
    const { ann } = await world()
    await ann.begin('hall', { readers: 'public', rules: [{ may: ['bind'], ways: [agree({ of: [ANN, BEN], need: 2 })] }] })
    expect(membersOf(ann, enoughOf(ann, 'hall').of)).toEqual([ANN, BEN])
    expect((await ann.setLawPolicy({ liars: 0, checkers: [BEN, CEM] }, { at: 'hall' })).ok).toBe(true)
    const { checkers } = ann.session.authority!.latest().registers.lawPolicy.get('hall')!
    expect([checkers.startsWith('grp:checkers-'), membersOf(ann, checkers)]).toEqual([true, [BEN, CEM]])
    expect(ruleStatements({ at: '/', may: ['govern'], ways: [agree({ of: [ANN, BEN], need: 2, fallback: [ANN, CEM] })] }).map(({ relation }) => relation)).toEqual(['group_member', 'group_member', 'group_member', 'group_member', 'rule'])
    expect(() => new InlineGroups().name(['@anyone', ANN], '/', 'people')).toThrow('GROUP_INVALID')
  }, 60_000)

  it('are given and lent something in one call, by name or by what fills a group', async () => {
    const { host, genesis, ann, ben, cem, device, sync } = await world()
    const gift = await ann.give({ who: [BEN, CEM], may: ['write'], at: 'games' })
    expect([ann.powers({ who: gift.who }).map(({ id }) => id), membersOf(ann, gift.who)]).toEqual([[gift.id], [BEN, CEM]])
    expect((await ann.give({ who: [CEM, BEN], may: ['moderate'], at: 'games' })).who).toBe(gift.who)
    const loan = await ann.lend({ to: [BEN, CEM], may: ['bind'], at: 'games' })
    expect(loan.who).toBe(gift.who)
    await sync()
    expect([ben, cem].map(app => [app.can('write', { at: 'games' }), app.can('bind', { at: 'games' }), app.can('bind')])).toEqual([[true, true, false], [true, true, false]])
    // Whoever signs in from there
    const acme = await ann.give({ who: { signIn: true, org: 'github-org:acme' }, may: ['role:writer'], at: '/' })
    expect(ann.groups().get(acme.who)).toEqual({ signIn: true, org: 'github-org:acme' })
    expect((await ann.give({ who: { signIn: true, org: 'github-org:acme' }, may: ['moderate'], at: '/' })).who).toBe(acme.who)
    expect((await ann.give({ who: { signIn: true }, may: ['role:reader'], at: '/' })).who).toBe(ACCOUNTS)
    const key = createLogIdentity(), dan = await device(key)
    await dan.join({ accountId: 'dan', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: key.publicKeyHex, accountId: 'dan', issuedAtMs: Date.now(), groups: ['github-org:acme'] }) })
    expect(dan.can('write')).toBe(true)
  }, 60_000)
})

describe('what somebody may', () => {
  it('is the same by `can`, `rights`, `only` and `why`, for a key, an account and a group, here and over a port', async () => {
    const { ann, ben, sync } = await world(), until = ann.session.nowMs() + 4_000
    await ann.give({ who: BEN, may: ['moderate'], at: '/' })
    await ann.give({ who: 'grp:crew', may: ['bind'], at: '/' })
    await ann.give({ who: CEM, may: ['bind'], at: '/', until })
    await sync()
    const channel = new MessageChannel(), stop = serveLogApplication(ann, channel.port1), remote = await connectLogApplication(channel.port2)
    try {
      const view = await ann.readView()
      for (const [who, word, has] of [[BEN, 'moderate', true], [ben.id, 'moderate', true], [`pid:${ben.id}`, 'moderate', true], [BEN, 'bind', false], ['grp:crew', 'bind', true], ['acct:nobody', 'read', false], [CEM, 'bind', true]] as const) {
        expect([ann.can(word, { who }), ann.rights({ who }).includes(word), (await ann.why(word, { who })).can, view.can(word, { who })], `${who} ${word}`).toEqual([has, has, has, has])
        if (who !== 'acct:nobody') expect(remote.can(word, { who }), `${who} ${word}`).toBe(has)
      }
      view.release()
      expect(ann.isMember(BEN)).toBe(true)
      // (the log hasn't met them, so a client asks)
      expect(() => remote.can('read', { who: 'acct:nobody' })).toThrow('RIGHTS_NOT_HERE')
      // Everybody has `device` for themselves, and is in by more than that
      expect([await remote.rights({ who: 'acct:nobody' }), ann.rights({ who: 'acct:nobody' }), ann.isMember('acct:nobody')]).toEqual([['device'], ['device'], false])
      // One that ran out, with no entry after it
      await new Promise(resolve => { setTimeout(resolve, Math.max(0, until - ann.session.nowMs()) + 50) })
      expect([ann.can('bind', { who: CEM }), ann.rights({ who: CEM }).includes('bind'), (await ann.why('bind', { who: CEM })).can]).toEqual([false, false, false])
    } finally { remote.close(); stop(); channel.port1.close(); channel.port2.close() }
  }, 60_000)

  it('is narrowed the same for an account as for its key', async () => {
    const { ann, ben, sync } = await world()
    await ann.give({ who: BEN, may: ['write'], at: 'docs', only: [{ of: 'path', any: ['a'] }] })
    await sync()
    const only = (who: string) => ann.only('write', { reads: ['path'], at: 'docs', who })
    expect(only(BEN)).toEqual(only(ben.id))
    expect(only(BEN)).toEqual([[{ of: 'path', any: ['a'] }]])
  }, 60_000)
})
