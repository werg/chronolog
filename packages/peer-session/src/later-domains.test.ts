import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import type { Rule } from '@chronolog/authority'
import type { AuthorityAssertion } from './authority-statements.js'
import { stateRootOf } from './domain-tree.js'
import { finalityBinding } from './domain-records.js'
import { give } from './entries.fixture.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { agree, ruleStatement } from './log-session-rules.js'
import { createLog, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import type { TopicOptions } from './log-session-types.js'
import { admitAs } from './authority-page.fixture.js'

/** Domains that begin after the log did (docs/ONE_TREE.md, "Domains that begin later"), at devices that hear of it at different times. */

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

const LIST = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state || []), tx.payload] } },
  query(state) { return state },
}`

/** A log with nothing but its root, its owner's device and that of Ann, who may write. Time goes on by itself, a little with each look at the clock. */
async function log() {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, owner = createLogIdentity(), ann = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false }), notary = notaryPolicy(host.info().voterId, { quietMs: 100, intervalMs: 0 })
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notary, settings: { '/': { readers: 'public' } } })
  const device = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore(), online = true) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, now, syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    open.push(app)
    app.setOnline(online)
    if (online) await app.sync()
    return app
  }
  const tick = (ms = 10) => { clock.t += ms }
  const desk = await device(owner)
  tick()
  expect(await desk.session.submitAuthority(admitAs(ann.id, 'writer'))).toMatchObject({ ok: true })
  const store = new MemoryBytesStore(), hers = await device(ann, store)
  tick()
  const module = `cas:sha256-${await desk.cas.put(utf8(LIST), [], 'public')}`
  await hers.cas.put(utf8(LIST), [], 'public')
  /** `topic` with a reducer of its own and `text` as its first entry; what came of it here. */
  const make = async (app: LogApplicationSession, topic: string, text: string, settings?: TopicOptions) => {
    tick()
    const op = await app.setReducer({ topic, module, state: [], ...settings === undefined ? {} : { settings }, then: [{ topic, command: 'add', input: text }] }), { outcome } = await op.materialized()
    return { outcome, factId: op.id }
  }
  const say = async (app: LogApplicationSession, ...assertions: AuthorityAssertion[]) => { tick(); return app.session.submitAuthority(assertions) }
  const settle = async (...apps: LogApplicationSession[]) => { for (let i = 0; i < 3; i++) { tick(1_000); await host.vote(); for (const app of apps) await app.sync() } }
  return { clock, tick, host, genesis, owner, ann, notary, order: finalityBinding(notary), device, desk, hers, store, module, make, say, settle }
}
const domainsOf = (app: LogApplicationSession) => app.session.domains.map(d => d.domain)
const reads = (app: LogApplicationSession, topic: string) => app.query(topic, null)

describe('a domain that begins later', () => {
  it('is there at once for whoever begins it, with its first topic in one call, and for everybody else, after opening again and on a new device', async () => {
    const { desk, hers, store, ann, make, say, settle, device, order } = await log()
    expect(await say(desk, { relation: 'settings', topic: 'game/*', order })).toMatchObject({ ok: true })
    await hers.sync()
    expect((await make(hers, 'game/7', 'first', {})).outcome).toBe('accepted')
    expect([domainsOf(hers), hers.session.domainOf('game/7/board')]).toEqual([['/', 'game/7'], 'game/7'])
    expect((await make(hers, 'game/7/board', 'a move')).outcome).toBe('accepted')
    await hers.sync()
    await desk.sync()
    expect([domainsOf(desk), await reads(desk, 'game/7'), await reads(desk, 'game/7/board')]).toEqual([['/', 'game/7'], ['first'], ['a move']])
    await desk.write('game/7', 'add', 'second')
    await settle(desk, hers)
    expect(await reads(hers, 'game/7')).toEqual(['first', 'second'])
    // It becomes final by itself, as its settings say
    expect(hers.session.finality('game/7').finalThroughMs).toBeGreaterThan(0)
    expect(hers.session.finality('game/7').policy).toEqual(hers.session.finality('/').policy)
    await hers.close()
    const again = await device(ann, store, false)
    expect([domainsOf(again), await reads(again, 'game/7'), await reads(again, 'game/7/board')]).toEqual([['/', 'game/7'], ['first', 'second'], ['a move']])
    const other = await device(ann)
    expect([domainsOf(other), await reads(other, 'game/7'), await reads(other, 'game/7/board')]).toEqual([['/', 'game/7'], ['first', 'second'], ['a move']])
    expect(stateRootOf(other.session.getEngine('game/7'))).toBe(stateRootOf(desk.session.getEngine('game/7')))
  }, 120_000)

  it('takes a topic made meanwhile only where its position lets it: before, it stays where it was, and after, it is refused and says where the name is; in whichever order devices hear of it', async () => {
    const { desk, hers, ann, clock, make, say, settle, order, device } = await log()
    hers.setOnline(false)
    const early = await make(hers, 'team/ledger/x', 'before')
    expect(early.outcome).toBe('accepted')
    const before = clock.t
    // Neither device knows of the other's
    desk.setOnline(false)
    expect(await say(desk, { relation: 'settings', topic: 'team/ledger', order })).toMatchObject({ ok: true })
    const late = await make(hers, 'team/ledger/y', 'after'), beside = await make(hers, 'team/plans', 'beside')
    expect([late.outcome, beside.outcome]).toEqual(['accepted', 'accepted'])
    expect((await make(desk, 'team/ledger/z', 'in it')).outcome).toBe('accepted')
    // One hears of the entries first, the other of the setting
    const [entriesFirst, rulesFirst] = [await device(ann, new MemoryBytesStore(), false), await device(ann, new MemoryBytesStore(), false)]
    for (const app of [entriesFirst, rulesFirst]) { app.setOnline(true); await app.sync(); app.setOnline(false) }
    for (const from of [hers, desk]) await reconcilePeerSessions(entriesFirst.session, from.session)
    for (const from of [desk, hers]) await reconcilePeerSessions(rulesFirst.session, from.session)
    await reconcilePeerSessions(desk.session, hers.session)
    for (const app of [desk, hers, entriesFirst, rulesFirst]) {
      expect(domainsOf(app)).toEqual(['/', 'team/ledger'])
      const outcome = ({ factId }: { readonly factId: string }) => { const o = app.session.getEngine('/').getOutcome(factId, 0); return o?.status === 'rejected' ? o.reason : o?.status }
      expect([early, late, beside].map(outcome)).toEqual(['accepted', 'TOPIC_IN_DOMAIN:team/ledger/y:team/ledger', 'accepted'])
      expect([await reads(app, 'team/ledger/z'), await reads(app, 'team/plans')]).toEqual([['in it'], ['beside']])
    }
    const roots = (app: LogApplicationSession) => ['/', 'team/ledger'].map(d => stateRootOf(app.session.getEngine(d)))
    for (const app of [hers, entriesFirst, rulesFirst]) expect(roots(app)).toEqual(roots(desk))
    // What was made before is read where it stayed, and written nowhere
    for (const app of [hers, desk]) {
      expect([await reads(app, 'team/ledger/x'), app.topic('team/ledger/x')]).toEqual([['before'], ['before']])
      await expect(app.write('team/ledger/x', 'add', 'more')).rejects.toThrow('TOPIC_IN_DOMAIN:team/ledger/x:team/ledger')
      await expect(reads(app, 'team/ledger/y')).rejects.toThrow('UNKNOWN_TOPIC:team/ledger/y')
      const view = await app.readView()
      try { expect([await view.query('team/ledger/x', null), view.topicSource('team/ledger/x')?.domain, view.topicSource('team/ledger/z')?.domain]).toEqual([['before'], '/', 'team/ledger']) } finally { view.release() }
    }
    // Where the name was then
    const then = await hers.readViewAt({ atMs: before })
    try { expect(await then.query('team/ledger/x', null)).toEqual(['before']) } finally { then.release() }
    for (const app of [desk, hers]) app.setOnline(true)
    await settle(hers, desk, hers)
    expect(hers.session.factStatus('/', early.factId)).toBe('final')
    expect(hers.session.settledOutcome('/', late.factId, 0)).toMatchObject({ status: 'rejected', reason: 'TOPIC_IN_DOMAIN:team/ledger/y:team/ledger' })
    // Also for a device that begins with checkpoints of both domains, and finds none of the entries
    for (const domain of ['/', 'team/ledger']) expect(await desk.publishCheckpoint(domain)).toHaveLength(1)
    await settle(desk)
    const cold = await device(ann)
    await vi.waitFor(() => { expect(cold.status.arriving).toEqual([]) })
    expect([['/', 'team/ledger'].map(d => cold.session.checkpointBaseOf(d) !== undefined), await reads(cold, 'team/ledger/x'), await reads(cold, 'team/ledger/z'), domainsOf(cold)]).toEqual([[true, true], ['before'], ['in it'], ['/', 'team/ledger']])
    expect((await cold.session.queryFinal('team/ledger/x', null))).toMatchObject({ kind: 'final', value: ['before'] })
    // The same name again is a topic of the new domain, and the old one is what was there then
    expect((await make(desk, 'team/ledger/x', 'anew')).outcome).toBe('accepted')
    expect(await reads(desk, 'team/ledger/x')).toEqual(['anew'])
    const old = await desk.readViewAt({ atMs: before })
    try { expect(await old.query('team/ledger/x', null)).toEqual(['before']) } finally { old.release() }
  }, 120_000)

  it('is refused by the device that sees a topic there, with its names, and nothing goes out', async () => {
    const { desk, hers, make, say, order } = await log()
    for (const topic of ['shop/a', 'shop/b', 'shopping']) expect((await make(hers, topic, topic)).outcome).toBe('accepted')
    await hers.sync()
    await desk.sync()
    const held = desk.session.heldEntries(AUTHORITY_DOMAIN)!.length
    expect(await say(desk, { relation: 'settings', topic: 'shop', order })).toMatchObject({ ok: false, code: 'DOMAIN_NAME_TAKEN', reason: 'shop can\'t begin a domain: there is shop/a, shop/b' })
    expect([desk.session.heldEntries(AUTHORITY_DOMAIN)!.length, desk.session.pendingCount, domainsOf(desk)]).toEqual([held, 0, ['/']])
    // Also one that has only been made here, and hasn't gone out
    desk.setOnline(false)
    expect((await make(desk, 'kiosk/a', 'mine')).outcome).toBe('accepted')
    await expect(desk.setReducer({ topic: 'kiosk', module: `cas:sha256-${'0'.repeat(64)}`, settings: { readers: 'public' } })).rejects.toMatchObject({ code: 'DOMAIN_NAME_TAKEN' })
  }, 120_000)

  it('gives back what was written there where the log refuses its beginning, and keeps none of it elsewhere', async () => {
    const { desk, hers, ann, store, say, make, module, order, tick, device } = await log()
    expect(await say(desk, { relation: 'settings', topic: 'game/*', order })).toMatchObject({ ok: true })
    await hers.sync()
    hers.setOnline(false)
    // The owner binds a topic below the name first, and she doesn't know
    tick()
    await desk.bindTopic({ topic: 'game/9/board', module, initialState: [] })
    await desk.sync()
    const mine = await make(hers, 'game/9', 'mine', {})
    expect([mine.outcome, domainsOf(hers), await reads(hers, 'game/9')]).toEqual(['accepted', ['/', 'game/9'], ['mine']])
    hers.setOnline(true)
    await hers.sync()
    await hers.sync()
    const gone = async (app: LogApplicationSession) => {
      expect([domainsOf(app), app.session.domainOf('game/9'), app.session.pendingCount]).toEqual([['/'], '/', 0])
      expect(app.session.refusalOf(mine.factId)?.code).toBe('UNKNOWN_DOMAIN')
      expect(app.session.getEngine().hasTopic('game/9')).toBe(false)
      expect(await reads(app, 'game/9/board')).toEqual([])
    }
    await gone(hers)
    await hers.close()
    await gone(await device(ann, store))
    await desk.sync()
    expect([domainsOf(desk), desk.session.getEngine().hasTopic('game/9')]).toEqual([['/'], false])
  }, 120_000)

  it('keeps what comes of it before a device has heard that it begins, and takes it up then, also after opening again', async () => {
    const { desk, ann, say, make, order, device } = await log()
    const kept = new MemoryBytesStore(), third = await device(ann, kept)
    third.setOnline(false)
    expect(await say(desk, { relation: 'settings', topic: 'game/7', order })).toMatchObject({ ok: true })
    expect((await make(desk, 'game/7', 'first')).outcome).toBe('accepted')
    await give(third.session, 'game/7', desk.session.heldEntries('game/7')!)
    expect([domainsOf(third), third.session.domainOf('game/7')]).toEqual([['/'], '/'])
    await third.close()
    const again = await device(ann, kept, false)
    expect(domainsOf(again)).toEqual(['/'])
    await expect(reads(again, 'game/7')).rejects.toThrow('UNKNOWN_TOPIC:game/7')
    // The rules alone, over a link
    await give(again.session, AUTHORITY_DOMAIN, desk.session.heldEntries(AUTHORITY_DOMAIN)!)
    await vi.waitFor(async () => { expect(await reads(again, 'game/7')).toEqual(['first']) })
    expect(domainsOf(again)).toEqual(['/', 'game/7'])
  }, 120_000)

  it('is as whoever said it first wants it: what somebody wrote there under other settings meanwhile comes back', async () => {
    const { desk, hers, ann, store, say, make, order, device } = await log()
    expect(await say(desk, { relation: 'settings', topic: 'game/*', order })).toMatchObject({ ok: true })
    await hers.sync()
    hers.setOnline(false)
    // The owner begins it for a group, and she begins it as the pattern says, for everybody
    expect(await say(desk, { relation: 'settings', topic: 'game/9', readers: { group: 'default' } })).toMatchObject({ ok: true })
    const mine = await make(hers, 'game/9', 'mine', {})
    expect(mine.outcome).toBe('accepted')
    hers.setOnline(true)
    await hers.sync()
    await hers.sync()
    expect([domainsOf(hers), hers.session.domains.map(d => d.privacy.content)]).toEqual([['/', 'game/9'], ['public', { group: 'default' }]])
    expect([hers.session.pendingCount, hers.session.refusalOf(mine.factId)?.code]).toEqual([0, 'ENTRY_INVALID'])
    // And it works for the group: its key was made with it, and she has it
    expect((await make(desk, 'game/9', 'ours')).outcome).toBe('accepted')
    await desk.sync()
    await vi.waitFor(async () => { await hers.sync(); expect(await reads(hers, 'game/9')).toEqual(['ours']) })
    await hers.close()
    const again = await device(ann, store)
    expect(await reads(again, 'game/9')).toEqual(['ours'])
  }, 120_000)

  // What code the rules need, a device has to find in what a checkpoint says too: in the proposals that are open, and in the rules in force
  it.each(['a topic', 'the rule'] as const)('waits for a second voice where a log asks for one, also from a device that knows the proposal only by a checkpoint: of %s', async what => {
    const { desk, hers, ann, device, make, settle, say, tick } = await log(), pid = (k: LogPrincipalIdentity) => `pid:${k.id}`
    const both = { of: 'grp:both', need: 2 }, governs = (ways: Rule['ways'], instead?: string) => ruleStatement({ at: '/', may: ['govern'], ways, ...(instead === undefined ? {} : { instead }) })
    expect(await say(desk, { relation: 'power', who: pid(ann), may: ['role:owner'], at: '/' },
      ...[ann, desk.session.identity].map((who): AuthorityAssertion => ({ relation: 'group_member', at: '/', group: 'grp:both', member: pid(who) })), governs([agree(both)]))).toMatchObject({ ok: true })
    const vault: AuthorityAssertion = { relation: 'settings', topic: 'vault', readers: 'public' }
    const { proposalId, applied } = await desk.propose([what === 'a topic' ? vault : governs([agree({ ...both, waitMs: 60_000 })], desk.rules('/')[0]!.id)])
    expect([applied, domainsOf(desk)]).toEqual([false, ['/']])
    // The rules' checkpoint reaches as far as that of what goes by them
    const checkpoint = async (text: string) => {
      expect((await make(desk, `notes/${text}`, text)).outcome).toBe('accepted')
      await settle(desk, hers)
      expect(await desk.publishCheckpoint()).toHaveLength(2)
    }
    await checkpoint('one')
    const cold = await device(ann)
    expect([cold.session.checkpointBaseOf(AUTHORITY_DOMAIN)!.throughMs >= cold.proposals()[0]!.proposedAtMs, cold.proposals().map(p => p.proposalId)]).toEqual([true, [proposalId]])
    expect(await cold.voice(proposalId, 'yes')).toMatchObject({ applied: true })
    if (what === 'the rule') {
      expect([...cold.session.authority!.latest().registers.rules.values()]).toMatchObject([{ at: '/', may: ['govern'], ways: [{ agree: { need: 2, waitMs: 60_000 } }] }])
      await desk.sync()
      const next = await desk.propose([{ relation: 'settings', topic: '/', authorTime: 'sealed' }])
      await hers.sync()
      await checkpoint('two')
      // Both voices, and then the notice
      const third = await device(ann)
      expect(third.session.checkpointBaseOf(AUTHORITY_DOMAIN)!.throughMs).toBeGreaterThan(cold.session.checkpointBaseOf(AUTHORITY_DOMAIN)!.throughMs)
      const rootsTime = () => third.session.authority!.latest().registers.domainPrivacy.get('/')!.at(-1)!.privacy.authorTime
      expect([await third.voice(next.proposalId, 'yes'), rootsTime()]).toMatchObject([{ applied: false }, 'shown'])
      tick(60_000)
      expect([await say(third, { relation: 'carry_out', proposalId: next.proposalId }), rootsTime()]).toMatchObject([{ ok: true }, 'sealed'])
    } else expect(domainsOf(cold)).toEqual(['/', 'vault'])
    await desk.sync()
    expect(domainsOf(desk)).toEqual(what === 'a topic' ? ['/', 'vault'] : ['/'])
  }, 120_000)
})
