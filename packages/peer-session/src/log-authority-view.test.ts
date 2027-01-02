import { said } from './entries.fixture.js'
import { MemoryBytesStore } from '@chronolog/records'
import { LOG_WORDS } from '@chronolog/protocol'
import { ANYONE, PAGE } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { admitAs } from './authority-asked.js'
import { createAuthorityEntry } from './authority-fold.js'
import { deviceSubjectOf } from './authority-values.js'
import { rightsWork } from '@chronolog/authority/rights'
import { LogAuthorityView } from './log-authority-view.js'
import { pid } from './authority-page.fixture.js'
import { agree, ruleStatement } from './log-session-rules.js'
import { rightsFold } from './rights-fold.fixture.js'
import { buildLogGenesis, createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { encodeLogWire } from './log-wire.js'
import type { LogEntry } from '@chronolog/kernel'

/** A replica's authority fold (`LogAuthorityView`): facts at the tip extend it, others fold it again. */
describe('the authority view', () => {
  it('folds a fact dated after the others onto the end: the registers of a full fold, the same work at 5 and 45 facts', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner })
    const base = (await service.pullAfter(genesis.logId, AUTHORITY_DOMAIN, '')).entries.flatMap(e => said(e.entry) ?? [])
    let t = Math.max(Date.now(), ...base.map(f => f.head.at ?? 0))
    const admission = (authorTimeMs: number): LogEntry => createAuthorityEntry({
      logId: genesis.logId, author: owner, authorTimeMs,
      assertions: admitAs(createLogIdentity().publicKeyHex, 'reader'),
    }).said
    const facts = [...base]
    const view = new LogAuthorityView(genesis)
    view.ingest(base)
    // The view takes facts the caller verified: the work is what a fold asks about rights
    const checks = () => rightsWork.calls
    const ingestOne = (fact: LogEntry): number => {
      facts.push(fact)
      const before = checks()
      expect(view.ingest([fact])).toBe(1)
      return checks() - before
    }
    for (let i = 0; i < 4; i++) ingestOne(admission(++t))
    const at5 = ingestOne(admission(++t))
    for (let i = 0; i < 40; i++) ingestOne(admission(++t))
    const at45 = ingestOne(admission(++t))
    expect(at45).toBe(at5)
    const same = () => {
      const full = new LogAuthorityView(genesis)
      full.ingest(facts)
      expect(encodeLogWire(view.latest().registers.toRecord())).toBe(encodeLogWire(full.latest().registers.toRecord()))
      expect(view.latestTimeMs).toBe(full.latestTimeMs)
      for (const at of [t - 30, t - 7, t]) expect(encodeLogWire(view.atTime(at).registers.toRecord())).toBe(encodeLogWire(full.atTime(at).registers.toRecord()))
      const roles = { roles: ['owner', 'admin'] as const, keys: [], weights: new Map<string, number>(), roleWeight: 1, oneLiarIn: null }
      expect(view.signerSegments(roles, Number.NEGATIVE_INFINITY)).toEqual(full.signerSegments(roles, Number.NEGATIVE_INFINITY))
    }
    same()
    // A fact dated inside the history is folded from the start, and agrees too
    const version = view.version
    const inside = ingestOne(admission(t - 10))
    expect(view.version).toBe(version + 1)
    expect(inside).toBeGreaterThan(at45)
    same()
  })
  it('answers for the time asked, whichever time was asked first: a role with an end, a membership with an end', () => {
    const owner = createLogIdentity(), [ada, ben] = [createLogIdentity(), createLogIdentity()], t = 1_800_000_000_000
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: t, grants: [] })
    const facts = [
      [...admitAs(ada.publicKeyHex, 'reader'), ...admitAs(ben.publicKeyHex, 'reader')],
      [{ relation: 'grant' as const, subject: deviceSubjectOf(ada.publicKeyHex), role: 'admin', target: 'page', untilMs: t + 100 }],
      [{ relation: 'grant' as const, subject: 'grp:helpers', role: 'writer', target: 'page' }],
      [{ relation: 'group_member' as const, group: 'grp:helpers', member: deviceSubjectOf(ben.publicKeyHex), untilMs: t + 200 }],
    ].map((assertions, i) => createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: t + 1 + i, assertions }).said)
    const at = [t + 50, t + 100, t + 101, t + 200, t + 201]
    const held = [[true, true], [true, true], [false, true], [false, true], [false, false]]
    const order = [0, 1, 2, 3, 4]
    for (const asked of [order, [...order].reverse(), [2, 4, 0, 3, 1]]) {
      const view = new LogAuthorityView(genesis)
      view.ingest(facts)
      for (const i of [...asked, ...asked]) {
        const rights = view.whoMay(at[i]!)
        expect([rights.can(ada.id, 'bind', PAGE), rights.can(ben.id, 'write', PAGE)], `${asked.join()} at ${i}`).toEqual(held[i])
        expect([rights.holders('bind', PAGE).includes(ada.id), rights.words(ben.id, PAGE).includes('write')]).toEqual(held[i])
        // As the check of a single right says
        expect([view.can(ada.publicKeyHex, 'bind', 'page', at[i]!), view.can(ben.publicKeyHex, 'write', 'page', at[i]!)]).toEqual(held[i])
      }
    }
  })

  it('says who may do what at a place the same whether it is asked, listed or looked up by the word', async () => {
    const { owner, say, view, write, now } = await rightsFold({ source: 'export default {}', topics: ['crm'], grants: [{ subject: ANYONE, role: 'writer', target: 'topic:crm' }] })
    const [ada, ben, stranger] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    say(owner, [{ relation: 'role', name: 'seller', label: 'Seller', caps: ['read'] }])
    say(owner, [{ relation: 'capability', name: 'crm.sales', label: 'Sales', defaultRoles: ['owner', 'seller'] }])
    say(owner, [...admitAs(ada.publicKeyHex, 'reader', undefined, [{ role: 'admin', target: 'topic:crm' }, { role: 'seller', target: 'topic:page' }]), ...admitAs(ben.publicKeyHex, null)])
    const rights = view.whoMay(now()), everybody = [owner, ada, ben, stranger].map(({ id }) => id)
    for (const at of [PAGE, 'topic:crm', 'topic:page', 'topic:notes', 'branch:main']) for (const word of [...LOG_WORDS, 'crm.sales']) {
      const held = everybody.filter(who => rights.can(who, word, at) === true)
      expect([word, at, held.sort()]).toEqual([word, at, [...rights.holders(word, at)]])
      expect([word, at, everybody.filter(who => rights.words(who, at).includes(word)).sort()]).toEqual([word, at, held])
    }
    expect([rights.can(ada.id, 'bind', 'topic:crm'), rights.can(ada.id, 'bind', PAGE), rights.can(ada.id, 'crm.sales', 'topic:page'), rights.can(ada.id, 'crm.sales', PAGE)]).toEqual([true, false, true, false])
    // The word of one command goes with `write`, in both
    for (const at of [PAGE, 'topic:crm']) expect([rights.can(ada.id, 'do:close', at), rights.holders('do:close', at)]).toEqual([rights.can(ada.id, 'write', at), rights.holders('write', at)])
    // No word of this log, whoever is asked about
    for (const word of ['crm.buyer', 'administrator', 'do:', '']) expect([rights.can(owner.id, word, PAGE), rights.can(stranger.id, word, PAGE), rights.holders(word, PAGE)]).toEqual([null, null, []])
    // A key that isn't in has only what its own entry brings it, though the topic is open to anybody
    const first = write(stranger, 'crm', 'say', {}), at = first.head.at!, rules = view.rulesAt('/', { position: at, dateMs: at }, { fuel: () => 1, signedIn: () => { /* no sign-in in it */ } })
    expect([rights.can(stranger.id, 'write', 'topic:crm'), rights.words(stranger.id, 'topic:crm'), rules.can(stranger.id, 'write', 'topic:crm')]).toEqual([false, [], false])
    for (const { may } of [rules.admit(first, 'crm')!, rules.standsAs(first)]) {
      expect(['topic:crm', 'topic:notes', PAGE].map(place => [may!.can(stranger.id, 'write', place), may!.can(stranger.id, 'bind', place), may!.words(stranger.id, place).includes('write')]))
        .toEqual([[true, false, true], [false, false, false], [false, false, false]])
      // It says nothing of anybody else
      expect(may!.can(owner.id, 'govern', PAGE)).toBe(false)
    }
    // Who holds something on the page: not who was let in with nothing, nor whoever wasn't
    expect(view.members(now())).toEqual([owner.id, ada.id].sort())
  })

  it('tells a program whether what comes was approved wherever a rule asks for that, about its program or about what is written', async () => {
    const HOME = 'https://home.example', { owner, say, view, write } = await rightsFold({ source: 'export default {}', topics: ['crm', 'news', 'notes'] })
    const window = (at: string, ...may: string[]) => ruleStatement({ at, may, ways: [agree({ of: [pid(owner)], need: 1, together: true, from: HOME })] })
    const told = (topic: string, more: Partial<LogEntry> = {}) => {
      const entry = { ...write(owner, topic, 'say', {}), ...more }, at = entry.head.at!
      const standing = view.rulesAt('/', { position: at, dateMs: at }, { fuel: () => 1, signedIn: () => { /* no sign-in in it */ } }).admit(entry, topic)
      expect(standing).not.toBeNull()
      return standing!.approved
    }
    expect(['crm', 'news', 'notes'].map(topic => told(topic))).toEqual([undefined, undefined, undefined])
    say(owner, [window('crm', 'write'), window('news', 'rebind')])
    for (const topic of ['crm', 'news']) {
      expect([topic, told(topic), told(topic, { approved: true, askedFrom: 'https://other.example' }), told(topic, { approved: true, askedFrom: HOME })]).toEqual([topic, false, false, true])
    }
    // What is asked about something else says nothing about a topic
    say(owner, [window('/', 'route')])
    expect(told('notes')).toBeUndefined()
  })

  it('two acts by one key at the same moment both count, and come to the same in either order of arrival', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), added = createLogIdentity(), member = added.publicKeyHex, other = createLogIdentity().publicKeyHex
    const genesis = await createLog(service, { creator: owner })
    const base = (await service.pullAfter(genesis.logId, AUTHORITY_DOMAIN, '')).entries.flatMap(e => said(e.entry) ?? [])
    const at = Math.max(Date.now(), ...base.map(f => f.head.at ?? 0)) + 1
    const act = (assertions: Parameters<typeof createAuthorityEntry>[0]['assertions']) => createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: at, assertions }).said
    // Two that concern one member differently, and two that have nothing to do with each other
    for (const [one, two] of [
      [act(admitAs(member, 'writer')), act(admitAs(member, 'reader'))],
      [act(admitAs(member, 'writer')), act(admitAs(other, 'admin'))],
    ] as const) {
      const come = (...arrivals: LogEntry[][]) => {
        const view = new LogAuthorityView(genesis)
        view.ingest(base)
        for (const facts of arrivals) expect(view.ingest(facts)).toBe(facts.length)
        return encodeLogWire(view.latest().registers.toRecord())
      }
      const together = come([one, two])
      expect(come([one], [two])).toBe(together)
      expect(come([two], [one])).toBe(together)
      expect(come([two, one])).toBe(together)
      // Neither puts the other out, or its author
      expect(new Set([together, come([one]), come([two]), come()]).size).toBe(4)
      const view = new LogAuthorityView(genesis)
      view.ingest([...base, two, one])
      expect(view.latest().registers.devices.has(added.id)).toBe(true)
      expect(view.latest().registers.devices.has(owner.id)).toBe(true)
      expect([...view.latest().registers.revoked]).toEqual([])
    }
  })
})
