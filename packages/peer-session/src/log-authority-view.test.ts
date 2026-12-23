import { said } from './entries.fixture.js'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN, admitAs, authorityEvaluationCounters, createAuthorityEntry, deviceSubjectOf, type AuthoredEntry } from './datalog-authority.js'
import { LogAuthorityView } from './log-authority-view.js'
import { LogService, buildLogGenesis, createLog, createLogIdentity } from './log-session.js'
import { encodeLogWire } from './log-wire.js'
import type { LogEntry } from '@chronolog/kernel'

/** A replica's authority fold (`LogAuthorityView`): facts at the tip extend it, others fold it again. */
describe('the authority view', () => {
  it('folds a fact dated after the others onto the end: the registers of a full fold, the same work at 5 and 45 facts', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const base = (await service.pullAfter(genesis.logId, AUTHORITY_DOMAIN, '')).entries.flatMap(e => said(e.entry) ?? [])
    let t = Math.max(Date.now(), ...base.map(f => f.head.at ?? 0))
    const admission = (authorTimeMs: number): LogEntry => createAuthorityEntry({
      logId: genesis.logId, author: owner, authorTimeMs,
      assertions: admitAs(createLogIdentity().publicKeyHex, 'reader'),
    }).said
    const facts = [...base]
    const view = new LogAuthorityView(genesis)
    view.ingest(base)
    // The view takes facts the caller verified: the work is the authority evaluations a fold makes
    const checks = () => authorityEvaluationCounters.evaluations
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
      const roles = { roles: ['owner', 'admin'] as const, keys: [], weights: new Map<string, number>(), roleWeight: 1 }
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
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: t, grants: [], domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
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
        const table = view.grants(at[i]!)
        expect([table[ada.id]?.includes('administrator'), table[ben.id]?.includes('writer')], `${asked.join()} at ${i}`).toEqual(held[i])
        // As the check of a single right says
        expect([view.can(ada.publicKeyHex, 'bind', 'page', at[i]!), view.can(ben.publicKeyHex, 'write', 'page', at[i]!)]).toEqual(held[i])
      }
      // A table for each stretch between two ends, not one for each time asked
      expect(new Set(at.map(a => view.grants(a))).size).toBe(3)
      expect(view.grants(t + 60)).toBe(view.grants(t + 50))
    }
  })
})
