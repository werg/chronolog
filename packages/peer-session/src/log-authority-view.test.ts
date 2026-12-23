import type { SignedFact } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN, admitAs, authorityEvaluationCounters, createAuthorityFact } from './datalog-authority.js'
import { LogAuthorityView } from './log-authority-view.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import { encodeLogWire } from './log-wire.js'

/** A replica's authority fold (`LogAuthorityView`): facts at the tip extend it, others fold it again. */
describe('the authority view', () => {
  it('folds a fact dated after the others onto the end: the registers of a full fold, the same work at 5 and 45 facts', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const base = (await service.pullAfter(genesis.logId, AUTHORITY_DOMAIN, '')).entries.flatMap(e => e.publicFact ?? [])
    let t = Math.max(Date.now(), ...base.map(f => f.authorTime ?? 0))
    const admission = (authorTimeMs: number): SignedFact => createAuthorityFact({
      logId: genesis.logId, author: owner, authorTimeMs,
      assertions: admitAs(createLogIdentity().publicKeyHex, 'reader'),
    })
    const facts = [...base]
    const view = new LogAuthorityView(genesis)
    view.ingest(base)
    // The view takes facts the caller verified: the work is the authority evaluations a fold makes
    const checks = () => authorityEvaluationCounters.evaluations
    const ingestOne = (fact: SignedFact): number => {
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
})
