/**
 * What becomes of a log's finality when one of its few signers goes (docs/FINALITY.md "Two signers"):
 * two people share a log and one is removed, leaves, or works against the other.
 */
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, deviceSubjectOf, sharedPolicy, type LogPrincipalIdentity, type SettlementPolicy } from './index.js'
import { anchorStatementHash, signAnchorStatement, type AnchorStatement } from './log-anchors.js'

const SLACK = 1_000, T0 = 1_000_000
const PROGRAM = 'export default { reduce(s, tx) { return { ok: true, state: (s || 0) + 1 } }, query(s) { return s } }'
/** Owners and administrators sign, a majority. */
const byRoles = (): SettlementPolicy => ({ signers: { roles: ['owner', 'admin'] }, slackMs: SLACK, intervalMs: 0 })

/** `a` made the log and admitted `b` (`null`: nobody); both have signed what is there. */
async function shared(role: 'admin' | 'owner' | null, policy: (serviceKey: string) => SettlementPolicy = byRoles) {
  const service = createLogIdentity(), a = createLogIdentity(), b = createLogIdentity(), clock = { t: T0 }, now = () => clock.t
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoAnchor: false })
  const genesis = await createLog(host, { creator: a, createdAtMs: T0, finality: policy(service.publicKeyHex), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: a, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(new TextEncoder().encode(PROGRAM), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: 0 })
  await setup.close()
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const signing = { service: true }
  /** Those who are there sign, over a few windows. */
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (let k = 0; k < 3; k++) {
      for (const app of apps) { await app.caughtUp(); await app.session.publishAnchors(); await app.caughtUp() }
      if (signing.service) await host.anchor()
      clock.t += SLACK + 50
    }
    for (const app of apps) await app.caughtUp()
  }
  const write = async (app: LogApplicationSession) => { const { id } = await app.write('t', 'add', null); await app.caughtUp(); clock.t += 5; return id }
  const A = await open(a)
  if (role !== null) await A.admitMember({ principalHex: b.publicKeyHex, role })
  const B = role === null ? A : await open(b)
  await settle(A, B)
  const statusOf = (app: LogApplicationSession, ...ids: readonly string[]) => ids.map(id => app.session.factStatus('app', id))
  const statements = async (key: string) => (await Promise.all([AUTHORITY_DOMAIN, 'app'].map(d => host.anchorsAfter(genesis.logId, d, '', { limit: 1_000 })))).flatMap(p => p.anchors).filter(s => s.signer === key).length
  return { service, signing, a, b, A, B, host, genesis, clock, now, open, settle, write, statusOf, statements }
}

describe('a signer removed or demoted closes what it signed for', () => {
  it.each([['admin', 'removed'], ['owner', 'removed'], ['admin', 'demoted']] as const)('two sign, and one (%s) is %s: its device, still online, seals the time up to that, and signs no more', async (role, how) => {
    const p = await shared(role), { A, B } = p
    const before = await p.write(A)
    if (how === 'removed') await A.removeMember(p.b.publicKeyHex)
    else await A.revokeGrant({ subject: deviceSubjectOf(p.b.publicKeyHex), role })
    await A.caughtUp()
    p.clock.t += 5
    const after = await p.write(A), left = p.clock.t
    await p.settle(A, B)
    expect(p.statusOf(A, before, after)).toEqual(['final', 'final'])
    expect(A.session.finality(AUTHORITY_DOMAIN).finalThroughMs).toBeGreaterThan(left)
    expect(A.session.finality(AUTHORITY_DOMAIN).signers).toEqual([p.a.publicKeyHex])
    const signed = await p.statements(p.b.publicKeyHex)
    for (let i = 0; i < 3; i++) { await p.write(A); await p.settle(A, B) }
    expect(await p.statements(p.b.publicKeyHex)).toBe(signed)
    expect(B.session.nextAnchorDueAt()).toBeNull()
  }, 60_000)
})

/** Statements `signer` signs with a program of its own: the next of its chain, listing `covers`. */
async function signs(p: Awaited<ReturnType<typeof shared>>, signer: LogPrincipalIdentity, domain: string, atMs: number, covers: AnchorStatement['covers'] = []): Promise<AnchorStatement> {
  const own = (await p.host.anchorsAfter(p.genesis.logId, domain, '', { limit: 1_000 })).anchors.filter(s => s.signer === signer.publicKeyHex).sort((x, y) => x.seq - y.seq).at(-1)
  return signAnchorStatement(signer, { logId: p.genesis.logId, domain, seq: own === undefined ? 0 : own.seq + 1, prev: own === undefined ? null : anchorStatementHash(own), atMs, covers })
}

describe('owners and administrators sign, and a service breaks their ties (`sharedPolicy`)', () => {
  const withService = (key: string) => sharedPolicy(key, { slackMs: SLACK, intervalMs: 0 })
  const roleOf = (app: LogApplicationSession, key: string) => app.members().find(m => m.principalHex === key)?.role ?? null

  it.each([['admin', 'gone'], ['owner', 'gone'], ['admin', 'gone earlier'], ['admin', 'against it'], ['owner', 'against it']] as const)('one of two (%s) is removed, %s: everything turns final without them', async (role, how) => {
    const p = await shared(role, withService), { A, B } = p
    const together = await p.write(A)
    await p.settle(A, B)
    const before = await p.write(A)
    if (how === 'gone earlier') { await p.settle(A); expect(p.statusOf(A, before)).toEqual(['final']) }
    await A.removeMember(p.b.publicKeyHex)
    await A.caughtUp()
    p.clock.t += 5
    const after = await p.write(A)
    if (how === 'against it') {
      // Two windows late, a statement that lists neither the removal nor the writes
      const late = p.clock.t + 2 * SLACK
      for (const domain of [AUTHORITY_DOMAIN, 'app']) {
        const s = await signs(p, p.b, domain, late)
        await A.session.publishAnchors()
        p.clock.t = late
        await A.session.ingestAnchors([s])
        p.clock.t = late - 2 * SLACK
      }
    }
    await p.settle(A)
    expect(p.statusOf(A, together, before, after)).toEqual(['final', 'final', 'final'])
    expect(roleOf(A, p.b.publicKeyHex)).toBeNull()
    expect(A.session.finality(AUTHORITY_DOMAIN).signers).toEqual([p.a.publicKeyHex, p.service.publicKeyHex].sort())
    void B
  }, 60_000)

  it('a role weighs 1, or an integer from 2 on: one way to write each policy', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), creator = createLogIdentity()
    for (const signers of [{ roles: ['admin'], roleWeight: 1 }, { roles: ['admin'], roleWeight: 2.5 }, { roles: ['admin'], roleWeight: 2 ** 17 }, { keys: [creator.publicKeyHex], roleWeight: 2 }] as const) {
      await expect(createLog(host, { creator, finality: { signers } })).rejects.toThrow('roleWeight must be an integer from 2 to 65536, with roles')
    }
  })

  it('the creator is gone for good: the other goes on, and can admit and remove', async () => {
    const p = await shared('admin', withService), { B } = p, c = createLogIdentity()
    const one = await p.write(B)
    await p.settle(B)
    await B.admitMember({ principalHex: c.publicKeyHex, role: 'writer' })
    await p.settle(B)
    await B.removeMember(c.publicKeyHex)
    const two = await p.write(B)
    await p.settle(B)
    expect(p.statusOf(B, one, two)).toEqual(['final', 'final'])
    expect(roleOf(B, c.publicKeyHex)).toBeNull()
  }, 60_000)

  it('two remove each other at once, the creator gone: one removal counts, the same on both devices', async () => {
    const p = await shared('owner', withService), { A, B } = p, c = createLogIdentity()
    await A.admitMember({ principalHex: c.publicKeyHex, role: 'owner' })
    await p.settle(A, B)
    const C = await p.open(c)
    await p.settle(A, B, C)
    await Promise.allSettled([B.removeMember(c.publicKeyHex), C.removeMember(p.b.publicKeyHex)])
    p.clock.t += 5
    await p.settle(B, C)
    await p.settle(B, C)
    const left = [B, C].map(app => [p.b, c].filter(x => roleOf(app, x.publicKeyHex) !== null).length)
    expect(left).toEqual([1, 1])
    const stays = roleOf(B, p.b.publicKeyHex) !== null ? B : C
    expect(roleOf(B, stays.publicKeyHex)).toBe(roleOf(C, stays.publicKeyHex))
    const after = await p.write(stays)
    await p.settle(stays)
    expect(p.statusOf(stays, after)).toEqual(['final'])
  }, 60_000)

  it('a sole owner whose service is gone for good goes on alone, and the service alone decides nothing', async () => {
    const p = await shared(null, withService), { A } = p, w = createLogIdentity()
    await A.admitMember({ principalHex: w.publicKeyHex, role: 'writer' })
    const W = await p.open(w)
    await p.settle(A, W)
    // The owner is away: the service lists the write, and closes its window
    A.setOnline(false)
    const write = await p.write(W)
    for (let i = 0; i < 3; i++) { await p.host.anchor(); await W.caughtUp(); p.clock.t += SLACK + 50 }
    expect(p.statusOf(W, write)).toEqual(['provisional'])
    A.setOnline(true)
    p.signing.service = false
    const later = await p.write(A)
    await p.settle(A, W)
    expect([p.statusOf(A, later), p.statusOf(W, later)]).toEqual([['final'], ['final']])
  }, 60_000)

  it('the service gets another key: two administrators name it without the old one, and it breaks ties from then on', async () => {
    const p = await shared('admin', withService), { A, B } = p
    p.signing.service = false
    const next = createLogIdentity(), binding = { verifier: 'anchor-quorum', policy: withService(next.publicKeyHex) } as const
    for (const domain of [AUTHORITY_DOMAIN, 'app']) expect(await A.session.submitAuthority([{ relation: 'domain_finality', domain, verifier: binding }])).toMatchObject({ ok: true })
    p.clock.t += 5
    const both = await p.write(A)
    await p.settle(A, B)
    expect(p.statusOf(A, both)).toEqual(['final'])
    expect(A.session.finality('app').signers).toContain(next.publicKeyHex)
    // One goes, and the new key signs with the other
    const alone = await p.write(A)
    for (let i = 0; i < 3; i++) {
      await A.session.publishAnchors()
      await A.caughtUp()
      for (const domain of [AUTHORITY_DOMAIN, 'app']) {
        const s = await signs(p, next, domain, p.clock.t, domain === 'app' && i === 0 ? [[alone, p.clock.t - 5]] : [])
        await p.host.putAnchors(p.genesis.logId, [s])
      }
      await A.caughtUp()
      p.clock.t += SLACK + 50
    }
    expect(p.statusOf(A, both, alone)).toEqual(['final', 'final'])
  }, 60_000)

  it('a service that sides with the removed one holds the removal off, undoes nothing final, and the removal counts once it stops', async () => {
    const p = await shared('admin', withService), { A } = p
    const settled = await p.write(A)
    await p.settle(A, p.B)
    const cut = A.session.finality('app').finalThroughMs!
    p.signing.service = false
    await A.removeMember(p.b.publicKeyHex)
    await A.caughtUp()
    p.clock.t += 2 * SLACK
    for (const domain of [AUTHORITY_DOMAIN, 'app']) await p.host.putAnchors(p.genesis.logId, [await signs(p, p.b, domain, p.clock.t), await signs(p, p.service, domain, p.clock.t)])
    await A.caughtUp()
    expect(roleOf(A, p.b.publicKeyHex)).toBe('admin')
    expect(p.statusOf(A, settled)).toEqual(['final'])
    expect(A.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(cut)
    p.signing.service = true
    await A.removeMember(p.b.publicKeyHex)
    const after = await p.write(A)
    await p.settle(A)
    expect(roleOf(A, p.b.publicKeyHex)).toBeNull()
    expect(p.statusOf(A, settled, after)).toEqual(['final', 'final'])
  }, 60_000)

  it('a service that signs two histories splits two devices: neither takes back what it called final, and both name the service', async () => {
    const p = await shared('admin', withService), { A } = p
    p.signing.service = false
    await p.B.close()
    // The service shows B the write only after B closed its window
    const at = p.clock.t, { id } = await A.write('t', 'add', null)
    await A.caughtUp()
    p.clock.t += 5
    await A.session.publishAnchors()
    await A.caughtUp()
    const taken = await signs(p, p.service, 'app', p.clock.t, [[id, at]])
    p.clock.t += 2 * SLACK
    const left = await signs(p, p.service, 'app', p.clock.t)
    await p.host.putAnchors(p.genesis.logId, [await signs(p, p.b, 'app', p.clock.t)])
    const B = await p.open(p.b)
    await B.session.ingestAnchors([left])
    await A.session.ingestAnchors([taken])
    p.clock.t += SLACK + 50
    for (let i = 0; i < 2; i++) for (const app of [A, B]) { await app.caughtUp(); await app.session.publishAnchors(); await app.caughtUp() }
    const seen = [p.statusOf(A, id), p.statusOf(B, id)]
    expect(seen).toEqual([['final'], ['refused']])
    expect([A, B].map(app => app.session.finality('app').equivocations.length)).toEqual([0, 0])
    let told = 0
    for (const app of [A, B]) app.session.onAnchors(domains => { if (domains.includes('app')) told += 1 })
    await A.session.ingestAnchors([left])
    await B.session.ingestAnchors([taken])
    expect(told).toBe(2)
    expect([A, B].map(app => app.session.finality('app').equivocations.map(e => e.signer))).toEqual([[p.service.publicKeyHex], [p.service.publicKeyHex]])
    p.clock.t += SLACK + 50
    for (const app of [A, B]) { await app.caughtUp(); await app.session.publishAnchors(); await app.caughtUp() }
    expect([p.statusOf(A, id), p.statusOf(B, id)]).toEqual(seen)
  }, 60_000)
})
