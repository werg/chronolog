/**
 * What becomes of a log's finality when one of its few signers goes (docs/FINALITY.md "Two signers"):
 * two people share a log and one is removed, leaves, or works against the other.
 */
import { bytesToHex } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, deviceSubjectOf, sharedPolicy, type LogPrincipalIdentity, type SettlementPolicy } from './index.js'
import { votesDomain } from './entry-log.js'
import type { GivenEntry } from './log-session-types.js'
import { said, signedVote, votesBy } from './votes.fixture.js'

const SLACK = 1_000, T0 = 1_000_000
const PROGRAM = 'export default { reduce(s, tx) { return { ok: true, state: (s || 0) + 1 } }, query(s) { return s } }'
/** Owners and administrators sign, a majority. */
const byRoles = (): SettlementPolicy => ({ signers: { roles: ['owner', 'admin'] }, quietMs: SLACK, intervalMs: 0 })

/** `a` made the log and admitted `b` (`null`: nobody); both have signed what is there. */
async function shared(role: 'admin' | 'owner' | null, policy: (serviceKey: string) => SettlementPolicy = byRoles) {
  const service = createLogIdentity(), a = createLogIdentity(), b = createLogIdentity(), clock = { t: T0 }, now = () => clock.t
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoVote: false })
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
  const signing = { service: true, byHand: false }
  /** What the service's key signs with a program of its own: a list of all that is new. */
  const byHand = async (app: LogApplicationSession) => {
    for (const domain of [AUTHORITY_DOMAIN, 'app']) {
      const own = votesBy(app.session, domain, service.publicKeyHex), votes = own.map(said), listed = new Set(votes.flatMap(v => v.list.map(l => bytesToHex(l.copy))))
      const closed = Math.max(-1, ...votes.map(v => v.closed ?? -1)), list = app.session.heldEntries(domain)!.map(({ said }) => [said.id, said.head.at!] as const).filter(([id, at]) => at > closed && !listed.has(id))
      const vote = await signedVote(service, { logId: genesis.logId, domain, at: clock.t, after: own.at(-1)?.id, list, closed: clock.t - SLACK })
      await host.submitEntries(genesis.logId, { domain: votesDomain(domain), items: [vote] })
    }
  }
  /** Those who are there sign, over a few windows. */
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (let k = 0; k < 3; k++) {
      for (const app of apps) { await app.caughtUp(); await app.session.publishVotes(); await app.caughtUp() }
      if (signing.service) await host.vote()
      if (signing.byHand) await byHand(A)
      clock.t += SLACK + 50
    }
    for (const app of apps) await app.caughtUp()
  }
  const write = async (app: LogApplicationSession) => { const { id } = await app.write('t', 'add', null); await app.caughtUp(); clock.t += 5; return id }
  const A = await open(a)
  if (role !== null) await A.admitMember({ principalHex: b.id, role })
  const B = role === null ? A : await open(b)
  await settle(A, B)
  const statusOf = (app: LogApplicationSession, ...ids: readonly string[]) => ids.map(id => app.session.factStatus('app', id))
  const votes = (key: string) => [AUTHORITY_DOMAIN, 'app'].flatMap(d => votesBy(A.session, d, key)).length
  return { service, signing, a, b, A, B, host, genesis, clock, now, open, settle, write, statusOf, votes }
}

describe('a signer removed or demoted closes what it signed for', () => {
  it.each([['admin', 'removed'], ['owner', 'removed'], ['admin', 'demoted']] as const)('two sign, and one (%s) is %s: its device, still online, seals the time up to that, and signs no more', async (role, how) => {
    const p = await shared(role), { A, B } = p
    const before = await p.write(A)
    if (how === 'removed') await A.removeDevice(p.b.publicKeyHex)
    else await A.revokeGrant({ subject: deviceSubjectOf(p.b.publicKeyHex), role })
    await A.caughtUp()
    p.clock.t += 5
    const after = await p.write(A), left = p.A.session.knownFact('app', after)!.head.at!
    await p.settle(A, B)
    expect(p.statusOf(A, before, after)).toEqual(['final', 'final'])
    expect(A.session.finality(AUTHORITY_DOMAIN).finalThroughMs).toBeGreaterThanOrEqual(left)
    expect(A.session.finality(AUTHORITY_DOMAIN).signers).toEqual([p.a.id])
    const signed = p.votes(p.b.publicKeyHex)
    for (let i = 0; i < 3; i++) { await p.write(A); await p.settle(A, B) }
    expect(p.votes(p.b.publicKeyHex)).toBe(signed)
    expect(B.session.nextVoteDueAt()).toBeNull()
  }, 60_000)
})

/** What `signer` signs with a program of its own: the next vote after those that the first device knows, listing `list`. */
async function signs(p: Awaited<ReturnType<typeof shared>>, signer: LogPrincipalIdentity, domain: string, atMs: number, list: readonly (readonly [string, number])[] = []) {
  return signedVote(signer, { logId: p.genesis.logId, domain, at: atMs, after: votesBy(p.A.session, domain, signer.publicKeyHex).at(-1)?.id, list, closed: atMs - SLACK })
}
/** Give votes to the service, as a device does. */
const put = (p: Awaited<ReturnType<typeof shared>>, domain: string, items: readonly GivenEntry[]) => p.host.submitEntries(p.genesis.logId, { domain: votesDomain(domain), items })

describe('owners and administrators sign, and a service breaks their ties (`sharedPolicy`)', () => {
  const withService = (key: string) => sharedPolicy(key, { quietMs: SLACK, intervalMs: 0 })
  const roleOf = (app: LogApplicationSession, key: string) => app.members().find(m => m.principalHex === key)?.role ?? null

  it.each([['admin', 'gone'], ['owner', 'gone'], ['admin', 'gone earlier'], ['admin', 'against it'], ['owner', 'against it']] as const)('one of two (%s) is removed, %s: everything turns final without them', async (role, how) => {
    const p = await shared(role, withService), { A, B } = p
    const together = await p.write(A)
    await p.settle(A, B)
    const before = await p.write(A)
    if (how === 'gone earlier') { await p.settle(A); expect(p.statusOf(A, before)).toEqual(['final']) }
    await A.removeDevice(p.b.publicKeyHex)
    await A.caughtUp()
    p.clock.t += 5
    const after = await p.write(A)
    if (how === 'against it') {
      // Two windows late, a vote that lists neither the removal nor the writes
      const late = p.clock.t + 2 * SLACK
      for (const domain of [AUTHORITY_DOMAIN, 'app']) {
        const s = await signs(p, p.b, domain, late)
        await A.session.publishVotes()
        p.clock.t = late
        await A.session.ingestPeerVotes(domain, [s.entry])
        p.clock.t = late - 2 * SLACK
      }
    }
    await p.settle(A)
    expect(p.statusOf(A, together, before, after)).toEqual(['final', 'final', 'final'])
    expect(roleOf(A, p.b.id)).toBeNull()
    expect(A.session.finality(AUTHORITY_DOMAIN).signers).toEqual([p.a.id, p.service.id].sort())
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
    await B.admitMember({ principalHex: c.id, role: 'writer' })
    await p.settle(B)
    await B.removeDevice(c.publicKeyHex)
    const two = await p.write(B)
    await p.settle(B)
    expect(p.statusOf(B, one, two)).toEqual(['final', 'final'])
    expect(roleOf(B, c.id)).toBeNull()
  }, 60_000)

  it('two remove each other at once, the creator gone: one removal counts, the same on both devices', async () => {
    const p = await shared('owner', withService), { A, B } = p, c = createLogIdentity()
    await A.admitMember({ principalHex: c.id, role: 'owner' })
    await p.settle(A, B)
    const C = await p.open(c)
    await p.settle(A, B, C)
    await Promise.allSettled([B.removeDevice(c.publicKeyHex), C.removeDevice(p.b.publicKeyHex)])
    p.clock.t += 5
    await p.settle(B, C)
    await p.settle(B, C)
    const left = [B, C].map(app => [p.b, c].filter(x => roleOf(app, x.id) !== null).length)
    expect(left).toEqual([1, 1])
    const stays = roleOf(B, p.b.id) !== null ? B : C
    expect(roleOf(B, stays.id)).toBe(roleOf(C, stays.id))
    const after = await p.write(stays)
    await p.settle(stays)
    expect(p.statusOf(stays, after)).toEqual(['final'])
  }, 60_000)

  it('a sole owner whose service is gone for good goes on alone, and the service alone decides nothing', async () => {
    const p = await shared(null, withService), { A } = p, w = createLogIdentity()
    await A.admitMember({ principalHex: w.id, role: 'writer' })
    const W = await p.open(w)
    await p.settle(A, W)
    // The owner is away: the service lists the write, and closes its window
    A.setOnline(false)
    const write = await p.write(W)
    for (let i = 0; i < 3; i++) { await p.host.vote(); await W.caughtUp(); p.clock.t += SLACK + 50 }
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
    expect(A.session.finality('app').signers).toContain(next.id)
    // One goes, and the new key signs with the other
    const alone = await p.write(A)
    for (let i = 0; i < 3; i++) {
      await A.session.publishVotes()
      await A.caughtUp()
      for (const domain of [AUTHORITY_DOMAIN, 'app']) {
        const s = await signs(p, next, domain, p.clock.t, domain === 'app' && i === 0 ? [[alone, p.clock.t - 5]] : [])
        await put(p, domain, [s])
      }
      await A.caughtUp()
      p.clock.t += SLACK + 50
    }
    expect(p.statusOf(A, both, alone)).toEqual(['final', 'final'])
  }, 60_000)

  it('a service that sides with the removed one holds the removal off and undoes nothing final; the device says the removal again by itself, and it counts once the service stops', async () => {
    const p = await shared('admin', withService), { A } = p
    const settled = await p.write(A)
    await p.settle(A, p.B)
    const cut = A.session.finality('app').finalThroughMs!
    p.signing.service = false
    await A.removeDevice(p.b.publicKeyHex)
    await A.caughtUp()
    const changes = () => A.session.heldEntries(AUTHORITY_DOMAIN)!.length, before = changes()
    p.clock.t += 2 * SLACK
    for (const domain of [AUTHORITY_DOMAIN, 'app']) await put(p, domain, [await signs(p, p.b, domain, p.clock.t), await signs(p, p.service, domain, p.clock.t)])
    await A.caughtUp()
    // The first came too late, so there is a second
    expect([changes(), roleOf(A, p.b.id)]).toEqual([before + 1, null])
    expect(p.statusOf(A, settled)).toEqual(['final'])
    expect(A.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(cut)
    // It goes on by hand too: what signed beside it has ended its own journal's word
    p.signing.byHand = true
    const after = await p.write(A)
    await p.settle(A)
    expect(roleOf(A, p.b.id)).toBeNull()
    expect(p.statusOf(A, settled, after)).toEqual(['final', 'final'])
  }, 60_000)

  it('a service that signs two histories splits two devices: neither takes back what it called final, and both name the service', async () => {
    const p = await shared('admin', withService), { A, B } = p
    p.signing.service = false
    B.setOnline(false)
    // The service shows B the write only after B closed its window, over one of its own
    const at = p.clock.t, { id } = await A.write('t', 'add', null)
    await A.caughtUp()
    p.clock.t += 5
    await A.session.publishVotes()
    await A.caughtUp()
    await B.write('t', 'add', null)
    await B.session.publishVotes()
    const taken = await signs(p, p.service, 'app', p.clock.t, [[id, at]])
    p.clock.t += 2 * SLACK
    const left = await signs(p, p.service, 'app', p.clock.t)
    await B.session.publishVotes()
    B.setOnline(true)
    await B.session.ingestPeerVotes('app', [left.entry])
    await A.session.ingestPeerVotes('app', [taken.entry])
    p.clock.t += SLACK + 50
    for (let i = 0; i < 2; i++) for (const app of [A, B]) { await app.caughtUp(); await app.session.publishVotes(); await app.caughtUp() }
    const seen = [p.statusOf(A, id), p.statusOf(B, id)]
    expect(seen).toEqual([['final'], ['refused']])
    expect([A, B].map(app => app.session.finality('app').forks.length)).toEqual([0, 0])
    let told = 0
    for (const app of [A, B]) app.session.onVotes(domain => { if (domain === 'app') told += 1 })
    await A.session.ingestPeerVotes('app', [left.entry])
    await B.session.ingestPeerVotes('app', [taken.entry])
    expect(told).toBe(2)
    expect([A, B].map(app => app.session.finality('app').forks.map(f => f.by))).toEqual([[p.service.id], [p.service.id]])
    p.clock.t += SLACK + 50
    for (const app of [A, B]) { await app.caughtUp(); await app.session.publishVotes(); await app.caughtUp() }
    expect([p.statusOf(A, id), p.statusOf(B, id)]).toEqual(seen)
  }, 60_000)
})
