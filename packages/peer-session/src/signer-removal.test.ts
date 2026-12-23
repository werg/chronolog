/**
 * What becomes of a log's finality when one of its few signers goes (docs/FINALITY.md "Two signers"):
 * two people share a log and one is removed, leaves, or works against the other.
 */
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, deviceSubjectOf, type LogPrincipalIdentity, type SettlementPolicy } from './index.js'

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
  /** Those who are there sign, over a few windows. */
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (let k = 0; k < 3; k++) {
      for (const app of apps) { await app.caughtUp(); await app.session.publishAnchors(); await app.caughtUp() }
      await host.anchor()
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
  return { service, a, b, A, B, host, genesis, clock, now, open, settle, write, statusOf, statements }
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
