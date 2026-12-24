import { bytesToHex } from '@chronolog/canonical'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import type { LogApplicationSession } from './log-application.js'
import { admitAs, deviceSubjectOf, type AuthorityAssertion } from './datalog-authority.js'
import { LOG_CHANGED_SIGNAL, createLogIdentity } from './log-session.js'
import { closePagesAfterEach, meshPage, SECRET, type MeshPageOptions, type Page } from './log-peer-mesh-fixture.js'

/**
 * Keys a device owes. Only the owner holds the secret group's key. A second administrator, who holds
 * none, lets a third member into the group: whichever way the owner's device hears of it, the key
 * has to reach the third member, who has no link to anybody.
 */
closePagesAfterEach()
afterEach(() => { vi.restoreAllMocks() })

interface Three { readonly page: Page; readonly owner: LogApplicationSession; readonly admin: LogApplicationSession; readonly third: LogApplicationSession }

async function three({ holds = true, ...options }: MeshPageOptions & { readonly holds?: boolean } = {}): Promise<Three> {
  // The service signs the log's statements: a member that signs them itself syncs on every notice
  const page = await meshPage(3, { writers: 0, finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }), ...options })
  await page.apps[2]!.close()
  const third = await page.open(2, false)
  const [owner, admin] = page.apps as [LogApplicationSession, LogApplicationSession]
  await owner.admitMember({ principalHex: admin.publicKeyHex, role: 'admin' })
  if (holds) expect(await owner.session.submitAuthority(reads(admin.publicKeyHex, 'admin'))).toMatchObject({ ok: true })
  for (const app of [owner, admin, third, owner]) await app.sync()
  await expect.poll(() => page.network.links(), { timeout: 30_000 }).toEqual(['0|1'])
  return { page, owner, admin, third }
}

const reads = (principalHex: string, role = 'reader'): AuthorityAssertion[] =>
  admitAs(principalHex, 'reader', undefined, [{ role, target: `keys:${SECRET}` }]).filter(a => a.relation === 'grant' && a.target === `keys:${SECRET}`)
const boxOf = (page: Page, app: LogApplicationSession) => page.service.fetchLockbox(app.logId, SECRET, 1, app.publicKeyHex)
/** Change notices of the service that reach member `i`, or none. */
const deaf = (page: Page, i: number) => { page.gates[i]!.relay = signals => signals.filter(s => s.topic !== LOG_CHANGED_SIGNAL) }
/** The administrator's device gives nobody the key itself. */
const givesNone = (admin: LogApplicationSession) => { vi.spyOn(admin.session, 'getGroupKey').mockReturnValue(null) }

describe('keys a device owes', () => {
  for (const heard of ['before the service\'s notice', 'with no notice at all']) {
    it(`a member let in by somebody else gets its keys when a link says so ${heard}`, async () => {
      const { page, owner, admin, third } = await three()
      givesNone(admin)
      if (heard === 'with no notice at all') deaf(page, 0)
      // The service's statements come over a link too (another member pulled them): its notice then names nothing the owner lacks
      else page.gates[0]!.relay = signals => signals.map(s => s.topic !== LOG_CHANGED_SIGNAL ? s : { ...s, payload: { ...(s.payload as object), statements: false } })
      expect(await admin.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
      await expect.poll(() => owner.holdsGroup(SECRET, third.publicKeyHex), { timeout: 10_000 }).toBe(true)
      await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
      await third.sync()
      expect(third.session.getGroupKey(SECRET, 1)?.epoch).toBe(1)
      expect(owner.status.owedKeys).toEqual([])
    }, 60_000)
  }

  it('gets them too when something else on the device pulled the log', async () => {
    const { page, owner, admin, third } = await three()
    // Neither a notice nor a link: what publishes an exported view syncs the session by itself
    deaf(page, 0)
    await admin.close()
    const apart = await page.open(1, false)
    givesNone(apart)
    expect(await apart.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
    expect(owner.holdsGroup(SECRET, third.publicKeyHex)).toBe(false)
    await owner.session.syncWithHost()
    await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
  }, 60_000)

  it('gets them when the device let it in by a bare entry of its own', async () => {
    const { page, owner, third } = await three()
    deaf(page, 0)
    expect(await owner.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
    await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
  }, 60_000)

  it('a delivery nobody answers holds up neither linked members nor the next delivery', async () => {
    const { page, owner, admin, third } = await three({ holds: false })
    expect(admin.session.getGroupKey(SECRET, 1)).toBeNull()
    const ask = vi.spyOn(page.service, 'lockboxPresence').mockImplementation(() => new Promise(() => undefined))
    void owner.grant({ subject: third.publicKeyHex, role: 'reader', target: `keys:${SECRET}` }).catch(() => undefined)
    await expect.poll(() => ask.mock.calls.length, { timeout: 10_000 }).toBeGreaterThan(0)
    expect(await owner.session.submitAuthority(reads(admin.publicKeyHex))).toMatchObject({ ok: true })
    await expect.poll(() => admin.session.getGroupKey(SECRET, 1)?.epoch, { timeout: 10_000 }).toBe(1)
    expect(await boxOf(page, third)).toBeNull()
    ask.mockRestore()
    await owner.sync()
    expect(await boxOf(page, third)).not.toBeNull()
    expect(owner.status.owedKeys).toEqual([])
  }, 90_000)

  it('says what it owes while the service does not take it, does the rest of its work, and delivers by itself', async () => {
    const { page, owner, third } = await three({ syncIntervalMs: 100 })
    const store = vi.spyOn(page.service, 'storeLockboxes').mockRejectedValue(new Error('SERVICE_BUSY'))
    const seen: (typeof owner.status.owedKeys)[] = []
    owner.onStatus(status => seen.push(status.owedKeys))
    expect(await owner.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
    await expect.poll(() => owner.status, { timeout: 10_000 }).toMatchObject({
      owedKeys: [{ group: SECRET, epoch: 1, principalHex: third.publicKeyHex }], syncError: 'SERVICE_BUSY',
    })
    expect(seen.some(owed => owed.length === 1)).toBe(true)
    await owner.write('feed', 'add', 'meanwhile')
    await owner.sync()
    expect(owner.status.pendingOperations).toBe(0)
    store.mockRestore()
    await expect.poll(() => boxOf(page, third), { timeout: 20_000 }).not.toBeNull()
    await expect.poll(() => owner.status, { timeout: 10_000 }).toMatchObject({ owedKeys: [], syncError: null })
  }, 60_000)

  it('a member whose wrap key is none keeps nobody else from a key, nor the group from a new one', async () => {
    const { page, owner, admin, third } = await three({ holds: false })
    // A member's own device names whatever it likes
    expect(await third.session.submitAuthority([{ relation: 'wrap_key', wrapKeyHex: 'f'.repeat(2368) }])).toMatchObject({ ok: true })
    await third.close()
    await owner.sync()
    await owner.grant({ subject: third.publicKeyHex, role: 'reader', target: `keys:${SECRET}` })
    await owner.grant({ subject: admin.publicKeyHex, role: 'reader', target: `keys:${SECRET}` })
    expect(await boxOf(page, admin)).not.toBeNull()
    expect(owner.status.owedKeys).toEqual([])
    const dropped = page.identities[1]!
    await owner.revokeGrant({ subject: dropped.publicKeyHex, role: 'reader', target: `keys:${SECRET}` })
    expect(owner.session.getGroupKey(SECRET)?.epoch).toBe(2)
  }, 60_000)

  /** `n` administrators online who all hold the key, and one more member who is let in from outside the mesh. */
  async function several(n: number) {
    const page = await meshPage(n + 2, { writers: n - 1, finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }) })
    await page.apps[n]!.close(); await page.apps[n + 1]!.close()
    const admins = page.apps.slice(0, n)
    for (const app of admins.slice(1)) await admins[0]!.admitMember({ principalHex: app.publicKeyHex, role: 'admin' })
    // Lets the new member in, holds no key, and is linked to nobody
    await admins[0]!.admitMember({ principalHex: page.identities[n]!.publicKeyHex, role: 'admin' })
    // The group's inheritance cut: who gives access to it, or starts its next epoch, holds a role there
    for (let i = 1; i <= n; i++) expect(await admins[0]!.session.submitAuthority(reads(page.identities[i]!.publicKeyHex, 'admin'))).toMatchObject({ ok: true })
    const apart = await page.open(n, false), third = await page.open(n + 1, false)
    for (const app of admins) await app.sync()
    await expect.poll(() => admins.every(app => app.presence.online().length === n - 1), { timeout: 30_000 }).toBe(true)
    givesNone(apart)
    // What setting up owes is done
    await new Promise(resolve => setTimeout(resolve, 2_500))
    for (const app of admins) expect(app.status.owedKeys).toEqual([])
    const order = [...admins].sort((a, b) => (a.publicKeyHex < b.publicKeyHex ? -1 : 1))
    const from = page.gates.map(g => g.requests.length)
    const asked = (app: LogApplicationSession, method: string) => { const i = page.apps.indexOf(app); return page.gates[i]!.requests.slice(from[i]).filter(r => r === method).length }
    return { page, apart, third, order, asked }
  }

  it('of several devices online that owe the same key, one delivers it and the others ask nothing', async () => {
    const { page, apart, third, order, asked } = await several(4)
    expect(await apart.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
    await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
    // Past every turn
    await new Promise(resolve => setTimeout(resolve, 7_000))
    expect(order.map(app => asked(app, 'storeLockboxes'))).toEqual([1, 0, 0, 0])
    expect(order.slice(1).map(app => asked(app, 'lockboxPresence'))).toEqual([0, 0, 0])
    for (const app of order) expect(app.status.owedKeys).toEqual([])
  }, 90_000)

  it('the next in line delivers when the first does not', async () => {
    const { page, apart, third, order, asked } = await several(3)
    givesNone(order[0]!)
    expect(await apart.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
    await expect.poll(() => boxOf(page, third), { timeout: 15_000 }).not.toBeNull()
    await new Promise(resolve => setTimeout(resolve, 4_000))
    expect(order.map(app => asked(app, 'storeLockboxes'))).toEqual([0, 1, 0])
  }, 90_000)

  /**
   * The owner's device, which nobody's presence reaches (chance says when its turn is), and a second
   * administrator without a link who lets others in. The secret group is at its second epoch.
   */
  async function alone() {
    const { page, owner, admin, third } = await three()
    const gone = createLogIdentity().publicKeyHex
    await owner.admitMember({ principalHex: gone, role: 'reader' })
    await owner.grant({ subject: gone, role: 'reader', target: `keys:${SECRET}` })
    await owner.revokeGrant({ subject: gone, role: 'reader', target: `keys:${SECRET}` })
    expect(owner.session.getGroupKey(SECRET)?.epoch).toBe(2)
    await admin.close()
    const apart = await page.open(1, false)
    givesNone(apart)
    await expect.poll(() => [page.network.links(), owner.presence.online()], { timeout: 30_000 }).toEqual([[], []])
    // What setting up owes is done
    await new Promise(resolve => setTimeout(resolve, 1_500))
    expect(owner.status.owedKeys).toEqual([])
    return { page, owner, apart, third }
  }

  it('a member gets the keys of every epoch at once, not the newest one first', async () => {
    const { page, apart, third } = await alone()
    const stored = vi.spyOn(page.service, 'storeLockboxes')
    // Whatever draws its turn later comes sooner
    let draw = 1
    vi.spyOn(Math, 'random').mockImplementation(() => (draw = draw > 0.1 ? draw - 0.05 : 0.95))
    expect(await apart.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
    await expect.poll(() => page.service.fetchLockbox(third.logId, SECRET, 2, third.publicKeyHex), { timeout: 10_000 }).not.toBeNull()
    expect(await boxOf(page, third)).not.toBeNull()
    expect(stored).toHaveBeenCalledTimes(1)
  }, 90_000)

  it('delivers when its turn comes while its sync still runs', async () => {
    const { page, owner, apart, third } = await alone()
    // No later notice gives it another reason to look
    page.gates[0]!.relay = signals => signals.map(s => s.topic !== LOG_CHANGED_SIGNAL ? s : { ...s, payload: { ...(s.payload as object), statements: false } })
    vi.spyOn(Math, 'random').mockReturnValue(0.2)
    const fetchKeys = owner.session.fetchGroupKeys.bind(owner.session)
    vi.spyOn(owner.session, 'fetchGroupKeys').mockImplementation(async () => { await new Promise(resolve => setTimeout(resolve, 1_000)); return fetchKeys() })
    expect(await apart.session.submitAuthority(reads(third.publicKeyHex))).toMatchObject({ ok: true })
    await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
  }, 90_000)

  it('of several devices online, one starts the next epoch of a group a member left', async () => {
    const { page, apart, third, order, asked } = await several(4)
    await order[0]!.grant({ subject: third.publicKeyHex, role: 'reader', target: `keys:${SECRET}` })
    await new Promise(resolve => setTimeout(resolve, 2_500))
    const before = order.map(app => asked(app, 'submitAuthorityFact'))
    expect(await apart.session.submitAuthority([{ relation: 'revoke_grant', subject: deviceSubjectOf(third.publicKeyHex), role: 'reader', target: `keys:${SECRET}` }])).toMatchObject({ ok: true })
    await expect.poll(() => order.map(app => app.session.getGroupKey(SECRET)?.epoch), { timeout: 20_000 }).toEqual([2, 2, 2, 2])
    await new Promise(resolve => setTimeout(resolve, 6_500))
    expect(order.map((app, i) => asked(app, 'submitAuthorityFact') - before[i]!)).toEqual([1, 0, 0, 0])
    expect((await page.service.fetchLockbox(third.logId, SECRET, 2, third.publicKeyHex))).toBeNull()
  }, 90_000)

  it('a member asks for its key when a link says it may read, though the service told of the lockbox before that', async () => {
    const { page, owner, admin } = await three({ holds: false })
    await admin.sync()
    // The page hears first that a lockbox was stored, then over the link what it is for; no key comes over the link
    vi.spyOn(admin.session, 'ingestPeerLockboxes').mockResolvedValue({ opened: 0, rejected: 0 })
    page.gates[1]!.relay = signals => signals.map(s => s.topic !== LOG_CHANGED_SIGNAL ? s : { ...s, payload: { ...(s.payload as object), statements: false, entries: [], sealed: undefined } })
    expect(admin.session.getGroupKey(SECRET, 1)).toBeNull()
    await owner.grant({ subject: admin.publicKeyHex, role: 'reader', target: `keys:${SECRET}` })
    await expect.poll(() => admin.session.getGroupKey(SECRET, 1)?.epoch, { timeout: 10_000 }).toBe(1)
  }, 60_000)

  it('an open page of a hundred members asks the service nothing when somebody writes', async () => {
    const page = await meshPage(2, { finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }) })
    const [owner, writer] = page.apps as [LogApplicationSession, LogApplicationSession]
    // Each may read the secret group and has a wrap key: a key the owner could owe it
    for (let i = 0; i < 98; i++) {
      const member = createLogIdentity()
      await owner.admitMember({ principalHex: member.publicKeyHex, role: 'writer', wrapKeyHex: bytesToHex(member.wrapPublicKey) })
      expect(await owner.session.submitAuthority(reads(member.publicKeyHex))).toMatchObject({ ok: true })
    }
    await owner.sync(); await writer.sync(); await owner.sync()
    expect(owner.members().filter(m => m.wrapKey && owner.holdsGroup(SECRET, m.principalHex))).toHaveLength(100)
    await expect.poll(() => page.network.links(), { timeout: 30_000 }).toEqual(['0|1'])
    // The service's own statements come later and are pulled whoever wrote: here only the write counts
    page.gates[0]!.relay = signals => signals.map(s => s.topic !== LOG_CHANGED_SIGNAL ? s : { ...s, payload: { ...(s.payload as object), statements: false } })
    await new Promise(resolve => setTimeout(resolve, 3_000))
    await owner.sync()
    const before = page.gates[0]!.requests.length, looked = vi.spyOn(owner.session, 'lockboxPresence')
    for (let i = 0; i < 5; i++) await writer.write('feed', 'add', `line ${i}`)
    await expect.poll(async () => (await owner.query<unknown[]>('feed', null)).length, { timeout: 10_000 }).toBe(5)
    await new Promise(resolve => setTimeout(resolve, 3_000))
    expect(page.gates[0]!.requests.slice(before).filter(r => r !== 'relaySignalFrame')).toEqual([])
    // Nor does a sync ask about keys nobody lacks
    await owner.sync()
    expect(looked.mock.calls.filter(([wanted]) => wanted.length > 0)).toEqual([])
  }, 120_000)

  it('asks nothing more after its own grant, nor after a rotation', async () => {
    const { page, owner, third } = await three()
    // The notice of the service's own statements would make it sync
    deaf(page, 0)
    const asked = async (work: () => Promise<void>) => {
      await work()
      const before = page.gates[0]!.requests.length
      await new Promise(resolve => setTimeout(resolve, 1_500))
      return page.gates[0]!.requests.slice(before).filter(r => r !== 'relaySignalFrame')
    }
    const access = { subject: third.publicKeyHex, role: 'reader', target: `keys:${SECRET}` }
    expect(await asked(() => owner.grant(access))).toEqual([])
    const before = page.gates[0]!.requests.length
    expect(await asked(() => owner.revokeGrant(access))).toEqual([])
    expect(owner.session.getGroupKey(SECRET)?.epoch).toBe(2)
    await owner.sync()
    // It stored the lockboxes of the new epoch itself
    expect(page.gates[0]!.requests.slice(before)).not.toContain('lockboxPresence')
  }, 60_000)
})
