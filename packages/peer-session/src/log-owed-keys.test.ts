import { describe, expect, it, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import type { LogApplicationSession } from './log-application.js'
import { admitAs, type AuthorityAssertion } from './datalog-authority.js'
import { LOG_CHANGED_SIGNAL } from './log-session.js'
import { closePagesAfterEach, meshPage, SECRET, type MeshPageOptions, type Page } from './log-peer-mesh-fixture.js'

/**
 * Keys a device owes. Only the owner holds the secret group's key. A second administrator, who holds
 * none, lets a third member into the group: whichever way the owner's device hears of it, the key
 * has to reach the third member, who has no link to anybody.
 */
closePagesAfterEach()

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
