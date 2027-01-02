import { bytesToHex } from '@chronolog/canonical'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import type { LogApplicationSession } from './log-application.js'
import { deviceSubjectOf } from './authority-values.js'
import { signHostRequest } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { LOG_CHANGED_SIGNAL, createLogIdentity, type LogChangeNotice } from './log-session.js'
import { epochNo, keyNo } from './log-testing.js'
import { closePagesAfterEach, meshPage, SECRET, type MeshPageOptions, type Page } from './log-peer-mesh-fixture.js'
import { endGiven, ending, grant } from './authority-page.fixture.js'

/**
 * Keys a device owes. Only the owner holds the secret group's key. A second administrator, who holds
 * none, lets a third member into the group: whichever way the owner's device hears of it, the key
 * has to reach the third member, who has no link to anybody.
 */
closePagesAfterEach()
afterEach(() => { vi.restoreAllMocks() })

interface Three { readonly page: Page; readonly owner: LogApplicationSession; readonly admin: LogApplicationSession; readonly third: LogApplicationSession }

async function three({ holds = true, ...options }: MeshPageOptions & { readonly holds?: boolean } = {}): Promise<Three> {
  // The service gives the log's votes: a member that votes itself syncs on every notice
  const page = await meshPage(3, { writers: 0, finality: service => notaryPolicy(service.info().voterId, { quietMs: 300, intervalMs: 0 }), ...options })
  await page.apps[2]!.close()
  const third = await page.open(2, false)
  const [owner, admin] = page.apps as [LogApplicationSession, LogApplicationSession]
  await owner.admit({ key: admin.id, gives: [{ may: ['role:admin'] }] })
  if (holds) expect(await owner.session.submitAuthority(reads(admin.id, 'admin'))).toMatchObject({ ok: true })
  for (const app of [owner, admin, third, owner]) await app.sync()
  await expect.poll(() => page.network.links(), { timeout: 30_000 }).toEqual(['0|1'])
  return { page, owner, admin, third }
}

const reads = (principalHex: string, role = 'reader'): AuthorityAssertion[] => [grant(deviceSubjectOf(principalHex), role, `keys:${SECRET}`)]
const boxOf = (page: Page, app: LogApplicationSession, epoch = 1) => page.service.fetchLockbox(app.logId, signHostRequest({ to: page.service.address, logId: app.logId, signer: app.identity, action: 'fetch_lockbox', body: { group: SECRET, epoch: epochNo(page.apps[0]!.session, SECRET, epoch), recipientHex: app.id }, issuedAtMs: Date.now() }))
/** The number of the newest epoch whose key a member has. */
const heldNo = (app: LogApplicationSession) => [2, 1].find(n => keyNo(app.session, SECRET, n) !== null) ?? 0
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
      // The service's votes come over a link too (another member pulled them): its notice then names nothing the owner lacks
      else page.gates[0]!.relay = signals => signals.map(s => s.topic !== LOG_CHANGED_SIGNAL ? s : { ...s, payload: { ...(s.payload as object), votes: undefined, entries: [], sealed: undefined } })
      expect(await admin.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
      await expect.poll(() => owner.holdsGroup(SECRET, third.id), { timeout: 10_000 }).toBe(true)
      await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
      await third.sync()
      expect(heldNo(third)).toBe(1)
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
    expect(await apart.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
    expect(owner.holdsGroup(SECRET, third.id)).toBe(false)
    await owner.session.syncWithHost()
    await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
  }, 60_000)

  it('gets them when the device let it in by a bare entry of its own', async () => {
    const { page, owner, third } = await three()
    deaf(page, 0)
    expect(await owner.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
    await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
  }, 60_000)

  it('a delivery nobody answers holds up neither linked members nor the next delivery', async () => {
    const { page, owner, admin, third } = await three({ holds: false })
    expect(admin.session.getGroupKey(SECRET)).toBeNull()
    const ask = vi.spyOn(page.service, 'lockboxPresence').mockImplementation(() => new Promise(() => undefined))
    void owner.give({ who: third.id, may: ['role:reader'], at: `keys ${SECRET}` }).catch(() => undefined)
    await expect.poll(() => ask.mock.calls.length, { timeout: 10_000 }).toBeGreaterThan(0)
    expect(await owner.session.submitAuthority(reads(admin.id))).toMatchObject({ ok: true })
    await expect.poll(() => heldNo(admin), { timeout: 10_000 }).toBe(1)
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
    expect(await owner.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
    await expect.poll(() => owner.status, { timeout: 10_000 }).toMatchObject({
      owedKeys: [{ group: SECRET, epoch: epochNo(owner.session, SECRET, 1), principalHex: third.id }], syncError: 'SERVICE_BUSY',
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
    await owner.give({ who: third.id, may: ['role:reader'], at: `keys ${SECRET}` })
    await owner.give({ who: admin.id, may: ['role:reader'], at: `keys ${SECRET}` })
    expect(await boxOf(page, admin)).not.toBeNull()
    expect(owner.status.owedKeys).toEqual([])
    const dropped = page.identities[1]!
    await endGiven(owner, { who: dropped.id, may: ['role:reader'], at: `keys ${SECRET}` })
    expect(heldNo(owner)).toBe(2)
  }, 60_000)

  /** `n` administrators online who all hold the key, and one more member who is let in from outside the mesh. */
  async function several(n: number) {
    const page = await meshPage(n + 2, { writers: n - 1, finality: service => notaryPolicy(service.info().voterId, { quietMs: 300, intervalMs: 0 }) })
    await page.apps[n]!.close(); await page.apps[n + 1]!.close()
    const admins = page.apps.slice(0, n)
    for (const app of admins.slice(1)) await admins[0]!.admit({ key: app.id, gives: [{ may: ['role:admin'] }] })
    // Lets the new member in, holds no key, and is linked to nobody
    await admins[0]!.admit({ key: page.identities[n]!.id, gives: [{ may: ['role:admin'] }] })
    // The group's inheritance cut: who gives access to it, or starts its next epoch, holds a role there
    for (let i = 1; i <= n; i++) expect(await admins[0]!.session.submitAuthority(reads(page.identities[i]!.id, 'admin'))).toMatchObject({ ok: true })
    const apart = await page.open(n, false), third = await page.open(n + 1, false)
    for (const app of admins) await app.sync()
    await expect.poll(() => admins.every(app => app.presence.online().length === n - 1), { timeout: 30_000 }).toBe(true)
    givesNone(apart)
    // What setting up owes is done
    await new Promise(resolve => setTimeout(resolve, 2_500))
    for (const app of admins) expect(app.status.owedKeys).toEqual([])
    const order = [...admins].sort((a, b) => (a.id < b.id ? -1 : 1))
    const from = page.gates.map(g => g.requests.length)
    const asked = (app: LogApplicationSession, method: string) => { const i = page.apps.indexOf(app); return page.gates[i]!.requests.slice(from[i]).filter(r => r === method).length }
    return { page, apart, third, order, asked }
  }

  it('of several devices online that owe the same key, one delivers it and the others ask nothing', async () => {
    const { page, apart, third, order, asked } = await several(4)
    expect(await apart.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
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
    expect(await apart.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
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
    const { id: gone, publicKeyHex } = createLogIdentity()
    await owner.admit({ key: publicKeyHex, gives: [{ may: ['role:reader'] }] })
    await owner.give({ who: gone, may: ['role:reader'], at: `keys ${SECRET}` })
    await endGiven(owner, { who: gone, may: ['role:reader'], at: `keys ${SECRET}` })
    expect(heldNo(owner)).toBe(2)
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
    expect(await apart.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
    await expect.poll(() => boxOf(page, third, 2), { timeout: 10_000 }).not.toBeNull()
    expect(await boxOf(page, third)).not.toBeNull()
    expect(stored).toHaveBeenCalledTimes(1)
  }, 90_000)

  it('delivers when its turn comes while its sync still runs', async () => {
    const { page, owner, apart, third } = await alone()
    // It hears of this alone: no later notice gives it another reason to look
    let heard = 0
    page.gates[0]!.relay = signals => signals.filter(s => s.topic !== LOG_CHANGED_SIGNAL || heard++ === 0)
    vi.spyOn(Math, 'random').mockReturnValue(0.2)
    const fetchKeys = owner.session.fetchGroupKeys.bind(owner.session)
    vi.spyOn(owner.session, 'fetchGroupKeys').mockImplementation(async () => { await new Promise(resolve => setTimeout(resolve, 1_000)); return fetchKeys() })
    expect(await apart.session.submitAuthority(reads(third.id))).toMatchObject({ ok: true })
    await expect.poll(() => boxOf(page, third), { timeout: 10_000 }).not.toBeNull()
  }, 90_000)

  it('of several devices online, one starts the next epoch of a group a member left', async () => {
    const { page, apart, third, order } = await several(4)
    await order[0]!.give({ who: third.id, may: ['role:reader'], at: `keys ${SECRET}` })
    await new Promise(resolve => setTimeout(resolve, 2_500))
    // (whoever ends a power names it, so they have to have heard of it)
    await apart.sync()
    expect(await apart.session.submitAuthority(ending(apart.session.authority!.latest().registers, deviceSubjectOf(third.id), 'reader', `keys:${SECRET}`))).toMatchObject({ ok: true })
    await expect.poll(() => order.map(app => heldNo(app)), { timeout: 20_000 }).toEqual([2, 2, 2, 2])
    await new Promise(resolve => setTimeout(resolve, 6_500))
    // Two that start one at once would each add theirs
    expect(order.map(app => app.session.authority!.latest().registers.groups.get(SECRET)!.epochs.size)).toEqual([2, 2, 2, 2])
    expect(await boxOf(page, third, 2)).toBeNull()
  }, 90_000)

  it('a member asks for its key when a link says it may read, though the service told of the lockbox before that', async () => {
    const { page, owner, admin } = await three({ holds: false })
    await admin.sync()
    // The page hears first that a lockbox was stored, then over the link what it is for; no key comes over the link
    vi.spyOn(admin.session, 'ingestPeerLockboxes').mockResolvedValue({ opened: 0, rejected: 0 })
    page.gates[1]!.relay = signals => signals.map(s => s.topic !== LOG_CHANGED_SIGNAL ? s : { ...s, payload: { ...(s.payload as object), votes: undefined, entries: [], sealed: undefined } })
    expect(admin.session.getGroupKey(SECRET)).toBeNull()
    await owner.give({ who: admin.id, may: ['role:reader'], at: `keys ${SECRET}` })
    await expect.poll(() => heldNo(admin), { timeout: 10_000 }).toBe(1)
  }, 60_000)

  it('an open page of a hundred members asks the service nothing when somebody writes', async () => {
    const page = await meshPage(2, { finality: service => notaryPolicy(service.info().voterId, { quietMs: 300, intervalMs: 0 }) })
    const [owner, writer] = page.apps as [LogApplicationSession, LogApplicationSession]
    // Each may read the secret group and has a wrap key: a key the owner could owe it
    for (let i = 0; i < 98; i++) {
      const member = createLogIdentity()
      await owner.admit({ key: member.id, gives: [{ may: ['role:writer'] }], wrapKeyHex: bytesToHex(member.wrapPublicKey) })
      expect(await owner.session.submitAuthority(reads(member.id))).toMatchObject({ ok: true })
    }
    // Its creator gives a log its interpreter, once: that is no part of what a write costs
    await owner.session.carryInterpreter()
    await owner.sync(); await writer.sync(); await owner.sync()
    expect(owner.members().filter(m => m.wrapKey && owner.holdsGroup(SECRET, m.principalHex))).toHaveLength(100)
    await expect.poll(() => page.network.links(), { timeout: 30_000 }).toEqual(['0|1'])
    // The service's own votes come later and are pulled whoever wrote: here only the write counts
    page.gates[0]!.relay = signals => signals.map(s => {
      if (s.topic !== LOG_CHANGED_SIGNAL) return s
      const { mark, entries } = s.payload as LogChangeNotice
      return { ...s, payload: { mark, entries: entries!.filter(tag => writer.session.holdsTag(tag)) } }
    })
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
    const asked = async (work: () => Promise<unknown>) => {
      await work()
      const before = page.gates[0]!.requests.length
      await new Promise(resolve => setTimeout(resolve, 1_500))
      return page.gates[0]!.requests.slice(before).filter(r => r !== 'relaySignalFrame')
    }
    const access = { who: third.id, may: ['role:reader'], at: `keys ${SECRET}` }
    expect(await asked(() => owner.give(access))).toEqual([])
    const before = page.gates[0]!.requests.length
    expect(await asked(() => endGiven(owner, access))).toEqual([])
    expect(heldNo(owner)).toBe(2)
    await owner.sync()
    // It stored the lockboxes of the new epoch itself
    expect(page.gates[0]!.requests.slice(before)).not.toContain('lockboxPresence')
  }, 60_000)
})
