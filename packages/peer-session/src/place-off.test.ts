/**
 * What a page still does while its service answers nobody and its devices are linked: every change goes from
 * device to device, provisional at first, and the votes of those who sign for the log make it final, once the
 * service has been silent for a while (`SERVICE_SILENT_MS`).
 */
import { utf8 } from '@chronolog/canonical'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { SERVICE_SILENT_MS, type LogApplicationSession } from './log-application.js'
import { closePagesAfterEach, meshPage, query, SECRET, type Page } from './log-peer-mesh-fixture.js'
import { createLogIdentity, openGroupLockbox } from './log-session.js'
import { keptLockbox, keyNo } from './log-testing.js'

closePagesAfterEach()

const SOON = { timeout: 15_000, interval: 50 }, LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
const pages: Page[] = [], passed = { ms: 0 }
beforeEach(() => { passed.ms = 0 })
afterEach(() => { for (const page of pages.splice(0)) for (const gate of page.gates) gate.off = false })

/** A service out of reach refuses at once, or lets each call hang: here for longer than those who sign leave a time open. */
let failsAfterMs = 0
/** An owner and writers, all linked; then the service is out of reach for everybody. */
async function linked(n = 4, closed = false): Promise<Page> {
  const page = await meshPage(n, { passed, closed, writers: n - 1, finality: () => ({ signers: { roles: ['owner', 'admin'] }, quorum: 'majority', quietMs: 1_500, intervalMs: 0 }) })
  pages.push(page)
  await expect.poll(() => page.network.links().length, { timeout: 30_000, interval: 100 }).toBe(n * (n - 1) / 2)
  // Everybody has everybody's wrap key and is done with what the service brought
  await expect.poll(async () => { await Promise.all(page.apps.map(app => app.sync())); return page.apps.map(app => app.session.authority!.latest().registers.wrapKeys.size) }, SOON).toEqual(page.apps.map(() => n))
  await Promise.all(page.apps.map(app => app.sync()))
  for (const gate of page.gates) Object.assign(gate, { off: true, failsAfterMs })
  return page
}
const registers = (app: LogApplicationSession) => app.session.authority!.latest().registers
const tries = (page: Page) => Promise.all(page.apps.map(app => app.sync().catch(() => undefined)))
/** Everybody has asked the service in vain, and goes on asking until it has been silent for long enough. */
const silent = async (page: Page) => { await tries(page); passed.ms += SERVICE_SILENT_MS }
/** The authority's changes this device has seen become final on it, by the votes alone. */
const settled = async (page: Page, app: LogApplicationSession) => {
  const atMs = registers(app).timeMs
  expect(app.finality(AUTHORITY_DOMAIN).finalThroughMs ?? 0).toBeLessThan(atMs)
  await silent(page)
  await expect.poll(async () => { await tries(page); return app.finality(AUTHORITY_DOMAIN).finalThroughMs ?? 0 }, SOON).toBeGreaterThanOrEqual(atMs)
}

describe.each([['refuses at once', 0], ['hangs', 2_200]])('no service, devices linked: it %s', (_, ms) => {
  beforeEach(() => { failsAfterMs = ms })

  it('a write, open or private, reaches the others and becomes final', async () => {
    const page = await linked()
    await page.apps[1]!.write('feed', 'say', 'hello')
    const { id } = await page.apps[1]!.write('notes', 'say', 'secret')
    for (const app of [page.apps[0]!, page.apps[2]!]) {
      await expect.poll(() => query(app, 'feed'), SOON).toHaveLength(1)
      await expect.poll(() => query(app, 'notes'), SOON).toHaveLength(1)
    }
    await silent(page)
    await expect.poll(async () => { await tries(page); return page.apps[2]!.factStatus(id, 'secret') }, SOON).toBe('final')
  }, 60_000)

  it('somebody gets another role', async () => {
    const page = await linked(), role = { subject: page.identities[3]!.id, role: 'reader', target: 'topic:new' }
    await page.apps[0]!.grant(role)
    for (const app of page.apps) await expect.poll(() => [...registers(app).grants.values()].some(g => g.target === role.target), SOON).toBe(true)
    await settled(page, page.apps[1]!)
  }, 60_000)

  it('a device is let in', async () => {
    const page = await linked(), other = createLogIdentity()
    await page.apps[0]!.admitMember({ principalHex: other.id, role: 'writer' })
    for (const app of page.apps) await expect.poll(() => app.isWriter(other.id), SOON).toBe(true)
  }, 60_000)

  it('a device is removed: the others go on under a new key, which it never gets', async () => {
    const page = await linked(), gone = page.identities[2]!.id
    await page.apps[0]!.removeDevice(gone)
    for (const i of [0, 1, 3]) await expect.poll(() => registers(page.apps[i]!).revoked.has(gone), SOON).toBe(true)
    await expect.poll(() => keyNo(page.apps[1]!.session, SECRET, 2), SOON).not.toBeNull()
    await page.apps[1]!.write('notes', 'say', 'without them')
    await expect.poll(() => query(page.apps[0]!, 'notes'), SOON).toHaveLength(1)
    await settled(page, page.apps[1]!)
    expect(keyNo(page.apps[2]!.session, SECRET, 2)).toBeNull()
  }, 60_000)

  it('the removed device hears of it from those it was linked to', async () => {
    // Where some of a page is public anybody may read its rights, where none is only its members
    for (const closed of [false, true]) {
      const page = await linked(4, closed), gone = page.identities[2]!.id
      await page.apps[0]!.removeDevice(gone)
      await expect.poll(() => registers(page.apps[2]!).revoked.has(gone), SOON).toBe(true)
      expect(page.apps[2]!.isReader()).toBe(false)
      expect(page.apps[2]!.status.standing?.removed).toBe(closed ? true : undefined)
      // That was the last it heard
      await page.apps[0]!.write('feed', 'say', 'without them')
      await expect.poll(() => query(page.apps[1]!, 'feed'), SOON).toHaveLength(1)
      await new Promise(resolve => setTimeout(resolve, 1_500))
      expect(page.apps[2]!.peers.list()).toEqual([])
      expect(await query(page.apps[2]!, 'feed').catch(() => [])).toEqual([])
    }
  }, 60_000)

  it('a program is bound to a new topic, and written to by the others', async () => {
    const page = await linked(), module = `cas:sha256-${await page.apps[0]!.cas.put(utf8(LIST), [], 'public')}` as const
    await page.apps[0]!.bindTopic({ domain: 'feed', topic: 'more', module, initialState: [] })
    await expect.poll(() => registers(page.apps[1]!).bindingsOf(['more']).length, SOON).toBe(1)
    await page.apps[1]!.write('more', 'say', 'there')
    await expect.poll(() => query(page.apps[2]!, 'more').catch(() => []), SOON).toHaveLength(1)
  }, 60_000)

  it('a keyring is enrolled with all keys, and opens the page on the device that has it', async () => {
    const page = await linked(), keyring = createLogIdentity()
    // The answer says that it is of no use elsewhere yet
    expect(await page.apps[0]!.enrollKeyring(keyring, { scope: 'recovery' })).toMatchObject({ created: true, sent: false })
    await page.apps[0]!.grant({ subject: keyring.id, role: 'reader', target: `keys:${SECRET}` })
    await expect.poll(() => page.apps[1]!.keyrings({ scope: 'recovery' }).length, SOON).toBe(1)
    for (const gate of page.gates) gate.off = false
    await page.apps[0]!.sync()
    expect((await openGroupLockbox({ logId: page.apps[0]!.logId, identity: keyring, lockbox: (await keptLockbox(page.service, page.apps[0]!.logId, SECRET, 1, keyring.id, keyring))! })).epochKey).toEqual(page.secretKey)
  }, 60_000)

  it('a keyring says something for itself', async () => {
    const page = await linked(), keyring = createLogIdentity(), mine = Buffer.from(keyring.wrapPublicKey).toString('hex')
    await page.apps[0]!.admitMember({ principalHex: keyring.id, role: 'reader', keyringScope: 'recovery' })
    expect((await page.apps[0]!.session.submitAuthorityAs(keyring, [{ relation: 'wrap_key', wrapKeyHex: mine }])).ok).toBe(true)
    await expect.poll(() => registers(page.apps[1]!).wrapKeys.get(keyring.id), SOON).toBe(mine)
  }, 60_000)

  it('a request that fails now and then makes no signer go on alone: what others gave the service meanwhile isn\'t late', async () => {
    const page = await linked(3), [owner, , writer] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    // The third has no links any more: what it writes comes through the service alone
    for (const gate of page.gates) gate.off = false
    await writer.close()
    const alone = await page.open(2, false), through = () => owner.finality('feed').finalThroughMs ?? 0
    await owner.sync()
    for (let i = 0; i < 4; i++) {
      const writtenMs = Date.now() + passed.ms, { id } = await alone.write('feed', 'say', `at the service ${i}`)
      await alone.sync()
      // Its one request fails, and the time in which that was written could be closed: it isn't
      page.gates[0]!.off = true
      passed.ms += 5_000
      await owner.sync().catch(() => undefined)
      expect(through()).toBeLessThan(writtenMs)
      page.gates[0]!.off = false
      await expect.poll(async () => { await owner.sync(); await alone.sync(); return alone.factStatus(id, 'feed') }, SOON).toBe('final')
      // An answer in between starts the count anew
      passed.ms += SERVICE_SILENT_MS - 5_000
    }
    expect(await query(owner, 'feed')).toHaveLength(4)
    // Silent for long, it does go on
    page.gates[0]!.off = true
    await owner.write('feed', 'say', 'alone')
    await owner.sync().catch(() => undefined)
    const last = through()
    passed.ms += SERVICE_SILENT_MS + 5_000
    await expect.poll(async () => { await owner.sync().catch(() => undefined); return through() }, SOON).toBeGreaterThan(last)
  }, 60_000)

  it('a signer who hears from nobody closes no time in which others write', async () => {
    const page = await meshPage(2, { passed, mesh: false, finality: () => ({ signers: { roles: ['owner', 'admin'] }, quorum: 'majority', quietMs: 1_500, intervalMs: 0 }) }), [owner, writer] = page.apps as [LogApplicationSession, LogApplicationSession]
    Object.assign(page.gates[0]!, { off: true, failsAfterMs })
    await owner.write('feed', 'say', 'alone')
    const { id } = await writer.write('feed', 'say', 'meanwhile')
    await writer.sync()
    for (let i = 0; i < 6; i++) { await owner.sync(); passed.ms += SERVICE_SILENT_MS / 3 }
    page.gates[0]!.off = false
    await expect.poll(async () => { await owner.sync(); await writer.sync(); return writer.factStatus(id, 'feed') }, SOON).toBe('final')
  }, 60_000)

  it('what was changed meanwhile is at the service once it answers again', async () => {
    const page = await linked()
    const { id } = await page.apps[1]!.write('feed', 'say', 'hello')
    for (const gate of page.gates) gate.off = false
    await page.apps[1]!.sync()
    expect((await page.service.entriesNamed(page.apps[1]!.logId, 'feed', [id])).entries).toHaveLength(1)
  }, 60_000)
})
