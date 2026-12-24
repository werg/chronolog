/**
 * Somebody is removed by a device that is out of reach. The removal is an entry like any other: written there, passed on
 * later, final by votes. Where it comes too late it is never undone silently: the device writes it again, with a new key.
 */
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { beforeEach, describe, expect, it, onTestFinished } from 'vitest'
import { assertionOf, createAuthorityEntry, AUTHORITY_DOMAIN } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, LogSession, type LogServiceApi } from './log-session.js'
import { give, handIn } from './entries.fixture.js'
import { stateRootOf } from './domain-tree.js'

const GROUP = 'd4'.repeat(32), LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
const SLACK = 1_000, MINUTE = 60_000, HOUR = 60 * MINUTE
/** A service that is out of reach refuses at once, or takes a call and fails it late. */
const OUT = [['refuses at once', 0], ['hangs', 250]] as const
let hangsMs = 0
beforeEach(() => { hangsMs = 0 })

/** Three owners' devices (two of them make a change final), a writer and the one to go, all on a page with a private list. */
async function page() {
  const clock = { t: 1_700_000_000_000 }, now = () => clock.t
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const names = ['ann', 'ben', 'cat', 'writer', 'gone'] as const, who = Object.fromEntries(names.map(n => [n, createLogIdentity()])) as Record<typeof names[number], ReturnType<typeof createLogIdentity>>
  const key = generateEpochKey(), genesis = await createLog(host, {
    creator: who.ann, createdAtMs: clock.t, finality: { signers: { roles: ['owner', 'admin'] }, quorum: 2, quietMs: SLACK, intervalMs: 0 },
    domains: [{ domain: 'open', isDefaultDomain: true, topics: ['open'] }, { domain: 'team', topics: ['team'], privacy: { content: { group: GROUP } } }],
    initialGroups: [groupEpoch(GROUP, key)],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: who.ann, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  setup.setGroupKey(GROUP, key)
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
  for (const domain of ['open', 'team']) expect((await setup.bindTopic({ domain, topic: domain, module, initialState: [] })).ok).toBe(true)
  await setup.close()
  for (const n of names.slice(1)) await admitPrincipal(host, genesis.logId, { admitter: who.ann, principalHex: who[n].id, role: n === 'ben' || n === 'cat' ? 'owner' : 'writer' })
  const off = new Set<string>(), stores = new Map(names.map(n => [n, new MemoryBytesStore()])), apps = {} as Record<typeof names[number], LogApplicationSession>
  const open = async (n: typeof names[number]) => {
    const api = new Proxy(host, { get(target, name) {
      const value = Reflect.get(target, name) as unknown
      return typeof value !== 'function' ? value : async (...args: unknown[]) => { if (off.has(n)) { if (hangsMs > 0) await new Promise(resolve => setTimeout(resolve, hangsMs)); throw new Error('OFFLINE') } return (value as (...a: unknown[]) => unknown).apply(target, args) }
    } }) as unknown as LogServiceApi
    const app = await LogApplicationSession.open({ genesis, identity: who[n], host: api, store: stores.get(n)!, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    return apps[n] = app
  }
  for (const n of names) await open(n)
  apps.ann.session.setGroupKey(GROUP, key)
  /** Everybody who isn't out of reach syncs, a few times over, as `ms` pass. */
  const go = async (ms = 0, rounds = 3) => {
    for (let i = 0; i < rounds; i++) {
      clock.t += Math.ceil(ms / rounds) + 1
      for (const n of names) if (!off.has(n)) await apps[n].caughtUp().catch(() => undefined)
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }
  await go(1_000)
  await go(2 * SLACK, 6)
  const registers = (n: typeof names[number]) => apps[n].session.authority!.latest().registers
  const staying = ['ann', 'ben', 'cat', 'writer'] as const
  return {
    clock, host, who, off, open, apps, stores, go, registers, staying, names,
    /** `from` hands `to` what it has over a link. */
    link: (from: typeof names[number], to: typeof names[number]) => reconcilePeerSessions(apps[from].session, apps[to].session),
    list: async (n: typeof names[number], topic = 'team') => (await apps[n].query<unknown[]>(topic, null)).map(String).sort(),
    /** What the log names as the newest key of the group, on every staying device, each of which holds it; and that whoever is gone doesn't. */
    keyed(gone: readonly (typeof names[number])[] = ['gone'], here: readonly (typeof names[number])[] = staying) {
      const { currentEpoch } = registers(here[0]!).groups.get(GROUP)!
      expect(registers(here[0]!).staleGroups.has(GROUP)).toBe(false)
      for (const n of here) {
        expect(registers(n).groups.get(GROUP)!.currentEpoch, n).toBe(currentEpoch)
        expect(apps[n].session.getGroupKey(GROUP, currentEpoch), `${n} holds the key`).not.toBeNull()
      }
      for (const n of gone) expect(apps[n].session.getGroupKey(GROUP, currentEpoch), `${n} lacks the key`).toBeNull()
    },
    /** The authority is final past `atMs` for them, and `gone` is out in it. */
    out(atMs: number, gone: readonly (typeof names[number])[] = ['gone']) {
      for (const n of staying) {
        if (gone.includes(n)) continue
        for (const g of gone) expect(registers(n).revoked.has(who[g].id), `${n} knows that ${g} is out`).toBe(true)
        expect(apps[n].finality(AUTHORITY_DOMAIN).finalThroughMs!, `final for ${n}`).toBeGreaterThanOrEqual(atMs)
        expect(apps[n].ownChanges(), `${n} is done`).toEqual([])
      }
    },
  }
}

describe.each(OUT)('a removal by a device that is out of reach: the service %s', (_, ms) => {
  beforeEach(() => { hangsMs = ms })

  it('after an hour it takes effect, is shown as waiting until then, and what was written meanwhile stays', async () => {
    const p = await page()
    p.off.add('ann')
    const removed = p.clock.t
    await p.apps.ann.removeDevice(p.who.gone.id)
    // There, it is done, and yet the device says that it isn't for the others
    expect(p.registers('ann').revoked.has(p.who.gone.id)).toBe(true)
    expect(p.apps.ann.ownChanges()).toMatchObject([{ state: 'here', says: expect.arrayContaining([{ relation: 'revoke_device', principalHex: p.who.gone.id }]) as unknown }])
    expect(p.apps.ann.status.ownChanges).toBe(1)
    await p.apps.gone.write('team', 'add', 'by the one to go')
    await p.apps.writer.write('team', 'add', 'by the writer')
    await p.go(HOUR, 8)
    expect(p.registers('ben').revoked.size).toBe(0)
    p.off.delete('ann')
    // Nobody changed a right meanwhile, so its time is open still, and it goes in as it was written
    await p.apps.ann.caughtUp()
    expect(p.apps.ann.ownChanges()).toMatchObject([{ state: 'sent' }])
    await p.go(MINUTE)
    for (const n of p.staying) expect(p.registers(n).revoked.has(p.who.gone.id), n).toBe(true)
    await p.go(2 * SLACK, 6)
    p.out(removed)
    p.keyed()
    await p.apps.writer.write('team', 'add', 'afterwards')
    await p.go(MINUTE)
    for (const n of p.staying) expect(await p.list(n), n).toEqual(['afterwards', 'by the one to go', 'by the writer'])
    expect(await p.list('gone')).not.toContain('afterwards')
  }, 60_000)

  it('also where the device is closed in between', async () => {
    const p = await page()
    p.off.add('ann')
    const removed = p.clock.t
    await p.apps.ann.removeDevice(p.who.gone.id)
    await p.apps.ann.close()
    await p.go(HOUR, 6)
    await p.open('ann')
    expect(p.registers('ann').revoked.has(p.who.gone.id)).toBe(true)
    expect(p.apps.ann.ownChanges()).toHaveLength(1)
    p.off.delete('ann')
    await p.go(MINUTE); await p.go(2 * SLACK, 6)
    p.out(removed)
    p.keyed()
  }, 60_000)

  it('somebody had it, and those who sign refused it as late: it is written again with a new key, and what others wrote under the old one stays', async () => {
    const p = await page()
    for (const n of ['ann', 'writer'] as const) p.off.add(n)
    await p.apps.ann.removeDevice(p.who.gone.id)
    // The writer has it over a link, with the key, and writes under it
    await p.link('ann', 'writer')
    p.apps.writer.session.setGroupKey(GROUP, p.apps.ann.session.getGroupKey(GROUP)!.key)
    expect(p.registers('writer').revoked.has(p.who.gone.id)).toBe(true)
    const removed = p.clock.t
    p.clock.t += MINUTE
    await p.apps.writer.write('team', 'add', 'under the new key')
    await p.apps.ben.setDisplayName('Ben')
    await p.go(HOUR, 8)
    // The others have closed that time without it
    expect(p.apps.ben.finality(AUTHORITY_DOMAIN).finalThroughMs!).toBeGreaterThan(removed)
    p.off.clear()
    const back = p.clock.t
    await p.go(MINUTE, 6); await p.go(2 * SLACK, 8)
    p.out(back)
    p.keyed()
    for (const n of p.staying) expect(await p.list(n), n).toEqual(['under the new key'])
    expect(await p.list('gone')).toEqual([])
  }, 60_000)

  it('two devices remove two people at once: both are out, and neither gets the key that is written under after', async () => {
    const p = await page()
    for (const n of ['ann', 'ben'] as const) p.off.add(n)
    await p.apps.ann.removeDevice(p.who.gone.id)
    p.clock.t += 1_000
    await p.apps.ben.removeDevice(p.who.writer.id)
    const at = p.clock.t
    await p.link('ann', 'ben')
    await p.link('ann', 'ben')
    p.off.clear()
    await p.go(MINUTE, 6); await p.go(2 * SLACK, 6)
    const here = ['ann', 'ben', 'cat'] as const
    for (const n of here) for (const g of ['gone', 'writer'] as const) expect(p.registers(n).revoked.has(p.who[g].id), `${n}: ${g}`).toBe(true)
    p.out(at, ['gone', 'writer'])
    p.keyed(['gone', 'writer'], here)
    await p.apps.cat.write('team', 'add', 'afterwards')
    await p.go(MINUTE)
    for (const n of here) expect(await p.list(n), n).toEqual(['afterwards'])
  }, 60_000)

  it('somebody else changed the same meanwhile: the old wish isn\'t put over the newer one, and the device names it', async () => {
    const p = await page()
    p.off.add('ann')
    await p.apps.ann.defineRole('helper', { label: 'Helper', caps: ['read'] })
    const [change] = p.apps.ann.ownChanges()
    await p.go(10 * MINUTE)
    await p.apps.ben.defineRole('helper', { label: 'Helper', caps: ['read', 'write'] })
    await p.go(HOUR, 8)
    p.off.clear()
    await p.go(MINUTE, 6); await p.go(2 * SLACK, 6)
    for (const n of p.staying) expect(p.apps[n].roles().find(role => role.name === 'helper')?.caps, n).toEqual(['read', 'write'])
    expect(p.apps.ann.ownChanges()).toMatchObject([{ id: change!.id, state: 'refused', refusal: { code: 'superseded' } }])
    await p.apps.ann.dismissChange(change!.id)
    expect(p.apps.ann.status.ownChanges).toBe(0)
  }, 60_000)

  it('another tab of the same device sends a removal that a closed one left', async () => {
    const p = await page(), first = p.apps.ann, second = await p.open('ann')
    p.off.add('ann')
    await first.removeDevice(p.who.gone.id)
    await first.close()
    // As a page does when a tab says that it wrote something (`worker-tab-owner.ts`)
    await second.syncFromStore()
    // The one that stays shows that it is still to come
    expect(second.ownChanges()).toMatchObject([{ state: 'here', says: expect.arrayContaining([{ relation: 'revoke_device', principalHex: p.who.gone.id }]) as unknown }])
    p.off.delete('ann')
    const back = p.clock.t
    await p.go(MINUTE); await p.go(2 * SLACK, 6)
    p.out(back)
    p.keyed()
  }, 60_000)

  it('others write under the old key after it, not having heard of it: their writes stay, sealed again, and those of the one who is out don\'t', async () => {
    const p = await page()
    for (const n of ['writer', 'gone'] as const) p.off.add(n)
    await p.apps.ann.removeDevice(p.who.gone.id)
    const at = p.clock.t
    p.clock.t += MINUTE
    await p.apps.writer.write('team', 'add', 'by the writer')
    await p.apps.gone.write('team', 'add', 'by the one who is out')
    // Cat has the writer's over a link, sealed under the key that is over
    await p.link('writer', 'cat')
    p.off.clear()
    await p.go(MINUTE, 6); await p.go(2 * SLACK, 6)
    p.out(at)
    p.keyed()
    for (const n of p.staying) expect(await p.list(n), n).toEqual(['by the writer'])
  }, 60_000)

  it('two removals in the same millisecond: everybody has the same newest key, and the list has the same root as on a device that comes later', async () => {
    const p = await page()
    await p.apps.writer.write('team', 'add', 'before')
    await p.go(MINUTE)
    for (const n of ['ann', 'ben'] as const) p.off.add(n)
    const at = p.clock.t
    await Promise.all([p.apps.ann.removeDevice(p.who.gone.id), p.apps.ben.removeDevice(p.who.writer.id)])
    expect(p.clock.t).toBe(at)
    // Each has written under its own key before it hears of the other's
    for (const n of ['ann', 'ben'] as const) await p.apps[n].write('team', 'add', `by ${n}`)
    p.off.clear()
    await p.go(MINUTE, 6); await p.go(2 * SLACK, 6)
    const here = ['ann', 'ben', 'cat'] as const
    p.keyed(['gone', 'writer'], here)
    for (const n of here) expect(await p.list(n), n).toEqual(['before', 'by ann', 'by ben'])
    const roots = () => here.map(n => stateRootOf(p.apps[n].session.getEngine('team')))
    expect(new Set(roots()).size).toBe(1)
    await p.apps.cat.close()
    p.stores.set('cat', new MemoryBytesStore())
    await p.open('cat')
    await p.go(MINUTE)
    p.keyed(['gone', 'writer'], here)
    expect(new Set(roots()).size).toBe(1)
  }, 60_000)

  it('a key whose time is set far ahead is no key of the log before that time, and never stays the newest by it', async () => {
    const p = await page(), far = p.clock.t + 2 * HOUR, next = generateEpochKey()
    const entry = createAuthorityEntry({ logId: p.apps.ben.logId, author: p.who.ben, authorTimeMs: far, assertions: [{ relation: 'group_epoch', ...groupEpoch(GROUP, next) }] }), { epoch } = groupEpoch(GROUP, next)
    // Neither the service nor any device takes it
    expect(await handIn(p.host, p.apps.ben.logId, { domain: AUTHORITY_DOMAIN, ...entry })).toMatchObject({ ok: false })
    for (const n of p.staying) await give(p.apps[n].session, AUTHORITY_DOMAIN, [entry])
    await p.go(2 * SLACK, 6)
    for (const n of p.staying) expect(p.registers(n).groups.get(GROUP)!.epochs.has(epoch), n).toBe(false)
    await p.apps.ann.removeDevice(p.who.gone.id)
    await p.go(2 * SLACK, 6)
    p.keyed()
    // Its time comes, and it is handed in again: it knew nothing of the removal, so another key follows
    p.clock.t = far
    await p.go(1_000)
    await handIn(p.host, p.apps.ben.logId, { domain: AUTHORITY_DOMAIN, ...entry })
    await p.go(MINUTE, 6)
    expect(p.registers('ann').groups.get(GROUP)!.currentEpoch).not.toBe(epoch)
    p.keyed()
  }, 60_000)
})

it('a change that names what neither the device nor the service has is refused at once, and one made out of reach as soon as the service is asked', async () => {
  const p = await page(), { session } = p.apps.ann, module = `cas:sha256-${'ab'.repeat(32)}`, bind = (topic: string) => session.bindTopic({ domain: 'open', topic, module, initialState: null })
  await expect(bind('slip')).rejects.toThrow(/^CONTENT_/u)
  expect(p.apps.ann.ownChanges()).toEqual([])
  expect(p.registers('ann').bindings.has('slip')).toBe(false)
  // Out of reach nobody can say so yet. A removal made after it is made all the same
  p.off.add('ann')
  await bind('later')
  await p.apps.ann.removeDevice(p.who.gone.id)
  expect(p.apps.ann.ownChanges()).toMatchObject([{ state: 'here' }, { state: 'here' }])
  expect(p.registers('ann').revoked.has(p.who.gone.id)).toBe(true)
  p.off.delete('ann')
  await p.go(MINUTE)
  // The removal is in force for everybody by now, so nothing waits any more
  expect(p.apps.ann.ownChanges()).toMatchObject([{ state: 'refused', refusal: { code: expect.stringMatching(/^CONTENT_/u) as unknown } }])
  expect(p.registers('ann').bindings.has('later')).toBe(false)
  expect(p.registers('ben').revoked.has(p.who.gone.id)).toBe(true)
  // A program that only the service has comes with the next sync
  const there = await p.apps.ben.cas.put(utf8(`${LIST}\n`), [], 'public')
  await p.apps.ben.session.publishContent([there])
  p.off.add('ann')
  await session.bindTopic({ domain: 'open', topic: 'theirs', module: `cas:sha256-${there}`, initialState: [] })
  p.off.delete('ann')
  await p.go(MINUTE)
  await p.apps.ann.write('theirs', 'add', 'x')
  await p.go(MINUTE)
  expect(await p.list('ben', 'theirs')).toEqual(['x'])
  // What is made after it goes on as ever
  await p.apps.ann.setDisplayName('Ann')
  await p.go(MINUTE)
  expect(p.registers('ben').displayNames.size).toBe(1)
}, 60_000)

describe.each(OUT)('somebody is let in, had the key, and the log refused it: the service %s', (_, ms) => {
  beforeEach(() => { hangsMs = ms })

  /** Ann, out of reach, lets a stranger in; the others close that time without it. */
  const admitted = async (p: Awaited<ReturnType<typeof page>>) => {
    const stranger = createLogIdentity()
    p.off.add('ann')
    await p.apps.ann.admitMember({ principalHex: stranger.id, role: 'writer', wrapKeyHex: bytesToHex(stranger.wrapPublicKey) })
    return stranger
  }

  it('a key given out with their admission still open names them, and any writer starts the next: ann, who gave it, never comes back', async () => {
    const p = await page(), stranger = await admitted(p)
    await p.go(HOUR, 8)
    await p.apps.ann.removeDevice(p.who.gone.id)
    const theirs = p.registers('ann').groups.get(GROUP)!.currentEpoch
    // The service gets the removal, and nobody else holds what let the stranger in
    const removal = p.apps.ann.session.heldEntries(AUTHORITY_DOMAIN)!.find(({ said }) => said.says.some(say => assertionOf(say)?.relation === 'revoke_device'))!
    expect(removal.said.says.map(assertionOf).find(say => say?.relation === 'group_epoch')).toMatchObject({ epoch: theirs, pending: [stranger.id] })
    expect(await handIn(p.host, p.apps.ann.logId, { domain: AUTHORITY_DOMAIN, entry: removal.entry, keys: removal.keys })).toMatchObject({ ok: true })
    await p.apps.ann.close()
    const names = ['ben', 'cat', 'writer'] as const
    await p.go(MINUTE, 6); await p.go(2 * SLACK, 8)
    for (const n of names) {
      const { devices, revoked, groups, staleGroups } = p.registers(n), g = groups.get(GROUP)!
      expect([devices.has(stranger.id), revoked.has(p.who.gone.id), g.epochs.has(theirs), g.currentEpoch === theirs, g.epochs.size, staleGroups.has(GROUP)], n).toEqual([false, true, true, false, 3, false])
    }
    p.keyed(['gone'], names)
  }, 60_000)

  it('without a new key at the time, whoever saw them let in and hands out keys starts one', async () => {
    const p = await page()
    await p.apps.ben.grant({ subject: p.who.writer.id, role: 'courier' })
    await p.go(2 * SLACK, 8)
    p.off.add('writer')
    const stranger = await admitted(p), first = p.registers('ben').groups.get(GROUP)!.currentEpoch
    await p.link('ann', 'writer')
    expect(p.registers('writer').devices.has(stranger.id)).toBe(true)
    await p.apps.ann.close(); await p.apps.writer.close()
    await p.apps.ben.setDisplayName('Ben')
    await p.go(HOUR, 8)
    p.off.delete('writer')
    // It knows it over a restart
    await p.open('writer')
    const names = ['ben', 'cat', 'writer'] as const
    await p.go(MINUTE, 6); await p.go(2 * SLACK, 8)
    for (const n of names) expect([p.registers(n).devices.has(stranger.id), p.registers(n).groups.get(GROUP)!.epochs.size], n).toEqual([false, 2])
    expect(p.registers('ben').groups.get(GROUP)!.currentEpoch).not.toBe(first)
    p.keyed([], names)
  }, 60_000)

  it('costs nothing where the admission becomes final', async () => {
    const p = await page(), ben = createLogIdentity()
    await p.apps.ann.admitMember({ principalHex: ben.id, role: 'writer', wrapKeyHex: bytesToHex(ben.wrapPublicKey) })
    await p.go(2 * SLACK, 8)
    for (const n of p.staying) expect(p.registers(n).groups.get(GROUP)!.epochs.size, n).toBe(1)
  }, 60_000)
})
