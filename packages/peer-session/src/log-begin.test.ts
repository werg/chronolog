/** A page is begun on a device that reaches no host: it works at once, and a host gets it as soon as one answers. */
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished } from 'vitest'
import { GROUP, LIST, PATIENCE_MS, pageWithHosts, type Out, type TestHost } from './hosts.fixture.js'
import { LogApplicationSession, type OpenLogApplicationOptions } from './log-application.js'
import { buildLogGenesis, createLogIdentity, groupEpoch, type LogPrincipalIdentity } from './log-session.js'

const SOON = { timeout: 20_000, interval: 25 }

async function begin() {
  const { hosts: [one], clock, now, reach } = await pageWithHosts(['one']) as unknown as { hosts: [TestHost]; clock: { t: number }; now: () => number; reach: Awaited<ReturnType<typeof pageWithHosts>>['reach'] }
  // What a page keeps from the last time it saw its host
  const { voterId, issuerPublicKeyHex } = one.service.service.info(), key = new Uint8Array(32).fill(9), ann = createLogIdentity()
  const { genesis, entries } = buildLogGenesis({
    creator: ann, createdAtMs: clock.t, initialGroups: [groupEpoch(GROUP, key)],
    domains: [{ domain: 'open', isDefaultDomain: true, topics: ['a'] }, { domain: 'team', topics: ['b'], privacy: { content: { group: GROUP } } }],
  }, { voterId, issuerPublicKeyHex })
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore(), options: Partial<OpenLogApplicationOptions> = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: reach(one.listed.address), store, syncIntervalMs: 0, now, hosts: { patienceMs: PATIENCE_MS }, ...options })
    onTestFinished(() => app.close())
    return app
  }
  const store = new MemoryBytesStore()
  /** Ann makes the page, with a list for all and one for her group. */
  const make = async () => {
    const app = await open(ann, store, { begins: entries }), cas = new ContentAddressedStore({ store }), module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
    app.session.setGroupKey(GROUP, key)
    for (const [domain, topic] of [['open', 'a'], ['team', 'b']] as const) expect(await app.session.bindTopic({ domain, topic, module, initialState: [] })).toMatchObject({ ok: true })
    return app
  }
  return { one, clock, ann, key, genesis, entries, open, make, store }
}

for (const out of ['refuses', 'hangs'] satisfies Out[]) it(`a page begun while the host ${out} works, survives a reload, and is there for others once the host is back`, async () => {
  const p = await begin(), ben = createLogIdentity()
  p.one.out = out
  const first = await p.make()
  await first.write('a', 'add', 'one'); await first.write('b', 'add', 'secret')
  expect([first.topic('a'), first.topic('b')]).toEqual([['one'], ['secret']])
  await first.close()
  // Nothing of it needs to be told again
  p.clock.t += 60_000
  const again = await p.open(p.ann, p.store)
  await expect.poll(() => [again.topic('a'), again.topic('b')], SOON).toEqual([['one'], ['secret']])
  await again.write('a', 'add', 'two')
  await again.admitMember({ principalHex: ben.id, role: 'writer' })
  expect(again.status.hostMissing).toBe(false)

  p.one.out = null
  await expect.poll(async () => { await again.sync().catch(() => undefined); return again.status.pendingOperations }, SOON).toBe(0)
  const bens = await p.open(ben)
  await expect.poll(async () => { await bens.sync().catch(() => undefined); await again.sync(); return [bens.topic('a'), bens.topic('b')] }, SOON).toEqual([['one', 'two'], ['secret']])
  await bens.write('b', 'add', 'more')
  await expect.poll(async () => { await bens.sync(); await again.sync(); return again.topic('b') }, SOON).toEqual(['secret', 'more'])
}, 90_000)

it('a page that a host had and has no more is not begun a second time', async () => {
  const p = await begin(), first = await p.make()
  await first.write('a', 'add', 'one')
  await first.caughtUp()
  expect(p.one.calls.filter(call => call === 'openLog')).toHaveLength(1)
  await first.close()
  p.one.restart(new MemoryBytesStore())
  const again = await p.open(p.ann, p.store, { begins: p.entries })
  await again.sync().catch(() => undefined)
  expect(again.status.hostMissing).toBe(true)
  expect(p.one.calls.filter(call => call === 'openLog')).toHaveLength(1)
  expect(again.topic('a')).toEqual(['one'])
}, 60_000)

it('two tabs of a page that is being begun open it at the host once', async () => {
  const p = await begin()
  p.one.out = 'refuses'
  const first = await p.make(), second = await p.open(p.ann, p.store)
  await first.write('a', 'add', 'one')
  p.one.out = null
  await Promise.all([first.sync(), second.sync()])
  await expect.poll(async () => { await first.sync(); await second.sync(); return [first.topic('a'), second.topic('a'), first.status.syncError, second.status.syncError] }, SOON).toEqual([['one'], ['one'], null, null])
}, 60_000)
