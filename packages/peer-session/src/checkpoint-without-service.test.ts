import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { rootSaidBy } from './votes.fixture.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { closePagesAfterEach, meshPage, query } from './log-peer-mesh-fixture.js'
import { notaryPolicy } from './log-anchors.js'

/**
 * Votes carry the root, so whoever holds enough of them has the checkpoint. The service gathers nothing: it keeps
 * a whole one, and linked devices do without it.
 */
closePagesAfterEach()

const pair = () => meshPage(3, {
  finality: (_, [a, b]) => ({ signers: { keys: [a!.id, b!.id] }, quorum: 2, quietMs: 2_000, intervalMs: 0 }),
  roots: { by: [0, 1], quorum: 2 }, firstQueries: [{ topic: 'feed', input: null }],
})

it.each([['refuses at once', 0], ['hangs', 2_200]])('two signers who are only linked make a checkpoint, a new device starts from it, and the service gets it when it is back: it %s', async (_, failsAfterMs) => {
  const page = await pair(), [a, b] = page.apps as [LogApplicationSession, LogApplicationSession], { logId } = a.session
  await vi.waitFor(() => { expect([a, b].map(app => app.peers.list().length)).toEqual([2, 2]) }, { timeout: 30_000, interval: 100 })
  for (const gate of page.gates) Object.assign(gate, { off: 'but signals', failsAfterMs })
  for (const [app, v] of [[a, 'one'], [b, 'two'], [a, 'three']] as const) await app.write('feed', 'add', v)
  await vi.waitFor(async () => {
    for (const app of [a, b]) await app.session.publishVotes()
    expect([a, b].map(app => app.session.finality('feed').finalCount)).toEqual([3, 3])
  }, { timeout: 30_000, interval: 200 })
  // One signature is too few
  expect(await a.publishCheckpoint('feed')).toEqual([])
  expect(await a.session.peerCheckpoint('feed', 1 << 30)).toBeNull()
  // The other finds the root right by its own entries, and says so
  const offered = await vi.waitFor(async () => { const got = await a.session.peerCheckpoint('feed', 1 << 30); expect(got).not.toBeNull(); return got!.checkpoint }, { timeout: 30_000, interval: 200 })
  expect(offered.votes).toHaveLength(2)
  expect(offered.picture).toBeDefined()

  await page.apps[2]!.close()
  page.stores[2] = new MemoryBytesStore()
  const fresh = await page.open(2, true, { serviceWaitMs: 100 })
  await vi.waitFor(() => { expect(fresh.session.checkpointBaseOf('feed')?.entryCount).toBe(3) }, { timeout: 30_000, interval: 100 })
  expect([...await query(fresh, 'feed')].sort()).toEqual(['one', 'three', 'two'])

  expect(await page.service.getLatestCheckpoint(logId, 'feed')).toBeNull()
  for (const gate of page.gates) gate.off = false
  await a.sync()
  expect(await page.service.getLatestCheckpoint(logId, 'feed')).toMatchObject({ throughMs: offered.throughMs })
  // Nothing is left to hand in
  page.gates[0]!.requests.length = 0
  await a.sync()
  expect(page.gates[0]!.requests).not.toContain('publishCheckpoint')
}, 120_000)

it('the service takes a whole checkpoint only', async () => {
  const page = await pair(), { service, identities: [a] } = page, { logId } = page.apps[0]!.session
  const one = await rootSaidBy(a!, service.address, { logId, domain: 'feed', throughMs: Date.now(), root: 'ab'.repeat(32) })
  await expect(service.publishCheckpoint(logId, one)).rejects.toThrow('PATH_TOO_FEW')
  expect(await service.getLatestCheckpoint(logId, 'feed')).toBeNull()
}, 60_000)

it('a checkpoint that waits for the service keeps its state, however much is written meanwhile', async () => {
  const clock = { t: 1_000_000 }, now = () => clock.t, notary = createLogIdentity(), owner = createLogIdentity()
  const service = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(service, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(notary.publicKeyHex, { quietMs: 1_000, intervalMs: 0 }), domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
  let full = false
  // It takes entries, but nothing big
  const host = new Proxy(service, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (typeof value !== 'function') return value
    return (...args: unknown[]) => full && ['putContent', 'publishCheckpoint'].includes(String(name)) ? Promise.reject(new Error('SERVICE_FULL')) : (value as (...a: unknown[]) => unknown).apply(target, args)
  } })
  const open = async (identity: ReturnType<typeof createLogIdentity>) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    return app
  }
  const app = await open(owner)
  const module = `cas:sha256-${await app.cas.put(utf8('export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return (state ?? []).length } }'), [], 'public')}`
  expect((await app.session.bindTopic({ domain: 'feed', topic: 'feed', module, initialState: [] })).ok).toBe(true)
  const settle = async () => {
    for (let i = 0; i < 2; i++) { await app.sync(); await service.vote(); clock.t += 1_100 }
    await app.sync()
  }
  for (let i = 0; i < 3; i++) await app.write('feed', 'add', `${i} ${'x'.repeat(4_000)}`)
  await settle()
  full = true
  await expect(app.publishCheckpoint('feed')).rejects.toThrow('SERVICE_FULL')
  const through = app.session.finality('feed').finalThroughMs!
  for (let round = 0; round < 12; round++) {
    for (let i = 0; i < 10; i++) await app.write('feed', 'add', `${round} ${i} ${String(i).repeat(4_000)}`)
    await settle()
  }
  full = false
  await app.sync()
  expect((await service.getLatestCheckpoint(genesis.logId, 'feed'))?.throughMs).toBeLessThanOrEqual(through)
  const fresh = await open(createLogIdentity())
  await fresh.sync()
  await vi.waitFor(() => { expect(fresh.session.checkpointBaseOf('feed')?.entryCount).toBe(3) }, { timeout: 10_000 })
  // What came after that state shows as it is folded
  await fresh.caughtUp()
  expect(await fresh.query('feed', null)).toBe(123)
}, 60_000)
