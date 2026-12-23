import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, vi } from 'vitest'
import * as checkpointInstaller from './log-session-checkpoints.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'

/**
 * How much history a log's service keeps (`history_retention`): by default it drops the bodies of
 * old facts a checkpoint covers, never eagerly; a reader that fell behind them starts again from the
 * newest checkpoint.
 */
const COUNTER = `export default {
  reduce(state, tx) { return { ok: true, state: { n: ((state && state.n) || 0) + 1 } } },
  query(state) { return state }
}`

const DAY = 86_400_000
/** A short covering window: the owner's device anchors the log, and its writes are final a few seconds on. */
const SLACK = 1_000

async function counterPage(clock: { ms: number }) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
  const owner = createLogIdentity()
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['count'] }],
    finality: { signers: { roles: ['owner', 'admin'] }, slackMs: SLACK, intervalMs: 0 },
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now: () => clock.ms })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'count', module, initialState: { n: 0 } })).ok).toBe(true)
  // Checkpoints only when the test asks for them
  const owned = await LogApplicationSession.open({ genesis, identity: owner, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => clock.ms, checkpoints: { publishEvery: 0 } })
  await owned.sync()
  return { service, owner, owned, genesis }
}

async function writeMany(app: LogApplicationSession, n: number): Promise<void> {
  for (let i = 0; i < n; i++) await app.write('count', 'add', { i })
  await app.sync()
}

/** Let every write's window pass (a burst is dated 1 ms apart) and have the owner's device close it: what it wrote is final. */
async function settle(app: LogApplicationSession, clock: { ms: number }): Promise<void> {
  clock.ms += 2_000 + SLACK
  // No key votes twice at one date, and a vote lists only so many
  for (let i = 0; i < 3; i++) { await app.sync(); clock.ms++ }
}

const count = async (app: LogApplicationSession) => (await app.query<{ n: number }>('count', null)).n
const firstBody = async (service: LogService, logId: string) => (await service.pullAfter(logId, 'app', '', { limit: 1 })).entries[0]!.publicFact
/** The body of the newest entry the service holds for the domain. */
const lastBody = async (service: LogService, logId: string) => {
  let cursor = ''
  for (;;) {
    const page = await service.pullAfter(logId, 'app', cursor)
    if (!page.more) return page.entries.at(-1)?.publicFact
    cursor = page.next
  }
}

describe('history retention', () => {
  it('drops old bodies behind the second-newest checkpoint; a reader behind them starts again from the newest one', async () => {
    const clock = { ms: Date.now() }
    const { service, owned, genesis } = await counterPage(clock)
    expect(owned.historyRetention()).toMatchObject({ keep: 'auto', minEntries: 10_000 })
    await owned.setHistoryRetention({ keep: 'auto', minEntries: 1_000, minAgeMs: DAY })

    // A reader that reads the start, then stays away
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => clock.ms })
    await writeMany(owned, 5)
    await reader.caughtUp()
    expect(await count(reader)).toBe(5)

    clock.ms++
    await writeMany(owned, 1_100)
    // Young history is kept, whatever the checkpoints
    await settle(owned, clock)
    expect(await owned.publishCheckpoint('app')).toHaveLength(1)
    await writeMany(owned, 5)
    await settle(owned, clock)
    expect(await owned.publishCheckpoint('app')).toHaveLength(1)
    expect(await firstBody(service,genesis.logId)).toBeDefined()

    // Two days on, the next checkpoint lets the old bodies behind the one before it go
    clock.ms += 2 * DAY
    await writeMany(owned, 5)
    await settle(owned, clock)
    const [cp] = await owned.publishCheckpoint('app')
    expect(cp).toBeDefined()
    expect(await firstBody(service,genesis.logId)).toBeUndefined()
    // Newer than the second-newest checkpoint: kept
    expect(await lastBody(service, genesis.logId)).toBeDefined()

    // The reader is behind what the service keeps: it starts again from the newest checkpoint
    await reader.caughtUp()
    expect(reader.status.syncError).toBeNull()
    expect(await count(reader)).toBe(await count(owned))
    expect(reader.session.prunedBehind()).toEqual([])
    // and goes on from there
    clock.ms++
    await writeMany(owned, 3)
    await reader.caughtUp()
    expect(await count(reader)).toBe(1_118)

    // A new reader starts from the newest checkpoint and never meets the dropped bodies
    const fresh = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => clock.ms })
    await fresh.caughtUp()
    expect(await count(fresh)).toBe(1_118)
    // One that takes no checkpoints can't read the log any more, and says so
    const alone = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => clock.ms, checkpoints: { trust: 'none' } })
    await alone.caughtUp()
    expect(alone.session.prunedBehind()).toEqual(['app'])
    expect(alone.status.syncError).toMatch(/^HISTORY_PRUNED: .*app.*checkpoints\.trust/u)
    await Promise.all([reader.close(), fresh.close(), alone.close(), owned.close()])
  }, 300_000)

  it('a reader that started from a checkpoint and falls behind keeps that checkpoint to read the past from', async () => {
    const clock = { ms: Date.now() }
    const { service, owned, genesis } = await counterPage(clock)
    await owned.setHistoryRetention({ keep: 'auto', minEntries: 1_000, minAgeMs: DAY })
    await writeMany(owned, 5)
    await settle(owned, clock)
    const [early] = await owned.publishCheckpoint('app')
    const store = new MemoryBytesStore()
    const open = () => LogApplicationSession.open({ genesis, identity: reader, host: service, store, syncIntervalMs: 0, now: () => clock.ms })
    const reader = createLogIdentity()
    let app = await open()
    await app.caughtUp()
    expect(app.session.checkpointBaseOf('app')?.throughMs).toBe(early!.throughMs)

    // It stays away while the service drops the bodies it has not read, behind a newer checkpoint
    clock.ms++
    await writeMany(owned, 1_000)
    await settle(owned, clock)
    expect(await owned.publishCheckpoint('app')).toHaveLength(1)
    clock.ms += 2 * DAY
    await writeMany(owned, 5)
    await settle(owned, clock)
    const [late] = await owned.publishCheckpoint('app')
    expect(await firstBody(service, genesis.logId)).toBeUndefined()
    const atEarly = await owned.readViewAt({ atMs: early!.throughMs })
    const expected = { n: atEarly.topic('count'), root: atEarly.stateRoot }
    atEarly.release()
    expect(expected.n).toEqual({ n: 5 })

    // Materialize the old fold first. Replacing the base must invalidate that fold
    // even when there were no additional local facts to trim.
    expect(await count(app)).toBe(5)
    const forgotten: string[] = []
    const install = checkpointInstaller.installCheckpoints
    const installing = vi.spyOn(checkpointInstaller, 'installCheckpoints').mockImplementation((session, candidates, options) =>
      install({ ...session, forgetFolds(domain) {
        forgotten.push(domain)
        session.forgetFolds(domain)
      } }, candidates, options))
    // It starts again from the newest checkpoint, and the one it leaves still serves its cut
    try { await app.caughtUp() } finally { installing.mockRestore() }
    expect(forgotten).toContain('app')
    expect(app.session.checkpointBaseOf('app')?.throughMs).toBe(late!.throughMs)
    expect(await count(app)).toBe(1_010)
    expect(app.session.pastCheckpointsOf('app').map(c => c.throughMs)).toEqual([early!.throughMs])
    const seen = async () => {
      const view = await app.readViewAt({ atMs: early!.throughMs })
      try { return { n: view.topic('count'), root: view.stateRoot } } finally { view.release() }
    }
    expect(await seen()).toEqual(expected)
    await expect(app.readViewAt({ atMs: early!.throughMs + 1 })).rejects.toMatchObject({ code: 'TIME_TRAVEL_BEFORE_HISTORY' })
    await app.close()
    app = await open()
    expect(await seen()).toEqual(expected)
    await Promise.all([app.close(), owned.close()])
  }, 240_000)

  it('keep: all, and a Paranoid log, keep every body', async () => {
    for (const setting of ['all', 'paranoid'] as const) {
      const clock = { ms: Date.now() }
      const { service, owned, genesis } = await counterPage(clock)
      if (setting === 'all') await owned.setHistoryRetention({ keep: 'all' })
      else {
        await owned.setHistoryRetention({ keep: 'auto', minEntries: 1_000, minAgeMs: DAY })
        await owned.setApprovalScope('every')
      }
      await writeMany(owned, 1_050)
      clock.ms += 2 * DAY
      await owned.sync()
      // Checkpoints still come (a Paranoid log's readers replay all the same)
      for (let i = 0; i < 3; i++) {
        await writeMany(owned, 2)
        await settle(owned, clock)
        expect(await owned.publishCheckpoint('app')).toHaveLength(1)
      }
      expect(await firstBody(service,genesis.logId)).toBeDefined()
      await owned.close()
    }
  }, 600_000)
})
