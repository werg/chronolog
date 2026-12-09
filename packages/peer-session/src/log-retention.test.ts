import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it } from 'vitest'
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

async function counterPage(clock: { ms: number }) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
  const owner = createLogIdentity()
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['count'], order: 'authored' }],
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

const count = async (app: LogApplicationSession) => (await app.query<{ n: number }>('count', null)).n
const bodyAt = async (service: LogService, logId: string, position: number) => {
  const entry = (await service.pullAfter(logId, 'app', position - 1, { limit: 1 })).entries.find(e => e.position === position)!
  return entry.publicFact !== undefined || entry.encryptedEnvelope !== undefined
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
    await reader.sync()
    expect(await count(reader)).toBe(5)

    await writeMany(owned, 1_100)
    // Young history is kept, whatever the checkpoints
    await owned.publishCheckpoint('app')
    await writeMany(owned, 5)
    await owned.publishCheckpoint('app')
    expect(await bodyAt(service, genesis.logId, 10)).toBe(true)

    // Two days on, the next checkpoint lets the old bodies behind the one before it go
    clock.ms += 2 * DAY
    await writeMany(owned, 5)
    const [cp] = await owned.publishCheckpoint('app')
    expect(cp).toBeDefined()
    expect(await bodyAt(service, genesis.logId, 10)).toBe(false)
    // Newer than the second-newest checkpoint: kept
    const tip = owned.session.chainTipOf('app')!.to
    expect(await bodyAt(service, genesis.logId, tip)).toBe(true)

    // The reader is behind what the service keeps: it starts again from the newest checkpoint
    await reader.sync()
    expect(reader.status.syncError).toBeNull()
    expect(await count(reader)).toBe(await count(owned))
    expect(reader.session.prunedBehind()).toEqual([])
    // and goes on from there
    await writeMany(owned, 3)
    await reader.sync()
    expect(await count(reader)).toBe(1_118)

    // A new reader starts from the newest checkpoint and never meets the dropped bodies
    const fresh = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => clock.ms })
    await fresh.sync()
    expect(await count(fresh)).toBe(1_118)
    await Promise.all([reader.close(), fresh.close(), owned.close()])
  }, 300_000)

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
        await owned.publishCheckpoint('app')
      }
      expect(await bodyAt(service, genesis.logId, 10)).toBe(true)
      await owned.close()
    }
  }, 600_000)
})
