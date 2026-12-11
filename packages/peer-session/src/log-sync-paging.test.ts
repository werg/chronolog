import { MemoryBytesStore } from '@chronolog/records'
import type { DomainProgram } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { encodeLogWire } from './log-wire.js'
import { LOG_SERVICE_MAX_BODY_BYTES } from './log-service.js'
import {
  BOOT_DELTA_ENTRIES,
  LOG_BATCH_BYTES,
  LogService,
  LogSession,
  PULL_PAGE_ENTRIES,
  admitPrincipal,
  createLog,
  createLogIdentity,
  publishCheckpointClaim,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'

const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

function session(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, now: () => number) {
  return new LogSession({
    now,
    logId: genesis.logId,
    identity: who,
    host,
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [{ domain: 'feed', topic: 'notes', programHash: notes.hash, initialState: [] }],
  })
}

describe('log sync over long logs and wrong clocks', () => {
  it('boots with a bounded delta and pages the rest, without pulling any entry twice', async () => {
    const clock = { ms: Date.now() }
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
    const owner = createLogIdentity()
    const reader = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
    const writer = session(host, genesis, owner, () => clock.ms)
    const total = PULL_PAGE_ENTRIES + BOOT_DELTA_ENTRIES + 100
    for (let i = 0; i < total; i++) await writer.authorCommand({ domain: 'feed', topic: 'notes', command: 'add', input: { i }, authorTimeMs: clock.ms + i })
    expect((await writer.syncWithHost()).pushedCount).toBe(total)

    const page = await host.pullAfter(genesis.logId, 'feed', 0, { limit: 10 * PULL_PAGE_ENTRIES })
    expect(page.entries.length).toBeLessThanOrEqual(PULL_PAGE_ENTRIES + 256)
    expect(page.entries.length).toBeLessThan(total)
    expect(page.more).toBe(true)

    const fresh = session(host, genesis, reader, () => clock.ms)
    const booted = await fresh.bootFromHost()
    expect(booted.response.deltaEntries['feed']).toHaveLength(BOOT_DELTA_ENTRIES)
    const synced = await fresh.syncWithHost()
    expect(synced.pulledCount).toBe(total - BOOT_DELTA_ENTRIES)
    expect(fresh.exportNegentropyItems('feed')).toHaveLength(total)
    expect((await fresh.syncWithHost()).pulledCount).toBe(0)

    // A checkpoint claim finds its statement by key, however long the domain
    const statement = page.statements.at(-1)!
    const cp = await publishCheckpointClaim(host, genesis.logId, { domain: 'feed', height: statement.height, stateRoot: 'a'.repeat(64), signer: owner })
    expect(cp.height).toBe(statement.height)
  }, process.env.npm_lifecycle_event === 'test:coverage' ? 900_000 : 120_000)

  it('keeps every batch and page of large facts inside a request body', async () => {
    const clock = { ms: Date.now() }
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
    })
    const sizes: number[] = []
    const watched = new Proxy(host, {
      get(target, prop) {
        const value = Reflect.get(target, prop, target) as unknown
        if (prop === 'submitEntries') {
          return (...args: Parameters<LogService['submitEntries']>) => {
            sizes.push(encodeLogWire(args).length)
            return target.submitEntries(...args)
          }
        }
        return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
      },
    })
    const writer = session(watched, genesis, owner, () => clock.ms)
    const blob = 'x'.repeat(200_000)
    for (let i = 0; i < 40; i++) await writer.authorCommand({ domain: 'feed', topic: 'notes', command: 'add', input: { i, blob }, authorTimeMs: clock.ms + i })
    expect((await writer.syncWithHost()).pushedCount).toBe(40)
    expect(sizes.length).toBeGreaterThan(1)
    for (const size of sizes) expect(size).toBeLessThan(LOG_SERVICE_MAX_BODY_BYTES)
    const page = await host.pullAfter(genesis.logId, 'feed', 0)
    expect(page.more).toBe(true)
    expect(encodeLogWire(page.entries).length).toBeLessThan(2 * LOG_BATCH_BYTES + 300_000)
  })

  it('serves a device whose clock is far off: it takes the service time and goes on', async () => {
    const clock = { ms: Date.now() }
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
    })
    for (const offMs of [-3_600_000, 2 * 86_400_000]) {
      const device = session(host, genesis, owner, () => clock.ms + offMs)
      const booted = await device.bootFromHost()
      expect(booted.response.authenticated).toBe(true)
      await device.authorCommand({ domain: 'feed', topic: 'notes', command: 'add', input: { offMs }, authorTimeMs: clock.ms + offMs })
      const synced = await device.syncWithHost()
      expect(synced.rejected).toEqual([])
      expect(synced.pushedCount).toBe(1)
    }
  })
})
