import { written } from './entries.fixture.js'
import type { PrincipalId } from '@chronolog/canonical'
import { KEY_BOX_SUITE_MLKEM } from '@chronolog/crypto'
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
  SUBMIT_BATCH_ENTRIES,
  admitPrincipal,
  createLog,
  createLogIdentity,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'
import { lockboxChunks } from './log-session-wire-limits.js'
import type { GroupLockbox } from './log-session-identity.js'

const principalId = (i: number) => i.toString(16).padStart(64, '0') as PrincipalId
const notes: DomainProgram = {
  hash: 'd'.repeat(64),
  reduce: state => ({ state: Number(state) + 1 }),
}

function session(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, now: () => number) {
  return new LogSession({
    now,
    logId: genesis.logId,
    identity: who,
    host,
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [{ domain: 'feed', topic: 'notes', programHash: notes.hash, initialState: 0 }],
  })
}

describe('log sync over long logs and wrong clocks', () => {
  it('boots with a bounded delta, pages the remaining entries and deduplicates later syncs', async () => {
    const clock = { ms: Date.now() }
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
    const owner = createLogIdentity()
    const reader = createLogIdentity()
    const genesis = await createLog(host, { creator: owner,
      domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.id, role: 'reader' })
    const total = PULL_PAGE_ENTRIES + BOOT_DELTA_ENTRIES + 100
    const expected: string[] = []
    for (let start = 0; start < total; start += SUBMIT_BATCH_ENTRIES) {
      const items = Array.from({ length: Math.min(SUBMIT_BATCH_ENTRIES, total - start) }, (_, offset) => {
        const i = start + offset
        const entry = written(owner, { logId: genesis.logId, domain: 'feed', at: clock.ms + i, commands: [{ topic: 'notes', command: 'add', input: { i } }] })
        expected.push(entry.said.id)
        return entry
      })
      const results = await host.submitEntries(genesis.logId, { domain: 'feed', items })
      expect(results.every(r => r.ok)).toBe(true)
      // Memory-backed submissions need no I/O; yield between signed batches like a real host.
      await new Promise<void>(resolve => setImmediate(resolve))
    }

    const page = await host.pullAfter(genesis.logId, 'feed', '', { limit: 10 * PULL_PAGE_ENTRIES })
    expect(page.entries.length).toBeLessThanOrEqual(PULL_PAGE_ENTRIES)
    expect(page.entries.length).toBeLessThan(total)
    expect(page.more).toBe(true)

    const fresh = session(host, genesis, reader, () => clock.ms)
    const booted = await fresh.bootFromHost()
    const delta = booted.response.deltaEntries['feed']!
    expect(delta.length).toBeGreaterThan(0)
    expect(delta.length).toBeLessThanOrEqual(BOOT_DELTA_ENTRIES)
    expect(delta.map(e => e.id)).toEqual(page.entries.slice(0, delta.length).map(e => e.id))
    expect(fresh.exportNegentropyItems('feed').map(item => item.id).sort()).toEqual(expected.sort())
    expect(fresh.getEngine('feed').getTopicState('notes')).toBe(total)
    expect((await fresh.syncWithHost()).pulledCount).toBe(0)
  }, 120_000)

  it('keeps every batch and page of large facts inside a request body', async () => {
    const clock = { ms: Date.now() }
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner,
      domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['notes'] }],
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
    const page = await host.pullAfter(genesis.logId, 'feed', '')
    expect(page.more).toBe(true)
    expect(encodeLogWire(page.entries).length).toBeLessThan(2 * LOG_BATCH_BYTES + 300_000)
  })

  it('serves a device whose clock is far off: a slow one writes in the past, a fast one waits until due', async () => {
    const clock = { ms: Date.now() }
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.ms })
    const owner = createLogIdentity()
    // Created two hours ago: the slow device's hour-old time is still after it
    const genesis = await createLog(host, { creator: owner, createdAtMs: clock.ms - 7_200_000,
      domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['notes'] }],
    })
    const other = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: other.id, role: 'writer' })
    for (const [who, offMs] of [[owner, -3_600_000], [other, 2 * 86_400_000]] as const) {
      const device = session(host, genesis, who, () => clock.ms + offMs)
      const booted = await device.bootFromHost()
      expect(booted.response.authenticated).toBe(true)
      await device.authorCommand({ domain: 'feed', topic: 'notes', command: 'add', input: { offMs }, authorTimeMs: clock.ms + offMs })
      const synced = await device.syncWithHost()
      if (offMs < 0) {
        // No service clock is trusted: a backdated fact is stored, and the log's signers decide it
        expect(synced.rejected).toEqual([])
        expect(synced.pushedCount).toBe(1)
      } else {
        // Dated beyond the service's clock and its skew allowance: not stored yet, and kept queued
        expect(synced.pushedCount).toBe(0)
        expect(synced.rejected).toHaveLength(1)
        expect(synced.rejected[0]).toMatchObject({ code: 'FACT_FROM_FUTURE', reason: expect.stringMatching(/^FACT_FROM_FUTURE/) })
        expect((await host.pullAfter(genesis.logId, 'feed', '')).entries.some(e => e.at === clock.ms + offMs)).toBe(false)
        expect(device.pendingCount).toBe(1)
        expect(device.refusalOf(synced.rejected[0]!.factId)).toBeUndefined()
        // Once the service's clock gets there, the next sync sends it
        clock.ms += offMs
        const later = await device.syncWithHost()
        expect(later.rejected).toEqual([])
        expect(later.pushedCount).toBe(1)
        expect(device.pendingCount).toBe(0)
      }
    }
  })

  it('lockboxes go out in runs that fit a request, all of them and in their order', () => {
    const boxes = Array.from({ length: 40 }, (_, i): GroupLockbox => ({
      suite: KEY_BOX_SUITE_MLKEM, group: 'd'.repeat(64), epoch: i.toString(16).padStart(64, '0'), recipientHex: principalId(i), keyCommitment: 'e'.repeat(64), encapsulatedKey: new Uint8Array(1088), ciphertext: new Uint8Array(64),
    }))
    const one = encodeLogWire(boxes[0]).length, runs = lockboxChunks(boxes, 10 * one)
    expect(runs.length).toBeGreaterThanOrEqual(4)
    expect(runs.flat()).toEqual(boxes)
    for (const run of runs) expect(encodeLogWire(run).length).toBeLessThanOrEqual(10 * one + 16)
    // One that alone is larger still goes
    expect(lockboxChunks(boxes.slice(0, 2), 10).map(run => run.length)).toEqual([1, 1])
  })
})
