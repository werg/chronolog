import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { backoffMs } from './backoff.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, type LogServiceApi } from './log-session.js'
import type { RelayedSignal } from './log-session-types.js'

describe('backoffMs', () => {
  it('doubles from the base to the cap, less a jitter fraction at random', () => {
    const base = { baseMs: 1_000, maxMs: 60_000 }
    expect([0, 1, 2, 3, 6, 7, 40].map(n => backoffMs(n, base, () => 0))).toEqual([500, 1_000, 2_000, 4_000, 30_000, 30_000, 30_000])
    expect([0, 1, 2, 3, 6, 7, 40].map(n => backoffMs(n, base, () => 1))).toEqual([1_000, 2_000, 4_000, 8_000, 60_000, 60_000, 60_000])
    expect(backoffMs(-3, base, () => 0.5)).toBe(750)
    // A local timer without jitter, and the mesh's quarter
    expect([0, 3, 9].map(n => backoffMs(n, { baseMs: 2_000, maxMs: 60_000, jitter: 0 }, () => 0.7))).toEqual([2_000, 16_000, 60_000])
    expect(backoffMs(2, { baseMs: 1_000, maxMs: 60_000, jitter: 0.25 }, () => 0)).toBe(3_000)
  })
})

describe('the pushed signal stream', () => {
  it('reconnects later and later while the service keeps closing streams right after they open', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const opened: number[] = []
    // Each stream is answered (it opened) and then closed at once, as a restarting server would
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'watchSignals') {
          return async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void) => {
            const answer = await service.authorizeSignalWatch(request)
            opened.push(Date.now())
            onSignals({ ring: answer.ring, cursor: answer.cursor, signals: answer.signals })
          }
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const genesis = await createLog(service, { settlement: 'none', creator: owner, domains: [{ domain: 'notes', label: 'public', isDefaultDomain: true, topics: ['notes'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 60_000 })
    try {
      await expect.poll(() => opened.length, { timeout: 5_000 }).toBeGreaterThan(0)
      const first = opened[0]!
      await new Promise(resolve => setTimeout(resolve, 7_000))
      // Delays of 250-312 ms, 500-625 ms, 1-1.25 s, 2-2.5 s, 4-5 s: each gap longer than the last
      // (a stream that opened and closed at once is a failure, not a reset to the shortest wait)
      const within = opened.filter(t => t - first <= 7_000)
      expect(within.length).toBeGreaterThanOrEqual(3)
      expect(within.length).toBeLessThanOrEqual(6)
      const gaps = within.slice(1).map((t, i) => t - within[i]!)
      expect(gaps.every((gap, i) => i === 0 || gap > gaps[i - 1]!)).toBe(true)
      expect(gaps.at(-1)!).toBeGreaterThanOrEqual(900)
    } finally { await app.close() }
  }, 20_000)
})
