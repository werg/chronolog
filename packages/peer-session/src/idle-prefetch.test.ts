import { describe, expect, it } from 'vitest'
import { IdlePrefetcher, contentRefsIn, type IdleJob, type IdlePrefetcherOptions } from './idle-prefetch.js'

/** An idle prefetcher on a manual clock and scheduler, over a fetch that records what it was asked. */
function harness(options: Partial<IdlePrefetcherOptions> & { bytesPerRequest?: number } = {}) {
  let now = 0
  const tasks: (() => void)[] = []
  const timers: { at: number; work: () => void }[] = []
  const requests: string[][] = []
  const state = { busy: false, saveData: false, preempted: 0, bytes: 0, onRequest: null as (() => void) | null }
  const prefetcher = new IdlePrefetcher({
    fetch: async (hashes, { signal, onBytes }) => {
      signal.throwIfAborted()
      requests.push([...hashes])
      state.onRequest?.()
      await Promise.resolve()
      onBytes(options.bytesPerRequest ?? 100)
    },
    busy: () => state.busy,
    saveData: () => state.saveData,
    schedule: work => { tasks.push(work) },
    later: (work, ms) => { timers.push({ at: now + ms, work }) },
    now: () => now,
    onBytes: bytes => { state.bytes += bytes },
    onPreempt: () => { state.preempted++ },
    ...options,
  })
  /** Run everything scheduled, and the timers due by `until`, until nothing is left. */
  const settle = async (until = now): Promise<void> => {
    for (let i = 0; i < 1000; i++) {
      await new Promise(resolve => setTimeout(resolve, 0))
      const task = tasks.shift()
      if (task !== undefined) { task(); continue }
      timers.sort((a, b) => a.at - b.at)
      const due = timers[0]
      if (due === undefined || due.at > until) return
      timers.shift()
      now = Math.max(now, due.at)
      due.work()
    }
    throw new Error('did not settle')
  }
  const job = (key: string, priority: IdleJob['priority'], steps = 1): IdleJob => ({
    key, priority, run: async fetch => { for (let i = 0; i < steps; i++) await fetch([`${key}:${i}`]) },
  })
  return { prefetcher, requests, state, settle, job, advance: (ms: number) => { now += ms } }
}

describe('idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch)', () => {
  it('runs what a page asked for first, then working sets, images, programs and recent content', async () => {
    const h = harness()
    for (const [key, priority] of [['c', 'content'], ['p', 'programs'], ['a', 'advice'], ['i', 'image'], ['e', 'explicit']] as const) {
      h.prefetcher.enqueue(h.job(key, priority))
    }
    await h.settle()
    expect(h.requests.map(r => r[0])).toEqual(['e:0', 'a:0', 'i:0', 'p:0', 'c:0'])
    expect(h.state.bytes).toBe(500)
    expect(h.prefetcher.queued).toEqual([])
  })

  it('starts nothing while the session is busy, and a demand read stops the job in flight before its next request', async () => {
    const h = harness()
    h.state.busy = true
    h.prefetcher.enqueue(h.job('a', 'advice', 3))
    await h.settle()
    expect(h.requests).toEqual([])
    // Idle again: the job starts; a demand read comes during its first request
    h.state.busy = false
    h.state.onRequest = () => { h.state.onRequest = null; h.state.busy = true; h.prefetcher.preempt() }
    await h.settle(10_000)
    expect(h.requests).toEqual([['a:0']])
    expect(h.state.preempted).toBe(1)
    expect(h.prefetcher.queued).toEqual(['a'])
    // The read is done: the job runs again from its start (held nodes would cost nothing) and ends
    h.state.busy = false
    await h.settle(20_000)
    expect(h.requests).toEqual([['a:0'], ['a:0'], ['a:1'], ['a:2']])
    expect(h.prefetcher.queued).toEqual([])
  })

  it('keeps to its budget: bytes a minute, then nothing past the total', async () => {
    const h = harness({ budget: { bytesPerMinute: 1000, totalBytes: 2500 }, bytesPerRequest: 600 })
    h.prefetcher.enqueue(h.job('a', 'advice', 10))
    await h.settle()
    // Two requests use up the minute's bytes (the second overshoots by at most one request)
    expect(h.requests).toHaveLength(2)
    expect(h.prefetcher.spent).toBe(1200)
    // The bucket refills: the job runs again from the start, until the total is spent
    await h.settle(10 * 60_000)
    expect(h.prefetcher.spent).toBeGreaterThanOrEqual(2500)
    expect(h.prefetcher.spent).toBeLessThan(2500 + 600)
    expect(h.prefetcher.queued).toEqual([])
    const asked = h.requests.length
    h.prefetcher.enqueue(h.job('b', 'explicit'))
    await h.settle(20 * 60_000)
    expect(h.requests).toHaveLength(asked)
  })

  it('fetches nothing while the user saves data, and stops at the next request once they turn it on', async () => {
    const h = harness()
    h.state.saveData = true
    h.prefetcher.enqueue(h.job('a', 'explicit', 2))
    await h.settle(60_000)
    expect(h.requests).toEqual([])
    h.state.saveData = false
    h.state.onRequest = () => { h.state.onRequest = null; h.state.saveData = true }
    h.prefetcher.poke()
    await h.settle(120_000)
    expect(h.requests).toEqual([['a:0']])
  })

  it('a cancelled job never runs, and one cancelled while it runs stops', async () => {
    const h = harness()
    h.prefetcher.enqueue(h.job('a', 'content')).cancel()
    const b = h.prefetcher.enqueue(h.job('b', 'content', 3))
    h.state.onRequest = () => { h.state.onRequest = null; b.cancel() }
    await h.settle(60_000)
    expect(h.requests).toEqual([['b:0']])
    expect(h.prefetcher.queued).toEqual([])
  })

  it('finds the content references a fact names', () => {
    const a = 'a'.repeat(64), b = 'b'.repeat(64)
    expect(contentRefsIn({ parts: [{ input: { file: `cas:sha256-${a}`, list: [`see cas:sha256-${b}`, `cas:sha256-${a}`] } }] }, 8)).toEqual([a, b])
    expect(contentRefsIn([`cas:sha256-${a}`, `cas:sha256-${b}`], 1)).toEqual([a])
  })
})
