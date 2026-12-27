import { describe, expect, it, vi } from 'vitest'
import { IdlePrefetcher, type IdleJob, type IdlePrefetcherOptions } from './idle-prefetch.js'

/** An idle prefetcher on a manual clock and scheduler, over a fetch that records what it was asked. */
function harness(options: Partial<IdlePrefetcherOptions> & { bytesPerRequest?: number } = {}) {
  let now = 0
  const tasks: (() => void)[] = []
  const timers: { at: number; work: () => void }[] = []
  const requests: string[][] = []
  const state = { onRequest: null as (() => void) | null }
  const prefetcher = new IdlePrefetcher({
    fetch: async (hashes, { signal, onBytes }) => {
      signal.throwIfAborted()
      requests.push([...hashes])
      state.onRequest?.()
      await Promise.resolve()
      onBytes(options.bytesPerRequest ?? 100)
    },
    schedule: work => { tasks.push(work) },
    later: (work, ms) => { timers.push({ at: now + ms, work }) },
    busy: () => false,
    saveData: () => false,
    storageFree: () => Promise.resolve(undefined),
    ...options,
  })
  /** Run everything scheduled, and the timers due by `until`, until nothing is left. */
  const settle = async (until = now): Promise<void> => {
    for (let i = 0; i < 1000; i++) {
      await vi.dynamicImportSettled()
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
  return { prefetcher, requests, state, settle, job }
}

describe('idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch)', () => {
  it('reports failed jobs, keeps the queue moving and ignores deliberate stops', async () => {
    const onError = vi.fn()
    const h = harness({ onError })
    const failure = new Error('CAS read failed')
    h.prefetcher.enqueue({ ...h.job('bad', 'explicit'), run: async () => { throw failure } })
    const cancel = h.prefetcher.enqueue(h.job('cancel', 'explicit'))
    h.state.onRequest = () => { h.state.onRequest = null; cancel.cancel() }
    h.prefetcher.enqueue(h.job('after', 'explicit'))
    await h.settle()
    expect(onError).toHaveBeenCalledTimes(1)
    expect(onError).toHaveBeenCalledWith(failure)
    expect(h.requests).toEqual([['cancel:0'], ['after:0']])
  })

  it('a job stopped while it does something else leaves no unhandled rejection, and runs again whole', async () => {
    const unhandled: unknown[] = []
    const note = (reason: unknown): void => { unhandled.push(reason) }
    process.on('unhandledRejection', note)
    try {
      const onError = vi.fn()
      const h = harness({ onError })
      let runs = 0
      h.prefetcher.enqueue({ key: 'saved session', priority: 'explicit', run: async fetch => {
        runs++
        const first = fetch(['metadata'])
        // The job reads its store before it waits for the request: the stop comes in between
        await new Promise(resolve => setTimeout(resolve, 5))
        await Promise.all([first, fetch(['memory'])])
      } })
      h.state.onRequest = () => { h.state.onRequest = null; h.prefetcher.preempt() }
      await h.settle()
      await vi.waitFor(async () => { await h.settle(1000); expect(h.prefetcher.queued).toEqual([]) })
      expect(unhandled).toEqual([])
      expect(onError).not.toHaveBeenCalled()
      expect(runs).toBe(2)
      expect(h.requests).toEqual([['metadata'], ['metadata'], ['memory']])
    } finally {
      process.off('unhandledRejection', note)
    }
  })

  it('fills a resumed image at full speed: 64 MiB in 64 requests, with no wait between them, and stops at its size', async () => {
    const MiB = 1024 * 1024
    const h = harness({ bytesPerRequest: MiB })
    h.prefetcher.enqueue({ ...h.job('image', 'image', 80), allowance: 64 * MiB })
    h.prefetcher.enqueue(h.job('c', 'content', 4))
    // No timer runs: nothing waits for a rate
    await h.settle()
    expect(h.requests.filter(r => r[0]!.startsWith('image:'))).toHaveLength(64)
    expect(h.requests.filter(r => r[0]!.startsWith('c:'))).toHaveLength(4)
    expect(h.prefetcher.spent).toBe(68 * MiB)
    expect(h.prefetcher.queued).toEqual([])
  })

  it('holds to its ceiling: the session total, lowered to the store\'s free space, at most one request over', async () => {
    const h = harness({ budget: { totalBytes: 2500 }, bytesPerRequest: 600 })
    h.prefetcher.enqueue(h.job('a', 'advice', 10))
    await h.settle(10 * 60_000)
    expect(h.requests).toHaveLength(5)
    expect(h.prefetcher.spent).toBe(3000)
    expect(h.prefetcher.queued).toEqual([])
    h.prefetcher.enqueue(h.job('b', 'explicit'))
    h.prefetcher.enqueue({ ...h.job('image', 'image'), allowance: 1_000_000 })
    await h.settle(20 * 60_000)
    expect(h.requests).toHaveLength(5)

    const small = harness({ storageFree: () => Promise.resolve(1000), bytesPerRequest: 600 })
    small.prefetcher.enqueue(small.job('a', 'advice', 10))
    await small.settle(60_000)
    expect(small.requests).toHaveLength(2)

    // One fetch of a tree takes many requests: it stops between them too, not after the whole tree
    let rounds = 0
    const tree = harness({ budget: { totalBytes: 2500 }, fetch: async (_hashes, { signal, onBytes }) => {
      for (; rounds < 10; rounds++) {
        signal.throwIfAborted()
        await Promise.resolve()
        onBytes(600)
      }
    } })
    tree.prefetcher.enqueue(tree.job('tree', 'advice'))
    await tree.settle(60_000)
    expect(rounds).toBe(5)
    expect(tree.prefetcher.spent).toBe(3000)
    expect(tree.prefetcher.queued).toEqual([])
  })

  /** A prefetcher whose runner comes when the test says so. */
  function loading(options: Partial<IdlePrefetcherOptions> = {}) {
    const h = harness(options)
    const loads: { come: () => void; fail: (error: Error) => void }[] = []
    const ran: string[] = []
    const prefetcher = new IdlePrefetcher({
      fetch: async hashes => { ran.push(...hashes) },
      schedule: work => { setTimeout(work, 0) },
      busy: () => false,
      saveData: () => false,
      storageFree: () => Promise.resolve(undefined),
      ...options,
    }, () => new Promise((resolve, reject) => {
      loads.push({ come: () => { resolve(import('./idle-prefetch-run.js')) }, fail: reject })
    }))
    const done = async (): Promise<void> => { await vi.waitFor(() => expect(prefetcher.queued).toEqual([])) }
    return { prefetcher, loads, ran, done, job: h.job }
  }

  it('takes jobs before its runner is loaded, keeping order, duplicates and `replace`', async () => {
    const l = loading()
    const released: string[] = []
    const cancelled = l.prefetcher.enqueue(l.job('cancelled', 'explicit'))
    cancelled.onRelease!(() => released.push('cancelled'))
    l.prefetcher.enqueue(l.job('first', 'advice')).onRelease!(() => released.push('first'))
    const duplicate = l.prefetcher.enqueue(l.job('first', 'advice', 5))
    duplicate.onRelease!(() => released.push('duplicate'))
    duplicate.cancel()
    l.prefetcher.enqueue(l.job('second', 'advice'))
    l.prefetcher.enqueue(l.job('replaced', 'content')).onRelease!(() => released.push('replaced'))
    l.prefetcher.enqueue(l.job('replaced', 'content', 2), { replace: true })
    cancelled.cancel()
    expect(released).toEqual(['duplicate', 'replaced', 'cancelled'])
    expect(l.prefetcher.queued).toEqual(['first', 'second', 'replaced'])
    expect(l.loads).toHaveLength(1)
    l.loads[0]!.come()
    await l.done()
    expect(l.ran).toEqual(['first:0', 'second:0', 'replaced:0', 'replaced:1'])
    expect(released).toEqual(['duplicate', 'replaced', 'cancelled', 'first'])
    // A handle taken before the runner came still drops its job afterwards
    const later = l.prefetcher.enqueue(l.job('later', 'explicit'))
    later.cancel()
    expect(l.prefetcher.queued).toEqual([])
    expect(l.loads).toHaveLength(1)
  })

  it('closed while its runner loads, releases every job and starts nothing', async () => {
    const onError = vi.fn()
    const l = loading({ onError })
    const released = vi.fn()
    l.prefetcher.enqueue(l.job('a', 'explicit')).onRelease!(released)
    l.prefetcher.close()
    expect(released).toHaveBeenCalledTimes(1)
    l.loads[0]!.come()
    await vi.dynamicImportSettled()
    await new Promise(resolve => setTimeout(resolve, 5))
    expect(l.ran).toEqual([])
    expect(l.prefetcher.queued).toEqual([])
    expect(onError).not.toHaveBeenCalled()
  })

  it('reports a runner that does not load, releases the waiting jobs and asks again with the next', async () => {
    const onError = vi.fn()
    const l = loading({ onError })
    const released = vi.fn()
    l.prefetcher.enqueue(l.job('a', 'explicit')).onRelease!(released)
    const failure = new Error('offline')
    l.loads[0]!.fail(failure)
    await vi.waitFor(() => expect(released).toHaveBeenCalledTimes(1))
    expect(onError).toHaveBeenCalledWith(failure)
    expect(l.prefetcher.queued).toEqual([])
    l.prefetcher.enqueue(l.job('b', 'explicit'))
    expect(l.loads).toHaveLength(2)
    l.loads[1]!.come()
    await l.done()
    expect(l.ran).toEqual(['b:0'])
  })

  it('refuses a bad budget at once', () => {
    expect(() => harness({ budget: { totalBytes: -1 } })).toThrow('IDLE_PREFETCH_BUDGET_INVALID')
  })
})
