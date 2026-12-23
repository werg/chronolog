import { describe, expect, it, vi } from 'vitest'
import { IdlePrefetcher, contentRefsIn, deviceSavesData, type IdleJob, type IdlePrefetcherOptions } from './idle-prefetch.js'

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
    storageFree: () => Promise.resolve(undefined),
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

  it('replaces stale advice for one topic without losing another topic or a newer request', async () => {
    const h = harness()
    const old = h.prefetcher.enqueue(h.job('tree/a', 'advice', 3))
    h.prefetcher.enqueue(h.job('tree/b', 'advice'))
    h.state.onRequest = () => {
      h.state.onRequest = null
      h.prefetcher.enqueue({ key: 'tree/a', priority: 'advice', run: fetch => fetch(['new']) }, { replace: true })
      old.cancel()
    }
    await h.settle()
    expect(h.requests).toEqual([['tree/a:0'], ['tree/b:0'], ['new']])
  })

  it('yields ongoing lookahead to an active working set between requests', async () => {
    const h = harness()
    h.prefetcher.enqueue(h.job('cold', 'content', 2))
    h.state.onRequest = () => {
      h.state.onRequest = null
      h.prefetcher.enqueue(h.job('active', 'active'))
    }
    await h.settle(5000)
    expect(h.requests.map(r => r[0])).toEqual(['cold:0', 'active:0', 'cold:0', 'cold:1'])
  })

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

  it('stops a job at its limit over all the times it ran, and goes on with the next', async () => {
    const h = harness()
    h.state.onRequest = () => { if (h.requests.length === 2) h.prefetcher.preempt() }
    h.prefetcher.enqueue({ ...h.job('tree', 'content', 50), limit: 500 })
    h.prefetcher.enqueue(h.job('small', 'content', 2))
    await h.settle()
    expect(h.state.preempted).toBe(1)
    expect(h.requests.filter(r => r[0]!.startsWith('tree:'))).toHaveLength(5)
    expect(h.requests.filter(r => r[0]!.startsWith('small:'))).toHaveLength(2)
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

  it('runs no speculative work while the user saves data, and stops it at the next request once they turn it on; a resumed image still fills', async () => {
    const h = harness()
    h.state.saveData = true
    h.prefetcher.enqueue(h.job('a', 'explicit', 2))
    h.prefetcher.enqueue({ ...h.job('image', 'image', 2), allowance: 1_000_000 })
    await h.settle(60_000)
    expect(h.requests).toEqual([['image:0'], ['image:1']])
    // Kept, not dropped: once data saver is off the job runs
    expect(h.prefetcher.queued).toEqual(['a'])
    h.state.saveData = false
    h.state.onRequest = () => { h.state.onRequest = null; h.state.saveData = true }
    h.prefetcher.poke()
    await h.settle(120_000)
    expect(h.requests.slice(2)).toEqual([['a:0']])
  })

  it('takes data saver from the user\'s explicit signal only, never from the link\'s type or speed', () => {
    const cases: [unknown, boolean][] = [
      [{ saveData: true }, true],
      [{ saveData: false, effectiveType: '2g' }, false],
      [{ effectiveType: 'slow-2g' }, false],
      [{ type: 'cellular' }, false],
      [undefined, false],
    ]
    for (const [connection, saves] of cases) {
      vi.stubGlobal('navigator', { connection })
      expect(deviceSavesData()).toBe(saves)
    }
    vi.unstubAllGlobals()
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

it('promotes the running key without restarting it or letting its old handle cancel it', async () => {
  const h = harness()
  const old = h.prefetcher.enqueue(h.job('same', 'programs', 2))
  h.state.onRequest = () => {
    h.state.onRequest = null
    h.prefetcher.enqueue(h.job('same', 'explicit', 2))
    old.cancel()
    h.prefetcher.enqueue(h.job('other', 'advice'))
  }
  await h.settle()
  expect(h.state.preempted).toBe(0)
  expect(h.requests).toEqual([['same:0'], ['same:1'], ['other:0']])
})

it('a lower priority duplicate cannot cancel a foreground hint', async () => {
  const h = harness()
  h.prefetcher.enqueue(h.job('same', 'explicit'))
  h.prefetcher.enqueue(h.job('same', 'content')).cancel()
  await h.settle()
  expect(h.requests).toEqual([['same:0']])
})

it('speculative preemption leaves active/explicit jobs uninterrupted while still preempting background jobs', async () => {
  const h = harness()
  h.prefetcher.enqueue(h.job('active-job', 'active', 2))
  h.state.onRequest = () => {
    h.state.onRequest = null
    h.prefetcher.preempt('speculative')
  }
  await h.settle()
  expect(h.state.preempted).toBe(0)
  expect(h.requests).toEqual([['active-job:0'], ['active-job:1']])

  const h2 = harness()
  h2.prefetcher.enqueue(h2.job('bg-job', 'programs', 2))
  h2.state.onRequest = () => {
    h2.state.onRequest = null
    h2.prefetcher.preempt('speculative')
  }
  await h2.settle()
  expect(h2.state.preempted).toBe(1)
})
