import { describe, expect, it } from 'vitest'
import { createTopicReader, type TopicReaderView } from './live-view.js'
import { MAX_READ_VIEW_QUERY_MANY, type LogReadViewQuery, type LogReadViewQueryResult } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { openMessages } from './log-ux.fixture.js'

describe('LogReadView.queryMany', () => {
  it('executes batched queries locally and isolates per-item failures', async () => {
    const { session } = await openMessages()
    try {
      await session.write('messages', 'say', { text: 'hello' })
      const view = await session.readView()
      try {
        const results = await view.queryMany([
          { topic: 'messages', input: null },
          { topic: 'does-not-exist', input: null },
        ])
        expect(results).toHaveLength(2)
        expect(results[0]!.ok).toBe(true)
        expect(results[1]!.ok).toBe(false)
        if (!results[1]!.ok) expect(results[1]!.code).toBe('UNKNOWN_TOPIC')

        const tooMany = Array.from({ length: MAX_READ_VIEW_QUERY_MANY + 1 }, () => ({ topic: 'messages' }))
        await expect(view.queryMany(tooMany)).rejects.toMatchObject({ code: 'QUERY_MANY_LIMIT' })
      } finally {
        view.release()
      }
      await expect(view.queryMany([{ topic: 'messages' }])).rejects.toThrow('READ_VIEW_RELEASED')
    } finally {
      await session.close()
    }
  })

  it('batches queries in a single MessagePort RPC across serveLogApplication / connectLogApplication', async () => {
    const { session } = await openMessages()
    const channel = new MessageChannel()
    const stop = serveLogApplication(session, channel.port1)
    let postedMethods: string[] = []
    const origPost = channel.port2.postMessage.bind(channel.port2)
    channel.port2.postMessage = (msg: unknown) => {
      if (msg && typeof msg === 'object' && 'method' in msg) {
        postedMethods.push(String(msg.method))
      }
      origPost(msg)
    }

    const remote = await connectLogApplication(channel.port2)
    try {
      await session.write('messages', 'say', { text: 'remote-batch' })
      postedMethods = []
      const view = await remote.readView()
      try {
        const res = await view.queryMany([
          { topic: 'messages', input: null },
          { topic: 'messages', input: null },
          { topic: 'missing', input: null },
        ])
        expect(res.map(r => r.ok)).toEqual([true, true, false])
        expect(postedMethods.filter(m => m === 'readView.queryMany')).toHaveLength(1)
        expect(postedMethods.filter(m => m === 'readView.query')).toHaveLength(0)
      } finally {
        view.release()
      }
    } finally {
      remote.close()
      stop()
      channel.port1.close()
      channel.port2.close()
      await session.close()
    }
  })
})

describe('createTopicReader', () => {
  function mockView(opts: {
    stateRoot: string
    bindingsRoot?: string
    authorityRoot?: string | null
    topics: Record<string, { lastOp: string | null; value: unknown; fail?: boolean }>
    onQueryMany?: (requests: readonly LogReadViewQuery[]) => void
  }): TopicReaderView {
    const topicNames = Object.keys(opts.topics)
    return {
      revision: { digest: opts.stateRoot },
      stateRoot: opts.stateRoot,
      bindingsRoot: opts.bindingsRoot ?? 'b1',
      authorityRoot: opts.authorityRoot ?? null,
      topics: topicNames,
      topicLastOpId(topic: string) {
        if (!Object.hasOwn(opts.topics, topic)) throw new Error(`UNKNOWN_TOPIC:${topic}`)
        return opts.topics[topic]!.lastOp
      },
      async query<T>(topic: string): Promise<T> {
        const entry = opts.topics[topic]
        if (!entry) throw new Error(`UNKNOWN_TOPIC:${topic}`)
        if (entry.fail) throw Object.assign(new Error('BOOM'), { code: 'BOOM' })
        return entry.value as T
      },
      async queryMany(requests: readonly LogReadViewQuery[]): Promise<readonly LogReadViewQueryResult[]> {
        opts.onQueryMany?.(requests)
        return requests.map(({ topic }) => {
          const entry = opts.topics[topic]
          if (!entry) return { ok: false, code: 'UNKNOWN_TOPIC', message: `UNKNOWN_TOPIC:${topic}` }
          if (entry.fail) return { ok: false, code: 'BOOM', message: 'BOOM' }
          return { ok: true, value: entry.value }
        })
      },
      release() {},
    }
  }

  it('short-circuits unchanged stateRoot, batches only changed topics, projects once, and prunes closed keys', async () => {
    const batches: string[][] = []
    let projectCalls = 0
    let localFilter = 'all'
    const reader = createTopicReader({
      localKey: () => localFilter,
      queries: view => [
        { topic: 'wm', project: raw => { projectCalls++; return { ...(raw as object), projected: true } } },
        ...view.topics
          .filter(t => t.startsWith('proc/'))
          .map(t => ({ topic: t, key: `proc:${t}`, input: { slim: true } })),
        { topic: 'optional-topic', optional: true, fallback: 'absent' },
        { topic: 'flaky', fallback: () => 'recovered' },
      ],
      assemble: (_view, values) => ({
        filter: localFilter,
        wm: values.get('wm'),
        procs: [...values.entries()].filter(([k]) => k.startsWith('proc:')),
        opt: values.get('optional-topic'),
        flaky: values.get('flaky'),
      }),
    })

    // First derive: queries all present specs in 1 batch
    const v1 = mockView({
      stateRoot: 'root-1',
      topics: {
        wm: { lastOp: 'op-1', value: { count: 1 } },
        'proc/a': { lastOp: 'op-a1', value: { pid: 'a' } },
        flaky: { lastOp: 'op-f1', value: null, fail: true },
      },
      onQueryMany: reqs => batches.push(reqs.map(r => r.topic)),
    })
    const s1 = await reader.derive(v1)
    expect(s1.wm).toEqual({ count: 1, projected: true })
    expect(s1.opt).toBe('absent')
    expect(s1.flaky).toBe('recovered')
    expect(batches).toEqual([['wm', 'proc/a', 'flaky']])
    expect(projectCalls).toBe(1)

    // Identical root + localKey: 0 queries
    const s1Again = await reader.derive(v1)
    expect(s1Again).toBe(s1)
    expect(reader.stats.rootHits).toBe(1)
    expect(batches).toHaveLength(1)

    // Local key changes at same root: re-assembles from cache with 0 queries
    localFilter = 'active'
    const s1Filtered = await reader.derive(v1)
    expect(s1Filtered.filter).toBe('active')
    expect(batches).toHaveLength(1)
    expect(projectCalls).toBe(1)

    // Only proc/a advances (and proc/b opens): wm & flaky stay cached, 1 batch for [proc/a, proc/b]
    const v2 = mockView({
      stateRoot: 'root-2',
      topics: {
        wm: { lastOp: 'op-1', value: { count: 999 } },
        'proc/a': { lastOp: 'op-a2', value: { pid: 'a', step: 2 } },
        'proc/b': { lastOp: 'op-b1', value: { pid: 'b', step: 1 } },
        flaky: { lastOp: 'op-f1', value: null, fail: true },
      },
      onQueryMany: reqs => batches.push(reqs.map(r => r.topic)),
    })
    const s2 = await reader.derive(v2)
    expect(s2.wm).toEqual({ count: 1, projected: true })
    expect(batches).toEqual([['wm', 'proc/a', 'flaky'], ['proc/a', 'proc/b']])
    expect(projectCalls).toBe(1)

    // proc/b closes, then re-opens with same op id -> was pruned, so re-queried cleanly
    const v3 = mockView({
      stateRoot: 'root-3',
      topics: {
        wm: { lastOp: 'op-1', value: { count: 1 } },
        'proc/a': { lastOp: 'op-a2', value: { pid: 'a', step: 2 } },
        flaky: { lastOp: 'op-f1', value: null, fail: true },
      },
      onQueryMany: reqs => batches.push(reqs.map(r => r.topic)),
    })
    await reader.derive(v3)
    expect(batches).toHaveLength(2)

    const v4 = mockView({
      stateRoot: 'root-4',
      topics: {
        wm: { lastOp: 'op-1', value: { count: 1 } },
        'proc/a': { lastOp: 'op-a2', value: { pid: 'a', step: 2 } },
        'proc/b': { lastOp: 'op-b1', value: { pid: 'b', step: 99 } },
        flaky: { lastOp: 'op-f1', value: null, fail: true },
      },
      onQueryMany: reqs => batches.push(reqs.map(r => r.topic)),
    })
    const s4 = await reader.derive(v4)
    expect(batches).toEqual([['wm', 'proc/a', 'flaky'], ['proc/a', 'proc/b'], ['proc/b']])
    expect(s4.procs).toContainEqual(['proc:proc/b', { pid: 'b', step: 99 }])
  })
})
