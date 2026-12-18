import { describe, expect, it } from 'vitest'
import { createLiveView, createTopicReader, type TopicReaderView } from './live-view.js'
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

  it('re-queries when the same output key selects a different topic or input', async () => {
    let name = 'left'
    let pid = 'first'
    const reader = createTopicReader({
      localKey: () => name + '/' + pid,
      queries: () => [{ key: 'selected', topic: name, input: { arguments: { pid } } }],
      assemble: (_, values) => values.get('selected'),
    })
    const view = mockView({ stateRoot: 'root', topics: {
      left: { lastOp: 'same', value: 'first' }, right: { lastOp: 'same', value: 'right' },
    } })
    const selected = { ...view, queryMany: async (requests: readonly LogReadViewQuery[]) =>
      requests.map(r => ({ ok: true as const, value: [r.topic, r.input] })) }
    await reader.derive(selected)
    pid = 'second'
    expect(await reader.derive(selected)).toEqual(['left', { arguments: { pid } }])
    name = 'right'
    expect(await reader.derive(selected)).toEqual(['right', { arguments: { pid } }])
    await reader.derive({ ...selected, stateRoot: 'unrelated' })
    expect(reader.stats.misses).toBe(3)
  })

  it('bounds large batches and preserves spec order across mixed hits and misses', async () => {
    const batches: number[] = []
    const names = Array.from({ length: MAX_READ_VIEW_QUERY_MANY + 1 }, (_, i) => 'tree/' + i)
    const topics = Object.fromEntries(names.map(name => [name, { lastOp: 'spawn', value: name }]))
    const view = (stateRoot: string) => mockView({
      stateRoot, topics, onQueryMany: requests => batches.push(requests.length),
    })
    const reader = createTopicReader({
      queries: v => v.topics.map(topic => ({ topic })),
      assemble: (_, values) => [...values.values()],
    })
    expect(await reader.derive(view('first'))).toEqual(names)
    expect(batches).toEqual([MAX_READ_VIEW_QUERY_MANY, 1])
    topics['tree/0'] = { lastOp: 'step', value: 'updated' }
    expect(await reader.derive(view('next'))).toEqual(['updated', ...names.slice(1)])
    expect(batches).toEqual([MAX_READ_VIEW_QUERY_MANY, 1, 1])
  })

  it('retries transient fallbacks at the same root without rereading successful topics', async () => {
    const batches: string[][] = []
    const reader = createTopicReader({
      queries: () => [{ topic: 'wm' }, { topic: 'jobs', fallback: null, cacheFallback: false }],
      assemble: (_, values) => values.get('jobs'),
    })
    const view = (fail: boolean) => mockView({
      stateRoot: 'root',
      topics: { wm: { lastOp: null, value: {} }, jobs: { lastOp: null, value: 'ready', fail } },
      onQueryMany: requests => batches.push(requests.map(r => r.topic)),
    })
    expect(await reader.derive(view(true))).toBeNull()
    expect(await reader.derive(view(false))).toBe('ready')
    expect(await reader.derive(view(false))).toBe('ready')
    expect(batches).toEqual([['wm', 'jobs'], ['jobs']])
  })

  it('reports the same changed keys after an assembly failure', async () => {
    let fail = false
    const reader = createTopicReader({
      queries: () => [{ topic: 'wm' }],
      assemble: (_view, _values, { changedKeys }) => {
        if (fail) throw Error('assembly failed')
        return [...changedKeys]
      },
    })
    const view = (root: string) => mockView({ stateRoot: root, topics: { wm: { lastOp: root, value: root } } })
    await reader.derive(view('a'))
    fail = true
    await expect(reader.derive(view('b'))).rejects.toThrow('assembly failed')
    fail = false
    expect(await reader.derive(view('b'))).toEqual(['wm'])
  })

  it('does not repopulate a cleared cache from an outstanding read', async () => {
    const reader = createTopicReader({
      queries: () => [{ topic: 'wm' }],
      assemble: (_, values) => values.get('wm'),
    })
    const view = (value: string) => mockView({ stateRoot: 'root', topics: { wm: { lastOp: null, value } } })
    const pending = reader.derive(view('before'))
    reader.clear()
    expect(await pending).toBe('before')
    expect(await reader.derive(view('after'))).toBe('after')
  })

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

  it('supports staged followUp queries and reports changedKeys / changedTopics natively', async () => {
    const batches: string[][] = []
    const reader = createTopicReader({
      queries: () => [{ topic: 'index' }],
      followUp: (_view, values) => {
        const active = (values.get('index') as { active: string[] } | undefined)?.active ?? []
        return active.map(topic => ({ topic, key: `item:${topic}` }))
      },
      assemble: (_view, values, { changedKeys, changedTopics }) => ({
        index: values.get('index'),
        items: Object.fromEntries([...values.entries()].filter(([k]) => k.startsWith('item:'))),
        changedKeys: [...changedKeys].sort(),
        changedTopics: [...changedTopics].sort(),
      }),
    })

    const s1 = await reader.derive(mockView({
      stateRoot: 'r1',
      topics: {
        index: { lastOp: 'i1', value: { active: ['doc/a', 'doc/b'] } },
        'doc/a': { lastOp: 'a1', value: 'A1' },
        'doc/b': { lastOp: 'b1', value: 'B1' },
        'doc/dormant': { lastOp: 'd1', value: 'NEVER_READ' },
      },
      onQueryMany: reqs => batches.push(reqs.map(r => r.topic)),
    }))
    expect(batches).toEqual([['index'], ['doc/a', 'doc/b']])
    expect(s1.changedKeys).toEqual(['index', 'item:doc/a', 'item:doc/b'])
    expect(s1.changedTopics).toEqual(['doc/a', 'doc/b', 'index'])

    // Only doc/b advances: index and doc/a stay cached
    const s2 = await reader.derive(mockView({
      stateRoot: 'r2',
      topics: {
        index: { lastOp: 'i1', value: { active: ['doc/a', 'doc/b'] } },
        'doc/a': { lastOp: 'a1', value: 'A1' },
        'doc/b': { lastOp: 'b2', value: 'B2' },
        'doc/dormant': { lastOp: 'd1', value: 'NEVER_READ' },
      },
      onQueryMany: reqs => batches.push(reqs.map(r => r.topic)),
    }))
    expect(batches).toEqual([['index'], ['doc/a', 'doc/b'], ['doc/b']])
    expect(s2.changedKeys).toEqual(['item:doc/b'])
    expect(s2.changedTopics).toEqual(['doc/b'])

    // doc/b is closed from index: reported in changedKeys / changedTopics and pruned
    const s3 = await reader.derive(mockView({
      stateRoot: 'r3',
      topics: {
        index: { lastOp: 'i2', value: { active: ['doc/a'] } },
        'doc/a': { lastOp: 'a1', value: 'A1' },
        'doc/b': { lastOp: 'b2', value: 'B2' },
      },
      onQueryMany: reqs => batches.push(reqs.map(r => r.topic)),
    }))
    expect(batches).toEqual([['index'], ['doc/a', 'doc/b'], ['doc/b'], ['index']])
    expect(s3.changedKeys).toEqual(['index', 'item:doc/b'])
    expect(s3.changedTopics).toEqual(['doc/b', 'index'])
  })

  it('invalidates cached topic when topicStateRoot changes even if topicLastOpId stays unchanged (out-of-order concurrent write)', async () => {
    let queries = 0
    const reader = createTopicReader({
      queries: () => [{ topic: 'journal' }],
      assemble: (_view, values, info) => ({
        rows: values.get('journal') as string[],
        changedTopics: [...info.changedTopics],
      }),
    })
    const makeView = (stateRoot: string, topicRoot: string, rows: string[]): TopicReaderView => ({
      revision: { digest: stateRoot },
      stateRoot,
      authorityRoot: 'auth-1',
      bindingsRoot: 'bind-1',
      topics: ['journal'],
      topicLastOpId: () => 'op-B',
      topicStateRoot: () => topicRoot,
      query: async <T = unknown>() => { queries++; return rows as T },
      release() {},
    })

    const r1 = await reader.derive(makeView('sr-1', 'tr-1', ['B1']))
    expect(r1.rows).toEqual(['B1'])
    expect(queries).toBe(1)

    // Out-of-order concurrent write A1 lands before B1: topicLastOpId is still 'op-B',
    // but stateRoot and topicStateRoot both advance. Must re-query instead of serving stale ['B1']!
    const r2 = await reader.derive(makeView('sr-2', 'tr-2', ['A1', 'B1']))
    expect(r2.rows).toEqual(['A1', 'B1'])
    expect(r2.changedTopics).toEqual(['journal'])
    expect(queries).toBe(2)

    // Real LogReadView exposes topicStateRoot across MessagePort proxy and changes on write
    const { session } = await openMessages()
    const ch = new MessageChannel()
    const stop = serveLogApplication(session, ch.port1)
    const remote = await connectLogApplication(ch.port2)
    try {
      const v1 = await remote.readView()
      const root1 = v1.topicStateRoot?.('messages') ?? null
      v1.release()
      expect(root1).toMatch(/^[0-9a-f]{64}$/u)

      await session.write('messages', 'say', { text: 'hello' })
      const v2 = await remote.readView()
      const root2 = v2.topicStateRoot?.('messages') ?? null
      v2.release()
      expect(root2).toMatch(/^[0-9a-f]{64}$/u)
      expect(root2).not.toBe(root1)
    } finally {
      remote.close()
      stop()
      await session.close()
    }
  })
})

describe('createLiveView pauseWhenHidden', () => {
  it('pauses re-derives while hidden and coalesces into one catch-up on visibility return', async () => {
    let rev = 1
    let hidden = false
    const changeListeners = new Set<(c: { kind: string }) => void>()
    const visListeners = new Set<() => void>()
    let derives = 0
    const view = createLiveView(
      {
        readView: async () => ({ revision: { digest: `r${rev}` }, release() {} }),
        onChange: fn => { changeListeners.add(fn); return () => changeListeners.delete(fn) },
        onStatus: () => () => {},
      },
      () => { derives++; return rev },
      {
        pauseWhenHidden: true,
        visibilityDocument: {
          get hidden() { return hidden },
          addEventListener: (_t, fn) => { visListeners.add(fn) },
          removeEventListener: (_t, fn) => { visListeners.delete(fn) },
        },
      },
    )
    try {
      expect((await view.ready()).value).toBe(1)
      expect(derives).toBe(1)

      hidden = true
      for (const fn of visListeners) fn()
      expect(view.paused).toBe(true)

      rev = 2
      for (const fn of changeListeners) fn({ kind: 'materialized' })
      rev = 3
      for (const fn of changeListeners) fn({ kind: 'materialized' })
      await new Promise(r => setTimeout(r, 15))
      expect(derives).toBe(1)

      // Manual pause remains active even if visibility returns
      view.pause()
      hidden = false
      for (const fn of visListeners) fn()
      await new Promise(r => setTimeout(r, 15))
      expect(view.paused).toBe(true)
      expect(derives).toBe(1)

      view.resume()
      await new Promise(r => setTimeout(r, 15))
      expect(view.paused).toBe(false)
      expect(derives).toBe(2)
      expect(view.snapshot?.value).toBe(3)
    } finally {
      view.close()
      expect(visListeners.size).toBe(0)
    }
  })
})

describe('domain content visibility, warmCompute, and explicit prefetch priority', () => {
  it('infers public/private content visibility from genesis domains and proxies warmCompute through LogOwner', async () => {
    const { session } = await openMessages()
    expect(session.content.visibilityFor('app')).toBe('public')
    expect(session.content.visibilityFor()).toBe('public')
    const ref = await session.content.put(new Uint8Array([1, 2, 3]), { domain: 'app', publish: 'background' })
    expect(ref.profile).toBe('chronolog-blob-v2')
    expect(await session.warmCompute()).toBe(false)

    const channel = new MessageChannel()
    const stop = serveLogApplication(session, channel.port1)
    const remote = await connectLogApplication(channel.port2)
    try {
      expect(await remote.warmCompute()).toBe(false)
      const remoteRef = await remote.content.put(new Uint8Array([4, 5, 6]), { domain: 'app', publish: 'background' })
      expect(remoteRef.profile).toBe('chronolog-blob-v2')
      const handle = remote.prefetch({ topic: 'messages' }, { priority: 'active' })
      handle.cancel()
    } finally {
      remote.close()
      stop()
      channel.port1.close()
      channel.port2.close()
      await session.close()
    }
  })
})

it('retains the write identity and failure phase through the owner port', async () => {
  const { session } = await openMessages()
  const channel = new MessageChannel()
  const stop = serveLogApplication(session, channel.port1, {
    extensions: { methods: { uncloneable: () => () => null, fail() {
      throw Object.assign(Error('lost reply'), { operationId: 'op1', phase: 'materialized', code: 'LOST', input: 'private' })
    } } },
  })
  const remote = await connectLogApplication(channel.port2)
  try {
    await expect(remote.extensions.call('uncloneable', [])).rejects.toMatchObject({ code: 'LOG_OWNER_ERROR' })
    const write = await remote.write('messages', 'say', { text: 'once' }, { operationId: 'wait' })
    const signal = AbortSignal.abort(Error('interrupted'))
    await expect(write.materialized({ signal })).rejects.toMatchObject({ operationId: 'wait', phase: 'materialized' })
    await expect(write.materialized()).resolves.toMatchObject({ outcome: 'accepted' })
    await expect(remote.extensions.call('fail', [])).rejects.toMatchObject({ operationId: 'op1', phase: 'materialized', code: 'LOST' })
    await expect(remote.submit({ operationId: 'op2', updates: [] })).rejects.toMatchObject({ operationId: 'op2', phase: 'submit' })
    await expect(session.submit({ operationId: 'op3', updates: [] })).rejects.toMatchObject({ operationId: 'op3', phase: 'submit' })
  } finally {
    remote.close()
    stop()
    channel.port1.close()
    channel.port2.close()
    await session.close()
  }
})
