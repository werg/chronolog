import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CONTENT_TREE_FETCH_LIMITS, fetchBoundedContent } from './content-fetch.js'
import { CONTENT_PROGRESS_INTERVAL_MS, ContentProgressEmitter, ContentReadProgress, type ContentProgress } from './log-content-progress.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'

/** Reports must only grow and end once, done, at the total when one is known. */
function checkReads(events: readonly ContentProgress[], ref: string, total?: number): void {
  const mine = events.filter(e => e.ref === ref)
  expect(mine.length).toBeGreaterThan(0)
  for (let i = 1; i < mine.length; i++) expect(mine[i]!.received).toBeGreaterThanOrEqual(mine[i - 1]!.received)
  expect(mine.filter(e => e.done)).toHaveLength(1)
  expect(mine.at(-1)!.done).toBe(true)
  for (const e of mine) {
    expect(e.total).toBe(total)
    if (total !== undefined) expect(e.received).toBeLessThanOrEqual(total)
  }
  if (total !== undefined) expect(mine.at(-1)!.received).toBe(total)
}

describe('content progress', () => {
  it('reports each read at most every interval and always its end; tracks nothing without a listener', () => {
    let now = 0
    const emitter = new ContentProgressEmitter(() => now)
    expect(emitter.active).toBe(false)
    const seen: ContentProgress[] = []
    const stop = emitter.on(p => seen.push(p))
    emitter.on(() => { throw new Error('a broken listener') })
    expect(emitter.active).toBe(true)
    const ref = `cas:sha256-${'a'.repeat(64)}`
    emitter.report({ ref, received: 1, done: false })
    emitter.report({ ref, received: 2, done: false })
    now += CONTENT_PROGRESS_INTERVAL_MS
    emitter.report({ ref, received: 3, done: false })
    // Another read is throttled on its own
    emitter.report({ ref: `cas:sha256-${'b'.repeat(64)}`, received: 9, done: false })
    emitter.report({ ref, received: 4, done: true })
    expect(seen.map(p => [p.ref.at(-1), p.received, p.done])).toEqual([['a', 1, false], ['a', 3, false], ['b', 9, false], ['a', 4, true]])
    stop()
    emitter.report({ ref, received: 5, done: true })
    expect(seen).toHaveLength(4)
  })

  it('a tree read whole reports its leaves\' bytes as they arrive, under its root, only when something was cold', async () => {
    const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leaves = await Promise.all(Array.from({ length: 6 }, (_, i) => source.put(utf8(`leaf ${i}`.padEnd(100, '.')), [], 'public')))
    const branch = await source.put(utf8('branch'), leaves.slice(0, 3).sort(), 'public')
    const root = await source.put(utf8('root'), [branch, ...leaves.slice(3)].sort(), 'public')
    const fetch = async (hashes: readonly string[]) => ({
      nodes: await Promise.all(hashes.map(async hash => ({ hash, encoded: (await source.getRaw(hash, 'public'))!, partition: 'public' as const }))),
      absent: [],
    })
    const read = async (cas: ContentAddressedStore) => {
      const events: ContentProgress[] = []
      const emitter = new ContentProgressEmitter(() => 0)
      emitter.on(p => events.push(p))
      const shown = new ContentReadProgress(emitter, [root])
      await fetchBoundedContent(cas, [root], CONTENT_TREE_FETCH_LIMITS, fetch, 'tree', {
        onNode: (h, bytes, links, fetched) => shown.node(h, bytes, links, fetched), onAnswer: () => shown.flush(),
      })
      shown.flush(true, true)
      return events
    }
    const cold = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const events = await read(cold)
    checkReads(events, `cas:sha256-${root}`)
    // Six leaves of 100 bytes: the interior nodes are not data
    expect(events.at(-1)!.received).toBe(600)
    // Held whole: nothing to show
    expect(await read(cold)).toEqual([])
  })

  it('a cold blob read reports up to its declared size, a held one nothing, and a page client hears the owner\'s reads while it listens', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['files'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    const file = new Uint8Array(3 * 1024 * 1024)
    for (let i = 0; i < file.length; i++) file[i] = (i * 31 + (i >>> 16)) & 0xff
    const ref = await app.content.put(file, { visibility: 'public' })
    const second = await app.content.put(file.slice(0, 2 * 1024 * 1024).reverse(), { visibility: 'public' })
    await app.sync()
    if (typeof ref !== 'object' || typeof second !== 'object' || ref.profile !== 'chronolog-blob-v2' || second.profile !== 'chronolog-blob-v2') throw new Error('expected public blobs')

    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    const events: ContentProgress[] = []
    const stop = reader.onContentProgress(p => events.push(p))
    expect(await reader.content.get(ref, { localOnly: true })).toBeNull()
    expect(await reader.content.get(ref, { offset: 0, length: 10, localOnly: true })).toBeNull()
    await expect(reader.content.get(ref, { maxBytes: 1 })).rejects.toThrow('CONTENT_READ_LIMIT_EXCEEDED')
    expect(events).toEqual([])
    expect(Buffer.from((await reader.content.get(ref))!).equals(file)).toBe(true)
    checkReads(events, `cas:sha256-${ref.hash}`, file.length)
    // Held now: a second read shows nothing; a range or a lone node never does
    events.length = 0
    await reader.content.get(ref)
    await reader.content.get(second, { offset: 0, length: 16 })
    expect(events).toEqual([])
    stop()

    // Through the page client: progress flows while it listens, and the owner tracks reads for it
    const { serveLogApplication, connectLogApplication } = await import('./log-owner.js')
    const served = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    const { port1, port2 } = new MessageChannel()
    const stopServing = serveLogApplication(served, port1, { access: 'read' })
    context.onTestFinished(() => { stopServing(); port1.close(); port2.close(); return served.close() })
    const remote = await connectLogApplication(port2)
    const heard: ContentProgress[] = []
    const unlisten = remote.onContentProgress(p => heard.push(p))
    await remote.sync()
    expect((await remote.content.get(second))!.byteLength).toBe(second.bytes)
    checkReads(heard, `cas:sha256-${second.hash}`, second.bytes)
    unlisten()
    // Not listening: the owner sends nothing for the next read
    heard.length = 0
    await remote.content.get(ref)
    expect(heard).toEqual([])
    remote.close()
  }, 60_000)
})
