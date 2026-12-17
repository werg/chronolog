import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, type LogServiceApi } from './log-session.js'

describe('content that waited for the service', () => {
  it('goes in one request on the next sync, not one per root', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    let offline = false
    let puts = 0
    let rootsSent = 0
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'putContent') {
          return async (request: Parameters<LogService['putContent']>[0]) => {
            if (offline) throw new Error('LOG_SERVICE_UNREACHABLE: offline')
            puts += 1
            rootsSent += (request.body as { roots: readonly string[] }).roots.length
            return service.putContent(request)
          }
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const genesis = await createLog(service, { finality: 'none', creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      offline = true
      for (let i = 0; i < 5; i++) await app.content.put(new TextEncoder().encode(`note ${i} written offline`), { visibility: 'public' })
      expect(app.content.unpublished).toBe(5)
      expect(app.status.contentPublishError).toBe('LOG_SERVICE_UNREACHABLE: offline')
      offline = false
      const before = puts
      await app.sync()
      expect(app.content.unpublished).toBe(0)
      expect(app.status.contentPublishError).toBeUndefined()
      expect(puts - before).toBe(1)
      expect(rootsSent).toBe(5)
    } finally { await app.close() }
  })

  it('publish: background returns immediately, deduplicates concurrent publishContent, and finishes upload', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    let puts = 0
    let releasePut!: () => void
    const putGate = new Promise<void>(resolve => { releasePut = resolve })
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'putContent') {
          return async (request: Parameters<LogService['putContent']>[0]) => {
            puts += 1
            await putGate
            return service.putContent(request)
          }
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const genesis = await createLog(service, { finality: 'none', creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      const ref = await app.content.put(new TextEncoder().encode('fast-local-blob'), { visibility: 'public', publish: 'background' })
      expect(ref.profile).toBe('chronolog-blob-v2')
      if (ref.profile !== 'chronolog-blob-v2') throw new Error('expected public blob')
      // Local CAS already holds the bytes even while putContent is blocked on the network.
      expect(await app.content.get(ref, { localOnly: true })).toEqual(new TextEncoder().encode('fast-local-blob'))
      // A concurrent publishContent for the same root coalesces onto the already-in-flight upload.
      const concurrent = app.session.publishContent([ref.hash])
      releasePut()
      await concurrent
      await app.sync()
      expect(app.content.unpublished).toBe(0)
      expect(puts).toBe(1)
    } finally {
      releasePut()
      await app.close()
    }
  })
})

it('publishes the roots a write declares in one request and still sends available siblings of an incomplete tree', async () => {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(service, { finality: 'none', creator: identity,
    domains: [{ domain: 'notes', privacy: { content: 'public' }, isDefaultDomain: true, topics: ['notes'] }] })
  const app = await LogApplicationSession.open({ genesis, identity, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.sync()
    const put = (text: string, links: string[] = []) => app.cas.put(new TextEncoder().encode(text), links, 'public')
    const module = 'cas:sha256-' + await put('export default { reduce(state, tx) { return { ok: true, state: tx.payload } }, query(state) { return state } }')
    expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module })).ok).toBe(true)
    const batches: string[][] = []
    const send = service.putContent.bind(service)
    service.putContent = async request => {
      const result = await send(request)
      batches.push([...request.body.roots])
      return result
    }
    const roots = await Promise.all(Array.from({ length: 9 }, (_, i) => put('package ' + i)))
    const write = await app.submit({ operationId: 'install.all', updates: [{ topic: 'notes', input: 'all' }], content: roots })
    await app.sync()
    expect(await write.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(batches).toEqual([[...roots].sort()])
    const good = await put('available'), bad = await put('incomplete', ['e'.repeat(64)])
    const refused = await app.submit({ operationId: 'install.partial', updates: [{ topic: 'notes', input: 'partial' }], content: [good, bad] })
    await app.sync()
    expect(await refused.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'CONTENT_UNAVAILABLE' })
    expect(batches.slice(1)).toEqual([[good]])
    expect(await app.query('notes', null)).toBe('all')
  } finally { await app.close() }
}, 60_000)
