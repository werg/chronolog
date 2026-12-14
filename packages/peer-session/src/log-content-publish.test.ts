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
    const genesis = await createLog(service, { settlement: 'none', creator: owner, domains: [{ domain: 'notes', label: 'public', isDefaultDomain: true, topics: ['notes'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      offline = true
      for (let i = 0; i < 5; i++) await app.content.put(new TextEncoder().encode(`note ${i} written offline`), { visibility: 'public' })
      expect(app.content.unpublished).toBe(5)
      offline = false
      const before = puts
      await app.sync()
      expect(app.content.unpublished).toBe(0)
      expect(puts - before).toBe(1)
      expect(rootsSent).toBe(5)
    } finally { await app.close() }
  })
})
