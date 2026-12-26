import { createLog, createLogIdentity, LogService } from '@chronolog/peer-session/log-service'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { laterCode } from './later-code.js'

const loaded = vi.hoisted(() => ({ authoring: 0 }))
vi.mock('./log-session-authoring.js', async original => { loaded.authoring++; return await original() })

describe('code that loads with its first use', () => {
  it('is loaded once, and again only after a load that failed', async () => {
    const load = vi.fn<() => Promise<{ readonly n: number }>>().mockRejectedValueOnce(new Error('offline')).mockResolvedValue({ n: 1 })
    const code = laterCode(load)
    expect(code.now).toBeNull()
    await expect(code()).rejects.toThrow('offline')
    expect(await Promise.all([code(), code()])).toEqual([{ n: 1 }, { n: 1 }])
    expect(code.now).toEqual({ n: 1 })
    expect(load).toHaveBeenCalledTimes(2)
  })

  it('is here for a first write that is made after the connection went', async context => {
    const { LogApplicationSession } = await import('./log-application.js')
    const identity = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const genesis = await createLog(host, { creator: identity, domains: [{ domain: 'app', privacy: { content: 'public' }, isDefaultDomain: true, topics: ['notes'] }] })
    expect(loaded.authoring).toBe(0)
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await vi.waitFor(() => { expect(loaded.authoring).toBe(1) })
  })
})
