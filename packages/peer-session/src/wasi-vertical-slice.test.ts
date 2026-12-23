import { describe, expect, it } from 'vitest'
import { seedStandardModules } from '@chronolog/materializer'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'

describe('chronolog/vfs on a log', () => {
  it('refuses to move a directory into its own subtree', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'alice', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    const std = await seedStandardModules(app.cas)
    expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    const run = async (command: string, args: unknown) => (await app.submit({ updates: [{ topic: 'vfs', input: { command, arguments: args } }] })).materialized()
    expect((await run('mkdir', { path: '/work' })).outcome).toBe('accepted')
    expect((await run('mkdir', { path: '/work/sub' })).outcome).toBe('accepted')
    const moved = await run('move', { from: '/work', to: '/work/sub/loop' })
    expect(moved.outcome).toBe('rejected')
    expect(moved.rejectionCode).toContain('vfs:cycle_detected')
  }, 60_000)
})
