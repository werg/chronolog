import { seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

const rowsOf = async (app: LogApplicationSession) =>
  (await app.query<{ rows: { id: string }[] }>('tasks', { query: 'sql', arguments: { sql: 'SELECT id FROM tasks ORDER BY id', format: 'objects' } })).rows.map(r => r.id)

describe('the application session over a log service', () => {
  it('writes locally first, settles in the background, notifies changes, and reopens from the device', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const peer = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'tasks', label: 'public', isDefaultDomain: true, topics: ['tasks'], order: 'arrival' }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: peer.publicKeyHex, role: 'writer' })

    // The app's program, bound on-log once by the owner
    const setupStore = new MemoryBytesStore()
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas: new ContentAddressedStore({ store: setupStore }), sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const imports = await seedStandardModules(new ContentAddressedStore({ store: setupStore }))
    expect((await setup.bindTopic({ domain: 'tasks', topic: 'tasks', module: imports['chronolog/sql']!, imports })).ok).toBe(true)

    const sqliteDriver = await createSqliteCasDriver()
    const deviceA = new MemoryBytesStore()
    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: deviceA, sqliteDriver, syncIntervalMs: 0 })
    const b = await LogApplicationSession.open({ genesis, identity: peer, host, store: new MemoryBytesStore(), sqliteDriver, syncIntervalMs: 0 })
    await a.sync()
    await b.sync()
    expect(a.isAdministrator()).toBe(true)
    expect(b.isWriter()).toBe(true)
    expect(b.isAdministrator()).toBe(false)

    const changed: string[][] = []
    b.onChange(topics => changed.push([...topics]))

    const migrate = await a.command('tasks', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY)'] } })
    expect(await migrate.materialized()).toEqual({ outcome: 'accepted', rejectionCode: null })
    const insert = await a.submit({ updates: [{ topic: 'tasks', command: 'exec', input: { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id) VALUES (?)', params: ['a1'] }] } } }] })
    expect(await rowsOf(a)).toEqual(['a1'])
    expect(await insert.finalized()).toEqual({ outcome: 'accepted', rejectionCode: null })
    expect(a.status.pendingOperations).toBe(0)

    await b.sync()
    expect(await rowsOf(b)).toEqual(['a1'])
    expect(changed.some(t => t.includes('tasks'))).toBe(true)

    // A duplicate primary key: refused locally and when settled, on both devices
    const dup = await b.command('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id) VALUES (?)', params: ['a1'] }] } })
    expect((await dup.materialized()).outcome).toBe('rejected')
    expect((await dup.finalized()).outcome).toBe('rejected')

    // Reopened from the device store, offline: the table is there before any sync
    await a.close()
    const reopened = await LogApplicationSession.open({ genesis, identity: owner, host, store: deviceA, sqliteDriver, syncIntervalMs: 0 })
    reopened.setOnline(false)
    expect(await rowsOf(reopened)).toEqual(['a1'])
    await reopened.close()
    await b.close()
  }, 120_000)
})
