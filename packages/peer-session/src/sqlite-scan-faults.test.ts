/**
 * A full-table SQLite query over a store that holds every page never fails with
 * MISSING_DEPENDENCY, however cold or small the CAS read cache: a fault on a held page loads it
 * with its siblings (the Merkle parent's links) and retries, and only re-faults of a node already
 * loaded in the same invocation count against the invocation's budget.
 */
import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { TopicKernel } from '@chronolog/materializer'
import { createLogGenesis, createApplicationSession, openApplicationDevice } from './index.js'

describe('SQLite scans over a cold, small CAS cache', () => {
  it('reads every row of a table larger than 256 pages', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const { genesis, casNodes } = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
      privateLog: false,
      topics: { items: { module: 'chronolog/sql' } },
    })
    const session = await createApplicationSession({ device, genesis, casNodes })
    const rows = 2_400
    try {
      await session.submit({ awaitMaterialized: true, updates: [{ topic: 'items', input: { command: 'migrate', arguments: { statements: ['CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT NOT NULL)'] } } }] })
      for (let from = 0; from < rows; from += 400) {
        const statements = Array.from({ length: 400 }, (_, i) => ({ sql: 'INSERT INTO items VALUES (?, ?)', params: [from + i, `${'x'.repeat(900)}${from + i}`] }))
        const done = await (await session.submit({ updates: [{ topic: 'items', input: { command: "exec", arguments: { statements } } }] })).materialized()
        expect(done.outcome, JSON.stringify(done)).toBe('accepted')
      }
      const state = session.topic('items')
      // A fresh reader over the same store, with a read cache far smaller than the table (~600 pages).
      const cas = new ContentAddressedStore({ store, maxCacheEntries: 256 })
      await cas.preload()
      await cas.putManyVerified(casNodes)
      const kernel = new TopicKernel({ genesis, cas, sqliteDriver: await createSqliteCasDriver() })
      try {
        const result = await kernel.query('items', { query: "sql", arguments: { sql: 'SELECT count(*) AS n, sum(length(body)) AS bytes FROM items', format: 'objects' } }, { ...kernel.topics, items: state }) as { rows: { n: number; bytes: number }[] }
        expect(result.rows[0]!.n).toBe(rows)
      } finally {
        kernel.sandbox.dispose()
      }
    } finally {
      await session.close()
    }
  }, 300_000)
})
