import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createBuiltinRuntime, sqliteProvider } from './builtin-providers.js'

it('prepares the declared SQLite runtime before public admission evaluates original history', async () => {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey }, privateLog: false,
    imports: { 'app/admission': `
      import { createAdmission, attestedAdmission } from 'chronolog/admission'
      import { openDb } from 'chronolog:sqlite'
      const check = () => {
        const db = openDb(null)
        try { return db.query('SELECT 7 AS value').rows[0][0] }
        finally { db.close() }
      }
      export default createAdmission({
        base: attestedAdmission,
        admit(state, input, ctx, base) {
          if (check() !== 7) throw Error('SQL_ADMISSION_FAILED')
          return base.admit(state, input, ctx)
        },
        query(state, input, ctx, base) {
          if (input?.kind === 'sql-check') return check()
          return base.query(state, input, ctx)
        }
      })
    ` },
    topics: {
      $admission: { module: 'app/admission' },
      count: { module: 'chronolog/crdt', export: 'pnCounter' },
    },
  })
  let loads = 0
  const session = await createApplicationSession({
    device, genesis: created.genesisBytes, casNodes: created.casNodes,
    builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => {
      loads++
      return WebAssembly.compile(await readFile(new URL('../../sqlite-cas/wasm/sqlite-cas.wasm', import.meta.url)))
    } })] }),
  })
  try {
    expect(loads).toBe(1)
    expect((await session.query('$admission', { kind: 'sql-check' })).value).toBe(7)
    const operation = await session.submit({ updates: [{ topic: 'count', input: { command: 'increment', arguments: { amount: 1 } } }] })
    expect((await operation.materialized()).outcome).toBe('accepted')
    expect((await session.query('count', { query: 'value', arguments: {} })).value).toMatchObject({ value: 1 })
    expect(loads).toBe(1)
  } finally { await session.close() }
})

it('provisions once when a received public batch first binds SQLite and then writes', async () => {
  const [owner, reader] = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
  const created = await createLogGenesis({ creator: { publicKey: owner!.identity.publicKey }, privateLog: false })
  const author = await createApplicationSession({
    device: owner!, genesis: created.genesisBytes, casNodes: created.casNodes,
    sqliteDriver: await createSqliteCasDriver(),
  })
  let loads = 0
  const replica = await createApplicationSession({
    device: reader!, genesis: created.genesisBytes, casNodes: created.casNodes,
    builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => {
      loads++
      return WebAssembly.compile(await readFile(new URL('../../sqlite-cas/wasm/sqlite-cas.wasm', import.meta.url)))
    } })] }),
  })
  try {
    expect(loads).toBe(0)
    const binding = await author.updateReducers({
      imports: { 'app/late-sql': `
        import { openDb } from 'chronolog:sqlite'
        export default {
          reduce(state, tx) {
            const db = openDb(state)
            try {
              db.exec('CREATE TABLE IF NOT EXISTS items (value TEXT NOT NULL)')
              db.exec('INSERT INTO items (value) VALUES (?)', [tx.payload.arguments.value])
              return { ok: true, state: db.commit() }
            } finally { db.close() }
          },
          query(state) {
            if (!state) return []
            const db = openDb(state)
            try { return db.query('SELECT value FROM items ORDER BY rowid').rows }
            finally { db.close() }
          }
        }
      ` },
      topics: { items: { module: 'app/late-sql' } },
    })
    expect((await binding.materialized()).outcome).toBe('accepted')
    const write = await author.submit({ updates: [{ topic: 'items', input: { command: 'append', arguments: { value: 'original' } } }] })
    expect((await write.materialized()).outcome).toBe('accepted')
    const facts = await author.exportFacts()
    await replica.mergeFacts(facts)
    expect(loads).toBe(1)
    expect((await replica.query('items')).value).toEqual([['original']])
    expect(replica.partitionRoots()).toEqual(author.partitionRoots())
    await replica.mergeFacts(facts)
    expect(loads).toBe(1)
    expect((await replica.query('items')).value).toEqual([['original']])
  } finally { await Promise.all([author.close(), replica.close()]) }
})
