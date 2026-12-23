import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from './driver.js'

describe('who wrote, in SQL', () => {
  it('no statement sees the caller of another: each field alone, two databases open at once', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const key = 'ab'.repeat(31)
    type Caller = { actor: string; opId: string; factId: string; time: number; operationId: string; visibility: 'public' | 'encrypted'; readOnly: boolean }
    const base: Caller = { actor: `${key}01`, opId: 'c'.repeat(64), factId: 'd'.repeat(64), time: 5, operationId: 'one', visibility: 'encrypted', readOnly: false }
    const open = (c: Caller) => driver.openDb({
      dbRoot: null, cas, partition: 'private', actor: c.actor, opId: c.opId, factId: c.factId, opTimeMs: BigInt(c.time), readOnly: c.readOnly,
      onMissingCas: hash => { throw new Error(hash) }, introspection: { operationId: c.operationId, visibility: c.visibility },
    })
    const seen = (db: ReturnType<typeof open>) => db.query('SELECT actor(), op_id(), fact_id, op_time(), operation_id, visibility FROM chronolog_tx').rows[0]
    const told = (c: Caller) => [c.actor, c.opId, c.factId, c.time, c.operationId, c.visibility]
    const others: Partial<Caller>[] = [{ actor: `${key}02` }, { opId: 'e'.repeat(64) }, { factId: 'f'.repeat(64) }, { time: 6 }, { operationId: 'two' }, { visibility: 'public' }, { readOnly: true }]
    for (const change of others) {
      const other = { ...base, ...change }
      const [a, b] = [open(base), open(other)]
      expect(seen(b)).toEqual(told(other))
      expect(seen(a)).toEqual(told(base))
      expect(seen(a)).toEqual(told(base))
      expect(seen(b)).toEqual(told(other))
      a.close()
      expect(seen(b)).toEqual(told(other))
      b.close()
    }
  })
})
