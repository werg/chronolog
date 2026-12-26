import assert from 'node:assert/strict'
import console from 'node:console'
import { openLocalLog } from './local-log.ts'

const [session] = await openLocalLog({
  imports: {
    'app/counter': `export default {
    reduce(total, tx) { return { ok: true, state: total + tx.payload }; },
    query(total) { return total; }
  }`,
  },
  topics: { counter: { module: 'app/counter', initialState: 0 } },
}, 1)
assert(session)
try {
  const operation = await session.submit({ updates: [{ topic: 'counter', input: 3 }] })
  assert.equal((await operation.materialized()).outcome, 'accepted')
  const value = await session.query('counter', null)
  assert.equal(value, 3)
  console.log('Counter:', value)
} finally {
  await session.close()
}
