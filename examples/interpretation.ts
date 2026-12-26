import assert from 'node:assert/strict'
import console from 'node:console'
import { bindApplicationSession, createLiveView, defineApplication, defineCommand, typedQuery } from '@chronolog/peer-session'
import { openLocalLog } from './local-log.ts'

const definition = defineApplication({
  id: 'counter',
  version: '1',
  commands: {
    add: defineCommand({ topic: 'counter', command: 'add', description: 'Add a number', input: { type: 'integer' } }),
  },
  queries: {
    total: typedQuery<number>()({ topic: 'counter', query: 'total', description: 'Read the total', input: { type: 'null' } }),
  },
})
const source = `import { defineReducer } from 'chronolog/reducer'
export default defineReducer({
  initialState: 0,
  commands: { add: { input: { type: 'integer' }, run(state, delta) { return state + delta } } },
  queries: { total: { input: { type: 'null' }, run(state) { return state } } },
})`
const [session] = await openLocalLog({
  imports: { counter: source },
  topics: { counter: { module: 'counter' } },
}, 1)
assert(session)
const app = bindApplicationSession(session, definition)
// Read the value and the order that produced it from the same immutable view.
const totals = createLiveView(app, async view => {
  const { events } = await view.readEvents({ topics: ['counter'] })
  return {
    total: view.topic('counter'),
    deltas: events.map(event => (event.payload as { arguments: number }).arguments),
  }
})
try {
  await totals.ready()
  const start = Date.now()
  for (const delta of [2, 1]) {
    const operation = await app.command('add', delta, { authorTimeMs: start + delta })
    assert.equal((await operation.materialized()).outcome, 'accepted')
  }
  const { value, revision } = await totals.refresh()
  assert.deepEqual(value, { total: 3, deltas: [1, 2] })
  assert.equal((await app.query('total', null)).value, value.total)
  console.log(JSON.stringify({ value, revision: revision.digest }, null, 2))
} finally {
  totals.close()
  await app.close()
}
