import assert from 'node:assert/strict'
import test from 'node:test'
import { planAuthenticationBatches } from './lib/page-proof-batches.mjs'

const facts = n => Array.from({ length: n }, (_, i) => ({ id: `f${String(i).padStart(3, '0')}` }))
const ids = list => list.map(f => f.id).sort()

test('incremental authentication batches: reuses full batches and proves only the open one when facts arrive', () => {
  const first = planAuthenticationBatches(facts(20), [], { size: 16 })
  assert.deepEqual(first.reuse, [])
  assert.deepEqual(first.fresh.map(b => b.length), [16, 4])
  const cached = first.fresh.map(b => ({ ids: ids(b) }))
  // Nothing new: both batches reused, nothing proved
  assert.deepEqual(planAuthenticationBatches(facts(20), cached, { size: 16 }), { reuse: cached, fresh: [] })
  // One more fact: the full batch stays, the open one is proved again with it
  const next = planAuthenticationBatches(facts(21), cached, { size: 16 })
  assert.deepEqual(next.reuse, [cached[0]])
  assert.deepEqual(next.fresh.map(ids), [ids(facts(21).slice(16))])
})

test('incremental authentication batches: never reuses a batch with a fact the proof no longer covers, and keeps the batch limit', () => {
  const cached = [{ ids: ids(facts(16)) }]
  const withoutOne = facts(16).slice(1)
  assert.deepEqual(planAuthenticationBatches(withoutOne, cached, { size: 16 }), { reuse: [], fresh: [withoutOne] })
  assert.throws(() => planAuthenticationBatches(facts(17), [], { size: 4, maxBatches: 4 }), /More than 16 facts/u)
  assert.throws(() => planAuthenticationBatches([{ id: 'a' }, { id: 'a' }], []), /repeat/u)
})
