import { it, expect } from 'vitest'
import fc from 'fast-check'
import { operation, operationStatus, invalidated, planOperations, mergeFields } from '@chronolog/peer-session'

it('matches a fixed-point invalidation oracle across delivery order, duplicates and gaps', () => {
  fc.assert(fc.property(fc.array(fc.nat(), { maxLength: 45 }), seed => {
    const tasks = seed.map((n, i) => operation({
      id: String(i), scope: 'log', basis: null, intent: n,
      reads: { [String(n % 7)]: String(i) }, writes: ['out/' + i],
      dependsOn: i ? [String(n % i)] : [],
    }))
    const expected = new Set(['2'])
    for (let pass = 0; pass <= seed.length; pass++) {
      for (let i = 0; i < seed.length; i++) {
        const n = seed[i]!
        if (n % 7 === 0 || (i && expected.has(String(n % i)))) expected.add(String(i))
      }
    }
    const delivered = [...tasks, ...tasks].reverse()
    expect(invalidated(delivered, ['0'], ['2'])).toEqual(expected)
    const order = planOperations(delivered).map(t => t.id)
    expect(order).toEqual(planOperations(tasks).map(t => t.id))
    for (const task of tasks) for (const dep of task.dependsOn) expect(order.indexOf(dep)).toBeLessThan(order.indexOf(task.id))
  }), { seed: 12581, numRuns: 160 })
})

it('matches independent fixed-cell assignments, including collisions', () => {
  fc.assert(fc.property(fc.array(fc.tuple(fc.integer(),fc.integer(),fc.integer())), rows => {
    const [base, mine, theirs] = [0,1,2].map(i => rows.map(row => row[i]))
    const value = rows.map(([b,m,t]) => b === t ? m : t)
    const conflicts = rows.flatMap(([b,m,t],i) => new Set([b,m,t]).size === 3 ? ['/' + i] : [])
    expect(mergeFields(base,mine,theirs)).toEqual({ value, conflicts })
  }), { seed: 19067, numRuns: 400 })
})

it('a recorded conflict cannot release an effect, even at finality', () => {
  const identity = { scope: 'app', id: 'save', author: 'alice', opId: 'original' }
  const receipt = { applicationId:'app', operationId:'save', author:'alice', opId:'original', excluded:false,
    finalized:true, materialized:{outcome:'accepted' as const, conflictRecorded:true} }
  expect(operationStatus(identity,receipt)).toEqual('conflicted')
  expect(operationStatus(identity,{...receipt,author:'bob'})).toEqual('unknown')
  expect(operationStatus(identity,{...receipt,opId:'other'})).toEqual('unknown')
})

it('a parked observer releases subscriptions and reads the settled outcome on resume', async () => {
  const { observeOperation } = await import('../../peer-session/src/operation-observer.js')
  const listeners = new Set<() => void>()
  const listen = (change: () => void) => { listeners.add(change); return () => { listeners.delete(change) } }
  const controller = new AbortController()
  let settled = false
  const source = {
    signal: controller.signal, onChange: listen, onStatus: listen,
    operations: { get: async () => ({ inspect: async () => ({ settled }) }) },
  }
  const iterator = observeOperation(source, {operationId:'save'}, {
    key: v => String(v.settled), terminal: v => v.settled,
  })[Symbol.asyncIterator]()
  expect((await iterator.next()).value).toEqual({ settled:false })
  settled = true
  for (const listener of listeners) listener()
  expect((await iterator.next()).value).toEqual({ settled:true })
  expect(listeners.size).toEqual(0)
  expect((await iterator.next()).done).toEqual(true)
  const idle = observeOperation(source, {operationId:'save'})[Symbol.asyncIterator]()
  await idle.next()
  controller.abort()
  expect(listeners.size).toEqual(0)
  expect((await idle.next()).done).toEqual(true)
})
