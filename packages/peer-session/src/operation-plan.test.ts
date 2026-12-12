import { expect, it } from 'vitest'
import { operation, mergeFields, invalidated, planOperations, operationStatus } from './operation-plan.js'

const op = (id: string, deps: string[] = []) => operation({ scope: 'editor', id, basis: 'a', intent: { command: id }, dependsOn: deps, writes: [id] })

it('snapshots immutable intent and rejects lossy inputs and ambiguous identities', () => {
  const intent = { value: [1] }
  const task = operation({ id: 'm', scope: 'a', basis: null, intent })
  intent.value.push(2)
  expect(task.intent.value).toEqual([1])
  expect(Object.isFrozen(task.intent.value)).toBe(true)
  for (const bad of [undefined, NaN, Infinity, new Date(), new Array(2)]) {
    expect(() => operation({ ...task, intent: bad })).toThrow()
  }
  expect(() => planOperations([task, operation({ ...task, intent: 2 })])).toThrow()
  expect(planOperations([task, task]).map(x => x.id)).toEqual(['m'])
})

it('orders dependencies, invalidates descendants and rejects cycles and undeclared hazards', () => {
  const build = operation({ ...op('build'), reads: { file: '1' } })
  const test = op('test', ['build'])
  const publish = op('publish', ['test'])
  const css = op('css')
  expect(planOperations([publish, test, css, build]).map(x => x.id)).toEqual(['build','css','test','publish'])
  expect([...invalidated([publish, css, test, build], ['file'])].sort()).toEqual(['build', 'publish', 'test'])
  expect(() => planOperations([test])).toThrow(/missing/)
  expect(() => planOperations([op('x', ['y']), op('y', ['x'])])).toThrow(/cycle/)
  expect(() => planOperations([build, op('file')])).toThrow(/unordered/)
})

it('distinguishes provisional acceptance from settlement and checks the requested identity', () => {
  const task = op('x')
  const receipt = { operationId: task.id, applicationId: task.scope, finalized: false, excluded: false, materialized: { outcome: 'accepted' as const } }
  expect(operationStatus(task, null)).toBe('unknown')
  expect(operationStatus(task, receipt)).toBe('provisional')
  expect(operationStatus(task, { ...receipt, finalized: true })).toBe('accepted')
  expect(operationStatus(task, { ...receipt, applicationId: 'other' })).toBe('unknown')
  expect(operationStatus(task, { ...receipt, excluded: true })).toBe('excluded')
})

it('merges disjoint fields but preserves conflicting values and deletion boundaries', () => {
  const base = {a:1, b:[1,2], c:{n:1}, 'x/y':0}
  const mine = {a:2, b:[2,2], 'x/y':1}
  const theirs = {a:1, b:[1,3], c:{n:2}, 'x/y':2}
  expect(mergeFields(base, mine, theirs)).toEqual({ value: {a:2,b:[2,3],c:{n:2},'x/y':2}, conflicts:['/c','/x~1y'] })
  expect(mergeFields(base, mine, base).value).toEqual(mine)
  expect(mergeFields([1], [], [2]).conflicts).toEqual([''])
})

it('rejects duplicate effects and requires dependencies across intermediate readers', () => {
  const write = op('file')
  const read = operation({ ...op('read', ['file']), reads: { file: 'a' }, effects: ['mail.1'] })
  const save = operation({ ...op('save', ['file']), writes: ['file'] })
  expect(() => planOperations([read, write, save])).toThrow(/unordered/)
  expect(planOperations([read, write, operation({ ...save, dependsOn:['read'] })])).toHaveLength(3)
  expect(() => planOperations([read, write, operation({ ...op('other'), effects:read.effects })])).toThrow(/duplicate effect/)
})

it('stops at the first differing successor even when state matches', async () => {
  const { compareSuccessors } = await import('./operation-plan.js')
  const observed = '0'.repeat(64)
  const steps = [{label:'open'}, {label:'save'}, {label:'close'}]
  const calls: string[] = []
  const report = await compareSuccessors(steps, observed, async (side, step) => {
    calls.push(step.label)
    return { result:'accepted', observed, effects:step.label === 'save' && side === 'checkpoint' ? ['upload'] : [] }
  })
  expect(calls).toEqual(['open','open','save','save'])
  expect(report.checks).toEqual(['open'])
  expect(report.mismatch?.label).toEqual('save')
  await expect(compareSuccessors([], observed, async () => ({result:'accepted',observed}))).rejects.toThrow()
})
