import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import {
  commitExecutionPartition,
  executionHandle,
  readAllExecutionHandles,
  readAllExecutionOps,
  readExecutionPartitionSync,
} from '@chronolog/materializer'
import type { JsonValue } from '@chronolog/protocol'
import { projectBranchExecutionState } from './branch-execution.js'

const id = (n: number): string => n.toString(16).padStart(64, '0')
const author = '07'.repeat(1952), logId = id(8)
const reducers = (topics: readonly string[], groups: Readonly<Record<string, string>> = {}): JsonValue => ({
  runtime: { js: 'quickjs-ng@1', builtins: {} }, imports: { app: 'cas:sha256-' + id(9) },
  topics: Object.fromEntries(topics.map(topic => [topic, { module: 'app', ...(groups[topic] === undefined ? {} : { group: groups[topic] }) }])),
})

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const receipt = (n: number, topics: readonly string[], outcome: 'accepted' | 'rejected' = 'accepted') => ({
    outcome, code: outcome === 'rejected' ? 'denied' : null,
    stamp: { opId: id(n), author, authorTimestampMs: String(n), generation: 0 }, topics, logId, operationId: `op-${n}`, requestKey: executionHandle(logId, 'encrypted/default', author, `op-${n}`),
  })
  const source = await commitExecutionPartition(cas, {}, 'default', {
    ops: {
      [id(1)]: { receipt: receipt(1, ['notes']) },
      [id(2)]: { receipt: receipt(2, ['secret'], 'rejected') },
      [id(3)]: { receipt: receipt(3, ['notes', 'secret']) },
      [id(11)]: { effect: { kind: 'operation', topics: ['notes', 'secret'] } },
      [id(12)]: { effect: { kind: 'operation', topics: ['secret'] } },
      [id(13)]: { effect: { kind: 'history', topics: ['notes', 'secret'] } },
    },
    handles: Object.fromEntries([1, 2, 3].map(n => [executionHandle(logId, 'encrypted/default', author, `op-${n}`), { opId: id(n), payload: id(n + 100) }])),
    topicHeads: { notes: id(3), secret: id(3) },
    authorHeads: { [author]: receipt(3, ['notes', 'secret']).stamp },
    epochCounts: { [`${logId}:default:0`]: 2 },
  })
  const sourceTopics = { $reducers: reducers(['notes', 'secret']), notes: { text: 'kept' }, secret: { text: 'omitted' } }
  return { cas, source, sourceTopics }
}

describe('fork execution-state projection', () => {
  it('preserves atomic import protection when partitions are split, joined, then selectively forked', async () => {
    const { cas, source, sourceTopics } = await fixture()
    const groupedTopics = { ...sourceTopics, $reducers: reducers(['notes', 'secret'], { notes: id(21), secret: id(22) }) }
    const split = await projectBranchExecutionState(cas, {
      source, sourceTopics, sourcePrivate: true, destinationTopics: groupedTopics, destinationPrivate: true,
      topics: ['notes', 'secret'], guardTopics: ['notes', 'secret'], guards: 'project',
    })
    for (const ordered of [split, Object.fromEntries(Object.entries(split).reverse())]) {
      const joined = await projectBranchExecutionState(cas, {
        source: ordered, sourceTopics: groupedTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
        topics: ['notes', 'secret'], guardTopics: ['notes', 'secret'], guards: 'project',
      })
      expect((await readAllExecutionOps(cas, joined.default!)).get(id(11))?.effect).toEqual({ kind: 'operation', topics: ['notes', 'secret'] })
      expect((await readAllExecutionHandles(cas, joined.default!)).get(executionHandle(logId, 'encrypted/default', author, 'op-1'))).toEqual({ opId: id(1), payload: id(101) })
      for (const topic of ['notes', 'secret'] as const) {
        const selected = await projectBranchExecutionState(cas, {
          source: joined, sourceTopics, sourcePrivate: true,
          destinationTopics: { $reducers: reducers([topic]), [topic]: sourceTopics[topic] }, destinationPrivate: true,
          topics: [topic], guardTopics: [topic], guards: 'project',
        })
        expect((await readAllExecutionOps(cas, selected.default!)).get(id(11))?.effect).toEqual({ kind: 'operation', topics: [topic] })
      }
    }
  })

  it('retains the original logical handle when one inherited request footprint spans projected groups', async () => {
    const { cas, sourceTopics } = await fixture()
    const handle = executionHandle(logId, 'encrypted/default', author, 'shared')
    const first = await commitExecutionPartition(cas, {}, id(21), { handles: { [handle]: { effect: { kind: 'history', topics: ['notes'] } } } })
    const source = await commitExecutionPartition(cas, first, id(22), { handles: { [handle]: { effect: { kind: 'operation', topics: ['secret'] } } } })
    const groupedTopics = { ...sourceTopics, $reducers: reducers(['notes', 'secret'], { notes: id(21), secret: id(22) }) }
    const joined = await projectBranchExecutionState(cas, {
      source, sourceTopics: groupedTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes', 'secret'], guardTopics: [], guards: 'reset',
    })
    const selected = await projectBranchExecutionState(cas, {
      source: joined, sourceTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes'], guardTopics: [], guards: 'reset',
    })
    expect((await readAllExecutionHandles(cas, selected.default!)).get(handle)?.effect).toEqual({ kind: 'operation', topics: ['notes'] })
  })

  it('retains guards for complete copied effects and excludes omitted and partially copied receipts', async () => {
    const { cas, source, sourceTopics } = await fixture()
    const projected = await projectBranchExecutionState(cas, {
      source, sourceTopics, sourcePrivate: true,
      destinationTopics: { $reducers: reducers(['notes']), notes: sourceTopics.notes }, destinationPrivate: true,
      topics: ['notes'], guardTopics: ['notes'], guards: 'project',
    })
    const root = projected.default!
    const ops = await readAllExecutionOps(cas, root)
    const handles = await readAllExecutionHandles(cas, root)
    const desc = readExecutionPartitionSync(cas, root)
    expect([...ops.entries()].filter(([, e]) => e.receipt !== undefined).map(([k]) => k)).toEqual([id(1)])
    expect(Object.fromEntries(handles)).toEqual({ [executionHandle(logId, 'encrypted/default', author, 'op-1')]: { opId: id(1), payload: id(101) } })
    expect(desc.topicHeads).toEqual({ notes: id(3) })
    expect(desc.authorHeads).toEqual({ [author]: { opId: id(1), author, authorTimestampMs: '1', generation: 0 } })
    expect(ops.get(id(11))?.effect).toEqual({ kind: 'operation', topics: ['notes'] })
    expect(ops.get(id(12))?.effect).toBeUndefined()
    expect(ops.get(id(13))?.effect).toBeUndefined()
    expect(ops.has(id(1)) && ops.has(id(2)) && ops.has(id(3))).toBe(true)
    expect(desc.epochCounts).toEqual({})
    for (const hash of await cas.reachable([parseCasRef(root)])) {
      expect(new TextDecoder().decode((await cas.get(hash))!.bytes)).not.toContain('secret')
    }
  })

  it('shares complete application maps zero-copy and resets epoch budgets at an ordinary new origin', async () => {
    const { cas, source, sourceTopics } = await fixture()
    const projected = await projectBranchExecutionState(cas, {
      source, sourceTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes', 'secret'], guardTopics: ['notes', 'secret'], guards: 'project',
    })
    const before = readExecutionPartitionSync(cas, source.default!)
    const after = readExecutionPartitionSync(cas, projected.default!)
    expect(after.opsRoot).toBe(before.opsRoot)
    expect(after.handlesRoot).toBe(before.handlesRoot)
    expect({ ...after, epochCounts: before.epochCounts }).toEqual(before)
    expect(after.epochCounts).toEqual({})
  })

  it('resets guard context explicitly while retaining base coverage and duplicate-import protection', async () => {
    const { cas, source, sourceTopics } = await fixture()
    const projected = await projectBranchExecutionState(cas, {
      source, sourceTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes'], guardTopics: [], guards: 'reset',
    })
    const ops = await readAllExecutionOps(cas, projected.default!)
    const handles = await readAllExecutionHandles(cas, projected.default!)
    const desc = readExecutionPartitionSync(cas, projected.default!)
    expect([...ops.values()].filter(e => e.receipt !== undefined)).toEqual([])
    expect(handles.size).toBe(0)
    expect(desc.topicHeads).toEqual({})
    expect(desc.authorHeads).toEqual({})
    expect(desc.epochCounts).toEqual({})
    expect(ops.has(id(1)) && ops.has(id(2)) && ops.has(id(3))).toBe(true)
    expect(ops.get(id(11))?.effect).toEqual({ kind: 'operation', topics: ['notes'] })
  })
})
