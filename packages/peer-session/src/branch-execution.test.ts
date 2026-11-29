import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { commitExecutionPartition, executionHandle, readExecutionMap, readExecutionPartitionSync } from '@chronolog/materializer'
import type { JsonValue } from '@chronolog/protocol'
import { projectBranchExecutionState } from './branch-execution.js'

const id = (n: number): string => n.toString(16).padStart(64, '0')
const author = id(7), logId = id(8)
const reducers = (topics: readonly string[], groups: Readonly<Record<string, string>> = {}): JsonValue => ({
  runtime: { js: 'quickjs-ng@1', builtins: {} }, imports: { app: 'cas:sha256-' + id(9) },
  topics: Object.fromEntries(topics.map(topic => [topic, { module: 'app', ...(groups[topic] === undefined ? {} : { group: groups[topic] }) }])),
})

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const receipt = (n: number, topics: readonly string[], outcome: 'accepted' | 'rejected' = 'accepted') => ({
    outcome, code: outcome === 'rejected' ? 'denied' : null,
    stamp: { opId: id(n), author, authorTimestampMs: String(n), generation: 0 }, topics, logId, operationId: `op-${n}`,
  })
  const source = await commitExecutionPartition(cas, {}, 'default', {
    outcomes: {
      [id(1)]: receipt(1, ['notes']),
      [id(2)]: receipt(2, ['secret'], 'rejected'),
      [id(3)]: receipt(3, ['notes', 'secret']),
    },
    handles: Object.fromEntries([1, 2, 3].map(n => [executionHandle(logId, 'encrypted', author, `op-${n}`), id(n)])),
    coverage: { [id(1)]: true, [id(2)]: true, [id(3)]: true },
    effects: {
      ['op:' + id(11)]: { kind: 'operation', topics: ['notes', 'secret'] },
      ['op:' + id(12)]: { kind: 'operation', topics: ['secret'] },
      ['op:' + id(13)]: { kind: 'history', topics: ['notes', 'secret'] },
    },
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
      expect((await readExecutionMap(cas, joined.default!, 'effects'))['op:' + id(11)]).toEqual({ kind: 'operation', topics: ['notes', 'secret'] })
      for (const topic of ['notes', 'secret'] as const) {
        const selected = await projectBranchExecutionState(cas, {
          source: joined, sourceTopics, sourcePrivate: true,
          destinationTopics: { $reducers: reducers([topic]), [topic]: sourceTopics[topic] }, destinationPrivate: true,
          topics: [topic], guardTopics: [topic], guards: 'project',
        })
        expect((await readExecutionMap(cas, selected.default!, 'effects'))['op:' + id(11)]).toEqual({ kind: 'operation', topics: [topic] })
      }
    }
  })

  it('retains atomic protection for a logical handle shared by independent groups', async () => {
    const { cas, sourceTopics } = await fixture()
    const handle = 'handle:' + executionHandle(logId, 'encrypted', author, 'shared')
    const first = await commitExecutionPartition(cas, {}, id(21), { effects: { [handle]: { kind: 'history', topics: ['notes'] } } })
    const source = await commitExecutionPartition(cas, first, id(22), { effects: { [handle]: { kind: 'operation', topics: ['secret'] } } })
    const groupedTopics = { ...sourceTopics, $reducers: reducers(['notes', 'secret'], { notes: id(21), secret: id(22) }) }
    const joined = await projectBranchExecutionState(cas, {
      source, sourceTopics: groupedTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes', 'secret'], guardTopics: [], guards: 'reset',
    })
    const selected = await projectBranchExecutionState(cas, {
      source: joined, sourceTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes'], guardTopics: [], guards: 'reset',
    })
    expect((await readExecutionMap(cas, selected.default!, 'effects'))[handle]).toEqual({ kind: 'operation', topics: ['notes'] })
  })

  it('retains guards for complete copied effects and excludes omitted and partially copied receipts', async () => {
    const { cas, source, sourceTopics } = await fixture()
    const projected = await projectBranchExecutionState(cas, {
      source, sourceTopics, sourcePrivate: true,
      destinationTopics: { $reducers: reducers(['notes']), notes: sourceTopics.notes }, destinationPrivate: true,
      topics: ['notes'], guardTopics: ['notes'], guards: 'project',
    })
    const root = projected.default!
    expect(Object.keys(await readExecutionMap(cas, root, 'outcomes'))).toEqual([id(1)])
    expect(await readExecutionMap(cas, root, 'handles')).toEqual({ [executionHandle(logId, 'encrypted', author, 'op-1')]: id(1) })
    expect(await readExecutionMap(cas, root, 'topicHeads')).toEqual({ notes: id(3) })
    expect(await readExecutionMap(cas, root, 'authorHeads')).toEqual({ [author]: { opId: id(1), author, authorTimestampMs: '1', generation: 0 } })
    expect(await readExecutionMap(cas, root, 'effects')).toEqual({ ['op:' + id(11)]: { kind: 'operation', topics: ['notes'] } })
    expect(await readExecutionMap(cas, root, 'coverage')).toEqual({ [id(1)]: true, [id(2)]: true, [id(3)]: true })
    expect(await readExecutionMap(cas, root, 'epochCounts')).toEqual({})
    const before = readExecutionPartitionSync(cas, source.default!)
    const after = readExecutionPartitionSync(cas, root)
    expect(after.coverage).toBe(before.coverage)
    for (const hash of await cas.reachable([parseCasRef(root)])) {
      expect(new TextDecoder().decode((await cas.get(hash))!.bytes)).not.toContain('secret')
    }
  })

  it('shares complete application maps and resets epoch budgets at an ordinary new origin', async () => {
    const { cas, source, sourceTopics } = await fixture()
    const projected = await projectBranchExecutionState(cas, {
      source, sourceTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes', 'secret'], guardTopics: ['notes', 'secret'], guards: 'project',
    })
    const before = readExecutionPartitionSync(cas, source.default!)
    const after = readExecutionPartitionSync(cas, projected.default!)
    expect({ ...after, epochCounts: before.epochCounts }).toEqual(before)
    expect(await readExecutionMap(cas, projected.default!, 'epochCounts')).toEqual({})
  })

  it('resets guard context explicitly while retaining base coverage and duplicate-import protection', async () => {
    const { cas, source, sourceTopics } = await fixture()
    const projected = await projectBranchExecutionState(cas, {
      source, sourceTopics, sourcePrivate: true, destinationTopics: sourceTopics, destinationPrivate: true,
      topics: ['notes'], guardTopics: [], guards: 'reset',
    })
    for (const field of ['outcomes', 'handles', 'topicHeads', 'authorHeads', 'epochCounts'] as const) {
      expect(await readExecutionMap(cas, projected.default!, field)).toEqual({})
    }
    expect(Object.keys(await readExecutionMap(cas, projected.default!, 'coverage'))).toHaveLength(3)
    expect(await readExecutionMap(cas, projected.default!, 'effects')).toEqual({ ['op:' + id(11)]: { kind: 'operation', topics: ['notes'] } })
  })
})
