import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { operationIdDigest, type LogGenesis, type OperationAssumptionsConfig, type OperationCore, type TopicUpdate } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { coreExecutionHandle, readAllExecutionHandles, readAllExecutionOps } from './execution-state.js'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'

const AUTHOR = new Uint8Array(1952).fill(1)

describe('conflict recording execution state', () => {
  it('advances the changed topic revision and records only committed effects as an accepted conflict alternative', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(`export default {
      reduce(_state, tx) { return { ok: true, state: tx.payload }; },
      onConflict(_state, tx) { return { ok: true, state: tx.payload }; }
    };`), [], 'public')}`
    const genesis: LogGenesis = {
      version: 1, privateLog: false, salt: new Uint8Array(16).fill(2),
      initialTopics: {
        $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: {} }, imports: {}, topics: { note: { module }, other: { module } } },
        note: 'initial', other: 'untouched',
      },
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 100_000 },
    }
    const kernel = new TopicKernel({ genesis, cas })
    const op = (operationId: string, timestamp: bigint, updates: readonly TopicUpdate[], assumptions?: OperationAssumptionsConfig): KernelOperationInput => {
      const core: OperationCore = {
        version: 1, logId: kernel.logId, author: AUTHOR, operationId,
        authorTimestampMs: timestamp, nonce: new Uint8Array(16).fill(Number(timestamp)),
        visibility: 'public', updates, ...(assumptions === undefined ? {} : { assumptions }),
      }
      return { core, opId: operationIdDigest(core) }
    }
    const first = op('first', 1n, [{ topic: 'note', input: 'before conflict' }])
    const conflict = op('conflict', 2n, [{ topic: 'note', input: 'conflict recorded' }, { topic: 'other', input: 'must not execute' }], {
      checks: [{ kind: 'topic_revision', topic: 'note', lastOpId: null }], onFailed: 'record_conflict',
    })
    const firstId = bytesToHex(first.opId), conflictId = bytesToHex(conflict.opId)
    try {
      await kernel.materialize([first])
      const preview = await kernel.simulate(conflict)
      expect(preview).toMatchObject({ ok: true, outcome: 'accepted', rejectionCode: null, conflictRecorded: true, changedTopics: ['note'] })
      expect(kernel.topic('note')).toBe('before conflict')
      expect(kernel.topic('other')).toBe('untouched')
      const recorded = await kernel.materialize([first, conflict])
      expect(recorded.revision.stateRoot).toBe(preview.stateRoot)
      expect(recorded.outcomes[1]).toMatchObject({ outcome: 'accepted', rejectionCode: null, conflictRecorded: true })
      expect(kernel.topic('note')).toBe('conflict recorded')
      expect(kernel.topic('other')).toBe('untouched')
      expect(kernel.topicLastOpId('note')).toBe(conflictId)
      expect(kernel.topicLastOpId('other')).toBeNull()
      expect(kernel.authorLastOpId(bytesToHex(AUTHOR))).toBe(conflictId)
      const root = kernel.executionState.public!
      const ops = await readAllExecutionOps(cas, root)
      const handles = await readAllExecutionHandles(cas, root)
      expect(ops.get(conflictId)?.receipt).toMatchObject({ outcome: 'accepted', topics: ['note'] })
      expect(ops.get(conflictId)?.effect).toEqual({ kind: 'operation', topics: ['note'] })
      expect(handles.get(coreExecutionHandle(conflict.core))?.effect).toEqual({ kind: 'operation', topics: ['note'] })

      const stale = op('stale', 3n, [{ topic: 'note', input: 'stale overwrite' }], {
        checks: [{ kind: 'topic_revision', topic: 'note', lastOpId: firstId }], onFailed: 'reject',
      })
      const rejected = await kernel.materialize([first, conflict, stale])
      expect(rejected.outcomes[2]).toMatchObject({ outcome: 'rejected', rejectionCode: 'assumption:topic_modified' })
      expect(kernel.topic('note')).toBe('conflict recorded')
      expect(kernel.topicLastOpId('note')).toBe(conflictId)

      const current = op('current', 4n, [{ topic: 'note', input: 'reviewed update' }], {
        checks: [{ kind: 'topic_revision', topic: 'note', lastOpId: conflictId }], onFailed: 'reject',
      })
      const accepted = await kernel.materialize([first, conflict, stale, current])
      expect(accepted.outcomes[3]).toMatchObject({ outcome: 'accepted' })
      expect(kernel.topic('note')).toBe('reviewed update')
      expect(kernel.topicLastOpId('note')).toBe(bytesToHex(current.opId))

      // A history container has no primary update and therefore no onConflict handler. The wire
      // rejects this combination before it can falsely create an applied history marker.
      const historyCore: OperationCore = {
        ...current.core, operationId: 'history', authorTimestampMs: 5n, nonce: new Uint8Array(16).fill(5), updates: [],
        historyInclusion: { historyRef: `cas:sha256-${'f'.repeat(64)}` },
        assumptions: { checks: [{ kind: 'topic_revision', topic: 'note', lastOpId: firstId }], onFailed: 'record_conflict' },
      }
      expect(() => operationIdDigest(historyCore)).toThrow('History inclusion cannot carry a direct import or record_conflict')
    } finally {
      kernel.dispose()
    }
  })
})
