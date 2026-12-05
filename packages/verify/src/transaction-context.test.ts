import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, operationIdDigest, type LogGenesis, type OperationCore, type TopicUpdate } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel } from '@chronolog/materializer'

const source = `
export const gate = {
  reduce(state, tx) { return { ok: true, state: { id: tx.payload.id, opId: tx.opId } }; }
};
export const apply = {
  reduce(state, tx, ctx) {
    if (!Object.isFrozen(tx.updates) || !Object.isFrozen(tx.updates[0])) ctx.reject('mutable_context');
    const [approval, action] = tx.updates;
    if (tx.updates.length !== 2 || approval.topic !== 'gate' || action.topic !== 'result') ctx.reject('approval_required');
    const current = ctx.topic('gate');
    if (current.opId !== tx.opId || current.id !== tx.payload.id || approval.input.id !== tx.payload.id) ctx.reject('approval_mismatch');
    if (tx.payload.fail) ctx.reject('business_rejection');
    return { ok: true, state: tx.payload.id, events: [{ topic: 'applied', payload: tx.payload.id }] };
  }
};
`

describe('one immutable transaction context for application and control programs', () => {
  it('coordinates components against signed update order and working state, with atomic rollback', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
    const genesis: LogGenesis = {
      version: 1, privateLog: false, salt: new Uint8Array(16).fill(23),
      initialTopics: { $reducers: { runtime: { js: DEFAULT_RUNTIME_MANIFEST.js, builtins: {} }, imports: {},
        topics: { gate: { module, export: 'gate' }, result: { module, export: 'apply' } } }, gate: null, result: null },
      limits: { maxFuel: 100_000, maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 4 },
    }
    const kernel = new TopicKernel({ genesis, cas })
    const approval: TopicUpdate = { topic: 'gate', input: { id: 'reviewed' } }
    const action: TopicUpdate = { topic: 'result', input: { id: 'reviewed' } }
    const cases: readonly { readonly updates: readonly TopicUpdate[]; readonly code: string | null }[] = [
      { updates: [approval, action], code: null },
      { updates: [action, approval], code: 'approval_required' },
      { updates: [action], code: 'approval_required' },
      { updates: [approval, { topic: 'result', input: { id: 'substituted' } }], code: 'approval_mismatch' },
      { updates: [approval, { topic: 'result', input: { id: 'reviewed', fail: true } }], code: 'business_rejection' },
    ]
    try {
      for (const [index, scenario] of cases.entries()) {
        const core: OperationCore = { version: 1, logId: kernel.logId, author: new Uint8Array(1952).fill(4),
          operationId: `scenario-${index}`, authorTimestampMs: BigInt(index + 1), nonce: new Uint8Array(16).fill(index),
          visibility: 'public', updates: scenario.updates }
        const result = await kernel.materialize([{ core, opId: operationIdDigest(core) }])
        expect(result.outcomes[0], result.outcomes[0]?.rejectionDetail ?? undefined).toMatchObject({
          outcome: scenario.code === null ? 'accepted' : 'rejected', rejectionCode: scenario.code,
        })
        expect(kernel.topic('result')).toBe(scenario.code === null ? 'reviewed' : null)
        if (scenario.code !== null) {
          expect(kernel.topic('gate')).toBeNull()
          expect(result.outcomes[0]!.events).toEqual([])
        }
      }
    } finally { kernel.dispose() }
  })
})
