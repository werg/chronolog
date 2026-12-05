import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'

const EMITTER = `export default {
  reduce(state, tx) { return { ok: true, state: (state || 0) + 1, events: tx.payload }; }
};`

async function fixture(source = EMITTER, initialState: JsonValue = 0, maxUpdatesPerOp = 1) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
  const genesis: LogGenesis = {
    version: 1, privateLog: false, salt: new Uint8Array(16).fill(7),
    initialTopics: { $reducers: { runtime: { js: DEFAULT_RUNTIME_MANIFEST.js, builtins: {} }, imports: {}, topics: { app: { module } } }, app: initialState },
    limits: { maxFuel: 100_000, maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp },
  }
  const kernel = new TopicKernel({ genesis, cas })
  const operation = (time: bigint, payload: JsonValue, request = 'same-request', extra: readonly JsonValue[] = []): KernelOperationInput => {
    const core: OperationCore = { version: 1, logId: kernel.logId, author: new Uint8Array(1952).fill(4),
      operationId: request, authorTimestampMs: time, nonce: new Uint8Array(16).fill(Number(time)), visibility: 'public',
      updates: [payload, ...extra].map(input => ({ topic: 'app', input })) }
    return { core, opId: operationIdDigest(core) }
  }
  return { kernel, operation }
}

describe('application effect identity', () => {
  it('keeps a declared slot stable when reinterpretation selects a different signed attempt', async () => {
    const { kernel, operation } = await fixture()
    try {
      const later = operation(10n, [{ topic: 'notification', slot: 'receipt', payload: 'later' }])
      const first = await kernel.materialize([later])
      const id = first.outcomes[0]!.events[0]!.id
      const earlier = operation(5n, [{ topic: 'notification', slot: 'receipt', payload: 'earlier' }])
      const revised = await kernel.materialize([later, earlier])
      expect(revised.outcomes[0]!.events[0]).toMatchObject({ id, payload: 'earlier' })
      expect(revised.outcomes[1]).toMatchObject({ outcome: 'rejected', rejectionCode: 'operation_conflict', events: [] })
      const regenerated = operation(3n, [{ topic: 'notification', slot: 'receipt', generation: 1, payload: 'explicit new release' }])
      const next = await kernel.materialize([later, earlier, regenerated])
      expect(next.outcomes[0]!.events[0]!.id).not.toBe(id)
      expect(kernel.topic('app')).toBe(1)
    } finally { kernel.dispose() }
  })

  it('gives retained rows and emitted events identical IDs across multiple updates and selected attempts', async () => {
    const { kernel, operation } = await fixture(`export default {
      reduce(state, tx, ctx) {
        const slot = 'update/' + tx.updateIndex + '/event/0';
        const generation = tx.payload.generation || 0;
        const id = ctx.effectId(slot, generation);
        return { ok: true, state: [...state, { id, updateIndex: tx.updateIndex }],
          events: [{ topic: 'receipt', payload: tx.payload.value, generation,
            ...(tx.payload.explicit ? { slot } : {}) }] };
      },
      query(state, payload, ctx) { return ctx.effectId('query-has-no-command'); },
    };`, [], 2)
    try {
      const later = operation(10n, { value: 'later', explicit: false }, 'batch', [{ value: 'second', explicit: true }])
      const first = await kernel.materialize([later])
      const ids = first.outcomes[0]!.events.map(event => event.id)
      expect(new Set(ids).size).toBe(2)
      expect(kernel.topic('app')).toEqual(ids.map((id, updateIndex) => ({ id, updateIndex })))
      const earlier = operation(5n, { value: 'earlier', explicit: false }, 'batch', [{ value: 'second', explicit: true }])
      const revised = await kernel.materialize([later, earlier])
      expect(revised.outcomes[0]!.events.map(event => event.id)).toEqual(ids)
      expect(revised.outcomes[0]!.events[0]!.payload).toBe('earlier')
      expect(kernel.topic('app')).toEqual(ids.map((id, updateIndex) => ({ id, updateIndex })))
      await expect(kernel.query('app', null)).rejects.toMatchObject({ code: 'effect:command_required' })
    } finally { kernel.dispose() }
  })

  it('separates the same request and slot across private groups without coupling their state', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = `cas:sha256-${await cas.put(utf8(`export default { reduce(state, tx, ctx) {
      return { ok: true, state: ctx.effectId('receipt'), events: [{ topic: 'receipt', slot: 'receipt' }] };
    } };`), [], 'public')}`
    const group = 'a'.repeat(64)
    const genesis: LogGenesis = { version: 1, privateLog: true, salt: new Uint8Array(16).fill(3),
      initialTopics: { $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: {},
        topics: { own: { module }, other: { module, group } } }, own: null, other: null },
      limits: { maxFuel: 100_000, maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 1 } }
    const full = new TopicKernel({ genesis, cas }), partial = new TopicKernel({ genesis, cas })
    const blind = new TopicKernel({ genesis, cas, blindHostMode: true })
    try {
      const facts = ['default', group].map((scope, index): KernelOperationInput => {
        const core: OperationCore = { version: 1, logId: full.logId, author: new Uint8Array(1952).fill(4),
          operationId: 'same-request', authorTimestampMs: BigInt(index + 1), nonce: new Uint8Array(16).fill(index),
          visibility: 'encrypted', encryptionContext: { group: scope, epoch: 0 },
          updates: [{ topic: index === 0 ? 'own' : 'other', input: null }] }
        return { core, opId: operationIdDigest(core), group: scope, epoch: 0 }
      })
      const result = await full.materialize(facts)
      expect(result.outcomes.map(outcome => outcome.outcome)).toEqual(['accepted', 'accepted'])
      const ids = result.outcomes.map(outcome => outcome.events[0]!.id)
      expect(new Set(ids).size).toBe(2)
      expect([full.topic('own'), full.topic('other')]).toEqual(ids)
      await partial.materialize([facts[0]!])
      await blind.materialize([])
      expect(partial.partitionRoots().default).toEqual(full.partitionRoots().default)
      expect(blind.partitionRoots().public).toEqual(full.partitionRoots().public)
    } finally { full.dispose(); partial.dispose(); blind.dispose() }
  })

  it('rejects invalid context identity arguments before committing retained rows', async () => {
    const { kernel, operation } = await fixture(`export default {
      reduce(state, tx, ctx) {
        const id = ctx.effectId(tx.payload.slot, tx.payload.generation);
        return { ok: true, state: id };
      },
    };`)
    try {
      for (const payload of [
        { slot: '', generation: 0 }, { slot: 1, generation: 0 },
        { slot: 'receipt', generation: -1 }, { slot: 'receipt', generation: '0' },
        { slot: 'x'.repeat(129), generation: 0 },
      ]) {
        const result = await kernel.materialize([operation(1n, payload, 'invalid')])
        expect(result.outcomes[0]).toMatchObject({ outcome: 'rejected', rejectionCode: 'effect:identity_invalid', events: [] })
        expect(kernel.topic('app')).toBe(0)
      }
    } finally { kernel.dispose() }
  })

  it('rejects duplicate or invalid slots atomically', async () => {
    const { kernel, operation } = await fixture()
    try {
      for (const [events, code] of [
        [[{ topic: 'a', slot: 'same' }, { topic: 'b', slot: 'same' }], 'effect:duplicate_slot'],
        [[{ topic: 'a', slot: '' }], 'effect:identity_invalid'],
        [[{ topic: 'a', slot: null }], 'effect:identity_invalid'],
        [[{ topic: 'a', generation: null }], 'effect:identity_invalid'],
        [[{ topic: 'a', generation: -1 }], 'effect:identity_invalid'],
      ] as const) {
        const result = await kernel.materialize([operation(1n, events, code)])
        expect(result.outcomes[0]).toMatchObject({ outcome: 'rejected', rejectionCode: code, events: [] })
        expect(kernel.topic('app')).toBe(0)
      }
    } finally { kernel.dispose() }
  })
})
