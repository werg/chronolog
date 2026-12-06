import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '@chronolog/materializer'

const A = 'a1'.repeat(32), B = 'b2'.repeat(32)
const interpreter = `export default { derive(input) {
  const commands = input.facts.slice().sort((a,b) => Number(a.authorTimestampMs)-Number(b.authorTimestampMs) || a.id.localeCompare(b.id)).map(f => f.id);
  return { commands, context: { own: input.facts.filter(f => f.visibility === 'encrypted').length, scope: input.scope.partition, marker: input.views.marker ?? null } };
} };`
async function fixture(source: string | ((hidden: string) => string) = interpreter) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hidden = await cas.put(utf8('unrelated-private-data'), [], 'private')
  const program = await cas.put(utf8(typeof source === 'string' ? source : source(hidden)), [], 'public')
  const module = await cas.put(utf8(`export default {
    reduce(state, tx, ctx) { return { ok: true, state: [...(state || []), { value: tx.payload, context: ctx.views, control: ctx.query('$mounts', null).context }] }; },
    query(state, query, ctx) { return { state, context: ctx.views }; }
  }`), [], 'public')
  const genesis: LogGenesis = { version: 1, privateLog: true, interpretation: { module: 'cas:sha256-' + program, export: 'default' },
    salt: new Uint8Array(16).fill(44), limits: { maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 16 },
    initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue, imports: { app: 'cas:sha256-' + module },
      topics: { $mounts: { module: 'app' }, a: { module: 'app', group: A }, b: { module: 'app', group: B } } }, $mounts: [], a: [], b: [],
      $keys: { groups: { [A]: { policy: { maxOpsPerEpoch: 100 } }, [B]: { policy: { maxOpsPerEpoch: 100 } } } } } }
  const key = await generateSigningKeyPair()
  const make = (blindHostMode = false) => new TopicKernel({ genesis, cas, blindHostMode,
    interpretationEnvironment: { views: { marker: 'public' }, partitions: { [A]: { views: { marker: 'A' } }, [B]: { views: { marker: 'B' } } } } })
  const seed = make()
  const operation = (topic: '$mounts' | 'a' | 'b', timestamp: number, value: number): KernelOperationInput => {
    const core: OperationCore = { version: 1, logId: seed.logId, author: key.publicKeyBytes, operationId: `${topic}-${timestamp}`,
      authorTimestampMs: BigInt(timestamp), nonce: new Uint8Array(16).fill(timestamp), visibility: topic === '$mounts' ? 'public' : 'encrypted',
      ...(topic === '$mounts' ? {} : { encryptionContext: { group: topic === 'a' ? A : B, epoch: 0 } }),
      updates: [{ topic, input: value }] }
    return { core, opId: operationIdDigest(core) }
  }
  seed.dispose()
  return { make, operation, cas, genesis, hidden }
}

describe('scoped interpretation over independent visibility domains', () => {
  it('preserves public and A roots under arbitrary B contents and discovery permutations', async () => {
    const f = await fixture()
    const control = [f.operation('$mounts', 1, 1), f.operation('$mounts', 20, 2)]
    const a = [f.operation('a', 3, 10), f.operation('a', 22, 11)]
    await fc.assert(fc.asyncProperty(fc.array(fc.integer({ min: -100, max: 100 }), { minLength: 0, maxLength: 4 }), async values => {
      const own = f.make(), all = f.make(), blind = f.make(true)
      try {
        const b = values.map((value, index) => f.operation('b', 5 + index, value))
        await own.materialize([...control, ...a])
        await all.materialize([...b, ...a, ...control].reverse())
        await blind.materialize(control)
        expect(all.partitionRoots().public).toEqual(blind.partitionRoots().public)
        expect(all.partitionRoots()[A]).toEqual(own.partitionRoots()[A])
        expect(await all.query('a')).toEqual(await own.query('a'))
        const result = await all.query('a') as { state: { context: { own: number; marker: string }; control: { own: number; scope: string; marker: string } }[] }
        expect(result.state).toHaveLength(2)
        for (const row of result.state) {
          expect(row.context).toMatchObject({ own: 2, marker: 'A' })
          expect(row.control).toEqual({ own: 0, scope: 'public', marker: 'public' })
        }
      } finally { own.dispose(); all.dispose(); blind.dispose() }
    }), { numRuns: 8 })
  })

  it('rejects a private plan attempting to change independently selected public control', async () => {
    const f = await fixture(`export default { derive(input) {
      return { commands: input.facts.filter(f => input.scope.partition === 'public' || f.visibility === 'encrypted').map(f => f.id), context: {} };
    } };`)
    const kernel = f.make()
    try {
      await expect(kernel.materialize([f.operation('$mounts', 1, 1), f.operation('a', 3, 2)]))
        .rejects.toThrow('INTERPRETATION_PUBLIC_SEQUENCE_DIVERGENCE')
      expect(kernel.topic('a')).toEqual([])
    } finally { kernel.dispose() }
  })

  it('cannot read ambient private CAS through a hard-coded foreign hash', async () => {
    const f = await fixture(hidden => `import { get } from 'chronolog:cas';
      export default { derive(input) {
        if (input.scope.partition !== 'public') { try { get('${hidden}'); } catch (_) {} }
        return { commands: input.facts.map(f => f.id), context: {} };
      } };`)
    const kernel = f.make()
    try {
      expect(await f.cas.get(f.hidden, 'private')).not.toBeNull()
      const result = await kernel.materialize([f.operation('a', 1, 1)])
      expect(result.pendingDependencies).toContain('cas/' + f.hidden)
      expect(kernel.revision().complete).toBe(false)
      expect(kernel.topic('a')).toEqual([])
    } finally { kernel.dispose() }
  })

  it('admits a declared private dependency only into its own interpreter domain', async () => {
    const f = await fixture(`import { get } from 'chronolog:cas';
      export default { derive(input) {
        const node = input.views.secret ? JSON.parse(get(input.views.secret.slice(11))).bytesHex : null;
        return { commands: input.facts.map(f => f.id), context: { node } };
      } };`)
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas,
      interpretationEnvironment: { partitions: { [A]: { views: { secret: 'cas:sha256-' + f.hidden } } } } })
    try {
      await kernel.materialize([f.operation('a', 1, 1), f.operation('b', 2, 2)])
      const a = await kernel.query('a') as { context: { node: string } }
      const b = await kernel.query('b') as { context: { node: null } }
      expect(a.context.node).toBe(bytesToHex(utf8('unrelated-private-data')))
      expect(b.context.node).toBeNull()
      expect((await kernel.query('$mounts') as { context: { node: null } }).context.node).toBeNull()
    } finally { kernel.dispose() }
  })

  it('does not turn a public dependency reference into a private byte grant', async () => {
    const f = await fixture(`import { get } from 'chronolog:cas';
      export default { derive(input) {
        if (input.scope.partition !== 'public') { try { get(input.views.reference.slice(11)); } catch (_) {} }
        return { commands: input.facts.map(f => f.id), context: {} };
      } };`)
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas,
      interpretationEnvironment: { views: { reference: 'cas:sha256-' + f.hidden } } })
    try {
      const result = await kernel.materialize([f.operation('a', 1, 1)])
      expect(result.pendingDependencies).toContain('cas/' + f.hidden)
      expect(kernel.revision().complete).toBe(false)
      expect(kernel.topic('a')).toEqual([])
    } finally { kernel.dispose() }
  })

  it('derives explicitly declared private domains before their first operation', async () => {
    const f = await fixture(), kernel = f.make(), blind = f.make(true)
    try {
      const facts = [f.operation('$mounts', 1, 1), f.operation('a', 2, 1)]
      await kernel.materialize(facts); await blind.materialize(facts.filter(fact => fact.core.visibility === 'public'))
      expect((await kernel.query('b') as {context:unknown}).context).toMatchObject({own:0,marker:'B',scope:B})
      expect(kernel.partitionRoots().public).toEqual(blind.partitionRoots().public)
    } finally { kernel.dispose(); blind.dispose() }
  })

  it('keeps the scoped context in cold replay and exact revision identity', async () => {
    const f = await fixture(), first = f.make(), second = f.make()
    const facts = [f.operation('a', 4, 4), f.operation('$mounts', 1, 1), f.operation('b', 8, 8)]
    try {
      await first.materialize(facts)
      await second.materialize([...facts].reverse())
      expect(second.revision().digest).toBe(first.revision().digest)
      expect(second.interpretation?.input.facts).toEqual(facts.map(fact => bytesToHex(fact.opId)).sort())
      expect(second.interpretation?.input.imports['chronolog:partition-dependencies']).toMatch(/^[a-f0-9]{64}$/u)
    } finally { first.dispose(); second.dispose() }
  })
})
