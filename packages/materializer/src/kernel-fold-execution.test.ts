import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { operationIdDigest, type ExecutionState, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { hydrateExecutionRead } from './execution-state.js'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { decodeMaterializedCache, decodeOutcomePage, encodeMaterializedCache, encodeOutcomePage, type KernelMaterializedCache } from './materialized-cache.js'
import { MissingDependencyError, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'

const AUTHOR = new Uint8Array(1952).fill(0xa1)
const GROUP = 'e'.repeat(64)
const REDUCER = `export default { reduce(s, tx, ctx) {
  return { ok: true, state: { count: (s && s.count || 0) + 1,
    prior: tx.payload.ref ? ctx.opOutcome(tx.payload.ref) : null } };
} };`

describe('folded explicit execution state', () => {
  it('refuses serialized state until its original reducer is available while preserving missing-read suspension', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const moduleHash = await cas.put(utf8(REDUCER), [], 'public')
    const genesis: LogGenesis = {
      version: 1, privateLog: false, salt: new Uint8Array(16).fill(42),
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 400_000 },
      initialTopics: {
        $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: {} }, imports: {}, topics: { x: { module: `cas:sha256-${moduleHash}` } } },
        metadata: { reference: `cas:sha256-${'9'.repeat(64)}` },
      },
    }
    const source = new TopicKernel({ genesis, cas })
    const core: OperationCore = {
      version: 1, logId: source.logId, author: AUTHOR, operationId: 'lazy-cache', nonce: new Uint8Array(16),
      authorTimestampMs: 1n, visibility: 'public', updates: [{ topic: 'x', input: {} }],
    }
    const input = { opId: operationIdDigest(core), core, verified: true }
    await source.materialize([input])
    const exported = source.exportMaterializedCache()
    const unavailableResource = '8'.repeat(64)
    const cache = { ...exported, retainedRoots: [...new Set([...exported.retainedRoots, unavailableResource])].sort() }
    // A cold replica received the cache graph but not the reducer. Shared retention correctly
    // prevents a collector from evicting the source replica's live reducer to create this case.
    const coldCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const hash of cas.listKnownHashes('public')) {
      if (hash !== moduleHash) await coldCas.putRaw(hash, (await cas.getRaw(hash, 'public'))!, 'public')
    }
    const restored = new TopicKernel({ genesis, cas: coldCas })
    try {
      expect(await restored.restoreMaterializedCache(cache, [input])).toBe(false)
      expect(restored.topics.x).toBeUndefined()
      expect(restored.gcRoots().has(unavailableResource)).toBe(false)
      expect(await restored.cas.get(unavailableResource)).toBeNull()
      expect(await restored.query('metadata', null)).toEqual(genesis.initialTopics.metadata)
      await expect(restored.query('x', null)).rejects.toBeInstanceOf(MissingDependencyError)
      await coldCas.putRaw(moduleHash, (await cas.getRaw(moduleHash, 'public'))!, 'public')
      expect(await restored.restoreMaterializedCache(cache, [input])).toBe(true)
      expect(restored.snapshot()).toEqual(source.snapshot())
      expect(restored.gcRoots().has(unavailableResource)).toBe(false)
    } finally { source.dispose(); restored.dispose() }
  })

  it('independently replays private originals after GC with scoped receipts and signed epoch budgets intact', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const module = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
    const genesis: LogGenesis = {
      version: 1, privateLog: true, salt: new Uint8Array(16).fill(41),
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 400_000 },
      initialTopics: {
        $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: {} }, imports: {}, topics: { x: { module }, y: { module, group: GROUP } } },
        $keys: { groups: { default: { policy: { maxOpsPerEpoch: 25 } }, [GROUP]: { policy: { maxOpsPerEpoch: 25 } } } },
      },
    }
    const options = { genesis, cas, fold: { high: 24, keep: 8, checkpoint: 16 } }
    const source = new TopicKernel(options)
    const op = (index: number, time: bigint, ref: string | null = null): KernelOperationInput => {
      const group = index % 2 === 0 ? 'default' : GROUP
      const nonce = new Uint8Array(16); new DataView(nonce.buffer).setUint32(0, index + 1)
      const core: OperationCore = {
        version: 1, logId: source.logId, author: AUTHOR, operationId: `private-${index}`, nonce,
        authorTimestampMs: time, visibility: 'encrypted', encryptionContext: { group, epoch: 0 },
        updates: [{ topic: group === 'default' ? 'x' : 'y', input: { ref } }],
      }
      return { opId: operationIdDigest(core), core, verified: true, group }
    }
    const first = op(0, 1_000n)
    const ops = [first, ...Array.from({ length: 79 }, (_, i) => op(i + 1, BigInt(1_002 + 2 * i), bytesToHex(first.opId)))]
    for (let n = 10; n <= ops.length; n += 10) await source.materialize(ops.slice(0, n))
    await source.commitMaterializedCache()
    const cache = decodeMaterializedCache(encodeMaterializedCache(source.exportMaterializedCache()))!
    expect(cache.checkpoints!.length).toBeGreaterThan(1)
    for (const checkpoint of cache.checkpoints!) {
      expect(await cas.get(checkpoint.hash, 'public')).toBeNull()
      const node = await cas.get(checkpoint.hash, 'private')
      expect(node).not.toBeNull()
      const body = JSON.parse(new TextDecoder().decode(node!.bytes)) as { executionState: ExecutionState }
      for (const root of Object.values(body.executionState)) expect(node!.links).toContain(root.slice(11))
    }
    await cas.collectGarbage(source.gcRoots())
    const coldCas = new ContentAddressedStore({ store })
    const restored = new TopicKernel({ ...options, cas: coldCas })
    const reference = new TopicKernel({ genesis, cas })
    try {
      expect(await restored.restoreMaterializedCache(cache, [])).toBe(false)
      expect(restored.topics.x).toBeUndefined()
      expect(await restored.restoreMaterializedCache(cache, ops)).toBe(true)
      const late = op(100, 1_081n, bytesToHex(first.opId))
      const result = await restored.materialize([...ops, late])
      // A serialized fold checkpoint cannot supply an opaque trusted replay prefix.
      // The late operation is resolved against the complete original input set.
      expect(result.pendingDependencies).toEqual([])
      await reference.materialize([...ops, late])
      expect(restored.snapshot()).toEqual(reference.snapshot())
      expect(restored.outcomes).toEqual(reference.outcomes)
      expect(restored.topics.y).toMatchObject({ prior: null })
      expect(restored.topics.x).toMatchObject({ prior: 'accepted' })
      expect(await hydrateExecutionRead(coldCas, () => restored.opOutcome(bytesToHex(first.opId)))).toBe('accepted')
      for (const group of ['default', GROUP]) {
        expect(await hydrateExecutionRead(coldCas, () => restored.epochOperationCount(restored.logIdHex, group, 0))).toBe(25)
      }
    } finally {
      source.dispose(); restored.dispose(); reference.dispose()
    }
  })

  it('requires complete execution roots and original signed targets in the current cache and archive formats', () => {
    const cache: KernelMaterializedCache = {
      v: 5, logId: '1'.repeat(64), blindHostMode: false, topics: {}, executionState: {}, retainedRoots: [],
      historyDigest: '0'.repeat(64), historyDigests: {}, stateRoot: '2'.repeat(64),
      frontierOpIds: [], frontierMaxTimestampMs: 0n, orderOpIds: ['3'.repeat(64)],
      outcomes: [{
        opId: '3'.repeat(64), logId: '4'.repeat(64), author: bytesToHex(AUTHOR), operationId: 'source-operation',
        authorTimestampMs: 100n, visibility: 'public', outcome: 'accepted', rejectionCode: null, events: [],
      }],
    }
    expect(decodeMaterializedCache(encodeMaterializedCache(cache))).toEqual(cache)
    const page = { outcomes: cache.outcomes, groups: [null] }
    expect(decodeOutcomePage(encodeOutcomePage(page))).toEqual(page)
    for (const retainedRoots of [undefined, null, {}, ['invalid'], ['5'.repeat(64), '5'.repeat(64)], ['6'.repeat(64), '5'.repeat(64)]]) {
      expect(decodeMaterializedCache(encodeMaterializedCache({ ...cache, retainedRoots: retainedRoots as readonly string[] }))).toBeNull()
    }
    for (const executionState of [undefined, null, [], { public: 'bad' }, { invalid: `cas:sha256-${'5'.repeat(64)}` }]) {
      expect(decodeMaterializedCache(encodeMaterializedCache({ ...cache, executionState: executionState as ExecutionState }))).toBeNull()
    }
    const hidden = { ...cache, blindHostMode: true, executionState: { default: `cas:sha256-${'5'.repeat(64)}` } }
    expect(decodeMaterializedCache(encodeMaterializedCache(hidden))).toBeNull()
    const noTarget = { ...cache, outcomes: cache.outcomes.map(outcome => ({ ...outcome, logId: undefined as unknown as string })) }
    expect(decodeMaterializedCache(encodeMaterializedCache(noTarget))).toBeNull()
    expect(decodeOutcomePage(encodeOutcomePage({ outcomes: noTarget.outcomes, groups: [null] }))).toBeNull()
    const obsolete = encodeMaterializedCache(cache); obsolete[4] = 5
    expect(decodeMaterializedCache(obsolete)).toBeNull()
  })
})
