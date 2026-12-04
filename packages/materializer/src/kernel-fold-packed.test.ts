import { expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { operationIdDigest, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { hydrateExecutionRead } from './execution-state.js'
import { QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'

it.each([false, true])('rejects incomplete serialized history and safely rewinds an independently replayed fold (private=%s)', async privateLog => {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const module = `cas:sha256-${await cas.put(utf8(`export default { reduce(s, tx, ctx) {
    return { ok: true, state: { count: (s && s.count || 0) + 1,
      prior: tx.payload.ref ? ctx.opOutcome(tx.payload.ref) : null } };
  } };`), [], 'public')}`
  const genesis: LogGenesis = {
    version: 1, privateLog, salt: new Uint8Array(16).fill(78),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 2, maxFuel: 400_000 },
    initialTopics: { $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: {} }, imports: {}, topics: { x: { module } } } },
  }
  const options = { genesis, cas, fold: { high: 24, keep: 8, checkpoint: 16 } }
  const source = new TopicKernel(options)
  const op = (index: number, time: bigint, ref: string | null = null): KernelOperationInput => {
    const nonce = new Uint8Array(16); new DataView(nonce.buffer).setUint32(0, index + 1)
    const core: OperationCore = {
      version: 1, logId: source.logId, author: new Uint8Array(1952).fill(7), operationId: `packed-${index}`, nonce,
      authorTimestampMs: time, visibility: privateLog ? 'encrypted' : 'public',
      ...(privateLog ? { encryptionContext: { group: 'default', epoch: 0 } } : {}),
      updates: [{ topic: 'x', input: { ref } }],
    }
    return { opId: operationIdDigest(core), core, verified: true }
  }
  const first = op(0, 1_000n)
  const ops = [first, ...Array.from({ length: 79 }, (_, i) => op(i + 1, BigInt(1_002 + 2 * i), bytesToHex(first.opId)))]
  const byId = new Map(ops.map(input => [bytesToHex(input.opId), input]))
  for (let n = 10; n <= ops.length; n += 10) await source.materialize(ops.slice(0, n))
  await source.commitMaterializedCache()
  const cache = source.exportMaterializedCache()
  const suffix = cache.orderOpIds.map(id => byId.get(id)!)
  const coldCas = new ContentAddressedStore({ store }); coldCas.markPartial()
  const restored = new TopicKernel({ ...options, cas: coldCas })
  const reference = new TopicKernel({ genesis, cas })
  try {
    expect(await restored.restoreMaterializedCache(cache, suffix)).toBe(false)
    expect(restored.topics.x).toBeUndefined()
    // A cold cache never supplies a trusted prefix. Verify every original, then fold the
    // recipient's own replay before testing packed-input recovery of a late operation.
    expect(await restored.restoreMaterializedCache(cache, ops)).toBe(true)
    await restored.materialize(ops)
    const replaySuffix = restored.exportMaterializedCache().orderOpIds.map(id => byId.get(id)!)
    expect(replaySuffix.length).toBeLessThan(ops.length)
    const locallyFoldedIds = restored.archivedOpIds()
    const late = op(100, 1_081n, bytesToHex(first.opId))
    const before = restored.snapshot()
    await expect(restored.materialize([...replaySuffix, late], { folded: () => undefined })).rejects.toThrow('KERNEL_FRONTIER_REWIND')
    expect(restored.snapshot()).toEqual(before)
    await expect(restored.materialize([...replaySuffix, late], { folded: () => first })).rejects.toThrow('KERNEL_FRONTIER_REWIND')
    expect(restored.snapshot()).toEqual(before)
    const requested: string[] = []
    const result = await restored.materialize([...replaySuffix, late], { folded: id => { requested.push(id); return byId.get(id) } })
    expect(result.unfolded!.length).toBeGreaterThan(0)
    expect(requested.length).toBeGreaterThan(0)
    expect(requested.every(id => locallyFoldedIds.includes(id))).toBe(true)
    await reference.materialize([...ops, late])
    expect(restored.snapshot()).toEqual(reference.snapshot())
    expect(restored.outcomes).toEqual(reference.outcomes)
    expect(await hydrateExecutionRead(coldCas, () => restored.opOutcome(bytesToHex(first.opId)))).toBe('accepted')
  } finally { source.dispose(); restored.dispose(); reference.dispose() }
})
