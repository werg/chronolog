import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createSigningIdentity } from '@chronolog/authority'
import { computeCasHash, MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

async function member() {
  const identity = await createSigningIdentity(), pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

it.each([false, true])('retains input-only resources through warm restore, GC and deep replay (private=%s)', async privateLog => {
  const [reader, writer] = await Promise.all([member(), member()])
  const readBytes = utf8('runtime dependency absent from final state')
  const inputBytes = utf8('retained input attachment absent from final state')
  const readHash = computeCasHash(readBytes), inputHash = computeCasHash(inputBytes)
  const created = await createLogGenesis({
    creator: { publicKey: reader.identity.publicKey, wrapKey: reader.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: writer.identity.publicKey, wrapKey: writer.wrap.publicKey, reader: true, writer: true }],
    privateLog,
    imports: { counter: `import { get } from 'chronolog:cas'; export default {
      reduce(state, tx) {
        const read = tx.payload.read ? JSON.parse(get('${readHash}')).bytesHex.length : 0;
        return { ok: true, state: { count: (state && state.count || 0) + 1, read } };
      }
    };` },
    topics: { counter: { module: 'counter', initialState: null } },
  })
  const fold = { high: 16, keep: 4, checkpoint: 8, pack: 8 }
  const open = async (store: MemoryBytesStore, who: typeof reader, folding: boolean): Promise<ApplicationSession> => createApplicationSession({
    device: await openApplicationDevice({ store, create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
    genesis: created.genesisBytes, casNodes: created.casNodes,
    ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }),
    fold: folding ? fold : { high: 1_000_000, keep: 1_000_000 },
  })
  const store = new MemoryBytesStore()
  const original = await open(store, reader, true), source = await open(new MemoryBytesStore(), writer, false)
  let warm: ApplicationSession | undefined
  try {
    const partition = privateLog ? 'private' : 'public'
    for (const session of [original, source]) {
      await session.cas.put(readBytes, [], partition)
      await session.cas.put(inputBytes, [], partition)
    }
    for (let i = 0; i < 40; i++) {
      const operation = await source.command('counter', { read: i === 0, ...(i === 0 ? { resource: `cas:sha256-${inputHash}` } : {}) }, {
        operationId: `resource-${i}`, authorTimestampMs: BigInt(1_000 + i * 10),
      })
      expect((await operation.materialized()).outcome).toBe('accepted')
      if (i % 8 === 7) await original.mergeFacts(await source.exportFacts())
    }
    expect(original.topic('counter')).toEqual({ count: 40, read: 0 })
    await original.flushMaterializedCache()
    if (privateLog) expect(await store.get(`v2/${original.logId}/fact-packs`)).not.toBeNull()
    await original.close()
    warm = await open(store, reader, true)
    expect(warm.materializedCacheHits).toBe(1)
    await warm.collectGarbage()
    expect((await warm.cas.get(readHash, partition))?.bytes).toEqual(readBytes)
    expect((await warm.cas.get(inputHash, partition))?.bytes).toEqual(inputBytes)
    if (privateLog) {
      expect(await warm.cas.get(readHash, 'public')).toBeNull()
      expect(await warm.cas.get(inputHash, 'public')).toBeNull()
    }
    const late = await source.command('counter', { read: false }, { operationId: 'late-before-first-checkpoint', authorTimestampMs: 1_005n })
    expect((await late.materialized()).outcome).toBe('accepted')
    // Re-delivery of source CAS must not repair a resource that warm-open GC lost.
    await warm.mergeFacts({ ...await source.exportFacts(), casNodes: [] })
    expect((await warm.inspectOperation(late.id)).materialized?.outcome).toBe('accepted')
    expect(warm.revision().stateRoot).toBe(source.revision().stateRoot)
    const rebuilt = await warm.checkpoint(), complete = await source.checkpoint()
    expect(rebuilt.opIds).toHaveLength(41)
    expect(rebuilt.cache.retainedRoots).toEqual([])
    expect(complete.cache.retainedRoots).toEqual([])
    expect(rebuilt.derivation.outputRef).toBe(complete.derivation.outputRef)
  } finally {
    await warm?.close()
    await original.close()
    await source.close()
  }
})
