import { expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeEncryptedEnvelope } from '@chronolog/protocol'
import { openApplicationDevice } from './device.js'
import { FactStore } from './fact-store.js'
import { FACT_PACK_PREFIX, FACT_PACKS_KEY, PackedFacts } from './fact-packs.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import { sessionFixture } from './test-fixture.js'

const fold = { high: 6, keep: 2, checkpoint: 2, pack: 2 }

async function setup() {
  const fixture = await sessionFixture({ count: 2 })
  const store = new MemoryBytesStore()
  const open = async () => createApplicationSession({
    device: await openApplicationDevice({ store, create: true, managedSigner: fixture.identities[1]!, managedWrapKey: fixture.wrapPairs[1]! }),
    genesis: fixture.genesisBytes, casNodes: fixture.casNodes, epochKeys: new Map([[0, fixture.epochKey]]), fold,
  })
  const source = await fixture.open(0), opIds: string[] = []
  for (let i = 0; i < 22; i++) {
    const operation = await source.command('say', `message-${i}`, { operationId: `message-${i}`, authorTimestampMs: BigInt(10 + i * 10) })
    expect((await operation.materialized()).outcome).toBe('accepted')
    opIds.push(operation.id)
  }
  return { fixture, store, open, source, opIds }
}

async function mergeForFold(session: ApplicationSession, facts: Parameters<ApplicationSession['mergeFacts']>[0]): Promise<void> {
  // A fold moves an unchanged prefix on the next materialization, at the kernel's 16-op boundary.
  await session.mergeFacts({ ...facts, encryptedEnvelopes: facts.encryptedEnvelopes.slice(0, -1) })
  await session.mergeFacts({ ...facts, encryptedEnvelopes: facts.encryptedEnvelopes.slice(-1) })
}

it('materializes newly indexed sibling facts after their individual keys disappeared, including stale-sibling GC', async () => {
  const { store, open, source, opIds } = await setup()
  const writer = await open(), sibling = await open()
  let cold: ApplicationSession | undefined
  try {
    await mergeForFold(writer, await source.exportFacts())
    await writer.flushMaterializedCache()
    const packed = PackedFacts.decode((await store.get(`v2/${writer.logId}/${FACT_PACKS_KEY}`))!)
    expect(packed.size).toBeGreaterThanOrEqual(8)
    for (const digest of packed.sortedDigests()) expect(await store.get(`v2/${writer.logId}/enc-env/${digest}`)).toBeNull()
    expect(sibling.factIds('private').size).toBe(0)
    const packKeys = await store.keys(FACT_PACK_PREFIX)
    expect(packKeys.length).toBeGreaterThan(0)
    // This replica has not adopted any pack index. Its CAS collector cannot remove the journal.
    await sibling.collectGarbage()
    for (const key of packKeys) expect(await store.get(key)).not.toBeNull()
    const delivered = new Set<string>()
    sibling.onFacts(delta => { for (const item of delta.items) if (item.partition === 'private') { expect(item.source).toBe('store'); delivered.add(item.id) } })
    expect(await sibling.syncFromStore()).toBe(true)
    expect(sibling.topic('messages')).toEqual(source.topic('messages'))
    expect(sibling.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(sibling.factIds('private').size).toBe(opIds.length)
    for (const digest of packed.sortedDigests()) expect(delivered.has(digest)).toBe(true)
    expect((await sibling.inspectOperation(opIds[0]!)).materialized?.outcome).toBe('accepted')
    const checkpoint = await sibling.checkpoint()
    expect(new Set(checkpoint.opIds)).toEqual(new Set(opIds))
    await writer.close()
    await sibling.close()
    cold = await open()
    expect(cold.topic('messages')).toEqual(source.topic('messages'))
    expect((await cold.exportFactsById('private', cold.factIds('private').ids())).encryptedEnvelopes).toHaveLength(opIds.length)
    expect((await cold.checkpoint()).historyRef).toBe(checkpoint.historyRef)
  } finally { await cold?.close(); await sibling.close(); await writer.close(); await source.close() }
})

it('warms from an older cache when new packed facts sort before its already-covered latest pack', async () => {
  const { fixture, store, open, source, opIds } = await setup()
  const old = await open()
  let warm: ApplicationSession | undefined
  try {
    const facts = await source.exportFacts(), earlierIds = new Set(opIds.slice(0, 2))
    const isEarlier = (raw: Uint8Array): boolean => earlierIds.has(bytesToHex(decodeEncryptedEnvelope(raw).opId))
    await mergeForFold(old, { ...facts, encryptedEnvelopes: facts.encryptedEnvelopes.filter(raw => !isEarlier(raw)) })
    expect(old.topic('messages')).toHaveLength(20)
    await old.flushMaterializedCache()
    await old.close()
    const indexKey = `v2/${fixture.logId}/${FACT_PACKS_KEY}`
    const before = PackedFacts.decode((await store.get(indexKey))!)
    expect(before.size).toBeGreaterThan(0)
    const earlier = new FactStore({
      store, prefix: `v2/${fixture.logId}`, logId: fixture.logId, applicationId: fixture.applicationId,
      identity: fixture.identities[1]!, storageId: 'sibling', maxOperations: 100, packOps: 2,
    })
    await earlier.ingest({ ...facts, encryptedEnvelopes: facts.encryptedEnvelopes.filter(isEarlier) }, 'peer', () => true)
    await earlier.decryptPending(() => [fixture.epochKey])
    expect((await earlier.packFolded(opIds.slice(0, 2))).consumed).toBe(2)
    const after = PackedFacts.decode((await store.get(indexKey))!)
    expect(after.size).toBe(before.size + 2)
    expect(Math.max(...Array.from({ length: after.size }, (_, i) => Number(after.timestampAt(i))))).toBe(
      Math.max(...Array.from({ length: before.size }, (_, i) => Number(before.timestampAt(i)))),
    )
    warm = await open()
    expect(warm.topic('messages')).toEqual(source.topic('messages'))
    expect(warm.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(new Set((await warm.checkpoint()).opIds)).toEqual(new Set(opIds))
  } finally { await warm?.close(); await old.close(); await source.close() }
})
