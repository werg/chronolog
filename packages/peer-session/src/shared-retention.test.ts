import { afterEach, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { TopicKernel } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, encodeCasNode, hashCasNode, parseCasRef, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { vi.restoreAllMocks(); for (const session of sessions.splice(0).reverse()) await session.close() })

async function device(data: MemoryBytesStore, metadata = new MemoryBytesStore()) {
  return openApplicationDevice({ store: metadata, create: true,
    openStorage: async () => ({ store: data, close: async () => undefined }), close: async () => undefined })
}

const SLOT = `export default {
  reduce(state, tx) { return state === null ? { ok: true, state: tx.payload } : { ok: false, code: 'occupied' }; },
  query(state) { return state; }
};`

it.each([false, true])('keeps a closed log and its input-only resources when another log collects (private=%s)', async privateLog => {
  const store = new MemoryBytesStore(), metadata = new MemoryBytesStore()
  const firstDevice = await device(store, metadata)
  const created = await createLogGenesis({ creator: { publicKey: firstDevice.identity.publicKey, wrapKey: firstDevice.wrapKey.publicKey },
    privateLog, imports: { counter: 'export default { reduce(n) { return {ok:true,state:(n??0)+1} } };' },
    topics: { count: { module: 'counter', initialState: 0 } } })
  const open = async () => {
    const session = await createApplicationSession({ device: await device(store, metadata), genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }) })
    sessions.push(session)
    return session
  }
  const first = await open()
  const partition = privateLog ? 'private' : 'public'
  const inputHash = await first.cas.put(utf8('immutable original payload resource'), [], partition)
  const operation = await first.submit({ awaitMaterialized: true, visibility: privateLog ? 'encrypted' : 'public', operationId: 'retained-input',
    updates: [{ topic: 'count', input: { ref: `cas:sha256-${inputHash}` } }] })
  const stateRoot = first.revision().stateRoot
  await first.close()

  const otherDevice = await device(store, metadata)
  const otherOrigin = await createLogGenesis({ creator: { publicKey: otherDevice.identity.publicKey, wrapKey: otherDevice.wrapKey.publicKey }, privateLog: false })
  const other = await createApplicationSession({ device: otherDevice, genesis: otherOrigin.genesisBytes, casNodes: otherOrigin.casNodes })
  sessions.push(other)
  await other.collectGarbage()
  expect((await new ContentAddressedStore({ store }).get(inputHash, partition))?.bytes).toEqual(utf8('immutable original payload resource'))
  const reopened = await open()
  expect(reopened.materializedCacheHits).toBe(1)
  expect(reopened.revision().stateRoot).toBe(stateRoot)
  expect(await reopened.opOutcome(operation.id)).toBe('accepted')
  expect((await reopened.checkpoint()).snapshot.stateRoot).toBe(stateRoot)
})

it('publishes a settled:false capture before a paused live-root transition can drop its graph', async () => {
  let entered!: () => void, resume!: () => void
  const started = new Promise<void>(resolve => { entered = resolve }), barrier = new Promise<void>(resolve => { resume = resolve })
  class PausingStore extends MemoryBytesStore {
    armed = false
    target = ''
    override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
      if (this.armed && changes.some(change => change.key.endsWith('/' + encodeURIComponent(this.target)))) {
        this.armed = false
        entered()
        await barrier
      }
      return super.conditionalBatch(condition, changes, options)
    }
  }
  const store = new PausingStore(), owner = await device(store)
  const origin = await createLogGenesis({ creator: { publicKey: owner.identity.publicKey }, privateLog: false,
    imports: { slot: SLOT }, topics: { slot: { module: 'slot', initialState: null } } })
  const session = await createApplicationSession({ device: owner, genesis: origin.genesisBytes, casNodes: origin.casNodes })
  sessions.push(session)
  const first = await session.submit({ awaitMaterialized: true, visibility: 'public', operationId: 'first', authorTimestampMs: 100n, updates: [{ topic: 'slot', input: 'first' }] })
  const query = vi.spyOn(TopicKernel.prototype, 'query')
  await session.query('slot')
  const kernel = query.mock.contexts.at(-1) as TopicKernel
  const oldExecution = parseCasRef(kernel.executionState.public!)
  store.target = (await session.cas.retention.snapshot()).owners.find(owner => owner.owner.includes('/kernel/') && owner.roots.includes(oldExecution))!.owner
  store.armed = true
  const earlier = await session.submit({ visibility: 'public', operationId: 'earlier', authorTimestampMs: 50n, updates: [{ topic: 'slot', input: 'earlier' }] })
  const applying = earlier.materialized()
  await started
  const view = await session.readView({ settled: false })
  try {
    expect(view.topic('slot')).toBe('first')
    resume()
    expect((await applying).outcome).toBe('accepted')
    await session.flushMaterializedCache()
    const collector = new ContentAddressedStore({ store })
    collector.markPartial()
    await collector.collectGarbage([])
    expect(await view.opOutcome?.(first.id)).toBe('accepted')
    expect(await view.topicLastOpId?.('slot')).toBe(first.id)
    expect(await view.query('slot')).toBe('first')
    expect(await session.opOutcome(first.id)).toBe('rejected')
    expect(await store.get(`cas/pub/${oldExecution}`)).not.toBeNull()
  } finally { resume(); view.release() }
  await session.collectGarbage()
  expect(await store.get(`cas/pub/${oldExecution}`)).toBeNull()
})

it('retires a rejected incoming publication that never started journal persistence', async () => {
  const store = new MemoryBytesStore(), owner = await device(store)
  const origin = await createLogGenesis({ creator: { publicKey: owner.identity.publicKey }, privateLog: false })
  const session = await createApplicationSession({ device: owner, genesis: origin.genesisBytes, casNodes: origin.casNodes })
  sessions.push(session)
  const encoded = encodeCasNode(utf8('unreferenced rejected transfer'), []), hash = hashCasNode(encoded)
  const before = (await session.cas.retention.snapshot()).owners.length
  await expect(session.mergeFacts({ publicOps: [Uint8Array.of(255)], encryptedEnvelopes: [], evidence: [], retentions: [], casNodes: [{ hash, bytes: encoded, partition: 'public' }] })).rejects.toThrow()
  await session.collectGarbage()
  expect(await store.get(`cas/pub/${hash}`)).toBeNull()
  expect((await session.cas.retention.snapshot()).owners.length).toBe(before)
})

it.each([false, true])('keeps a hardcoded external read across a stale sibling cache overwrite (private=%s)', async privateLog => {
  const store = new MemoryBytesStore(), metadata = new MemoryBytesStore(), creator = await device(store, metadata)
  const resource = utf8('external data is not a regenerable state page')
  const encoded = encodeCasNode(resource), hash = hashCasNode(encoded)
  const origin = await createLogGenesis({ creator: { publicKey: creator.identity.publicKey, wrapKey: creator.wrapKey.publicKey }, privateLog,
    imports: { counter: `import { get } from 'chronolog:cas'; export default {
      reduce(state, tx) { const read = tx.payload.read ? JSON.parse(get('${hash}')).bytesHex.length : 0;
        return {ok:true,state:{count:(state?.count??0)+1,read}}; }
    };` }, topics: { count: { module: 'counter', initialState: null } } })
  const open = async () => {
    const session = await createApplicationSession({ device: await device(store, metadata), genesis: origin.genesisBytes, casNodes: origin.casNodes,
      ...(origin.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, origin.epoch0Key]]) }) })
    sessions.push(session)
    return session
  }
  const writer = await open()
  const submit = (session: ApplicationSession, id: string, timestamp: bigint, read: boolean) => session.submit({
    visibility: privateLog ? 'encrypted' : 'public', operationId: id, authorTimestampMs: timestamp, awaitMaterialized: true,
    updates: [{ topic: 'count', input: { read } }],
  })
  await submit(writer, 'base', 100n, false)
  await writer.flushMaterializedCache()
  const stale = await open()
  await writer.cas.putRaw(hash, encoded, privateLog ? 'private' : 'public')
  const hiddenRead = await submit(writer, 'external-read', 200n, true)
  await writer.close()
  // This writer has never seen external-read. Its valid own cache can replace the newer pointer,
  // but it cannot remove the independent immutable dependency declared by the newer execution.
  await submit(stale, 'stale-later', 300n, false)
  expect(stale.topic('count')).toEqual({ count: 2, read: 0 })
  await stale.flushMaterializedCache()
  await stale.collectGarbage()
  expect((await new ContentAddressedStore({ store }).get(hash, privateLog ? 'private' : 'public'))?.bytes).toEqual(resource)
  if (privateLog) expect(await new ContentAddressedStore({ store }).get(hash, 'public')).toBeNull()
  await stale.close()
  const reopened = await open()
  expect(reopened.topic('count')).toEqual({ count: 3, read: 0 })
  expect(await reopened.opOutcome(hiddenRead.id)).toBe('accepted')
  expect((await reopened.checkpoint()).opIds).toHaveLength(3)
})
