import { afterEach, describe, expect, it } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { epochKeyCommitment } from '@chronolog/crypto'
import { ApplicationContent, CONTENT_CHUNK_BYTES, type ContentAuthority } from './content.js'
import { deferred, payload } from './content-test-fixture.js'

const cleanup: Array<() => Promise<void>> = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })

async function content(store: MemoryBytesStore, applicationId: string) {
  const identity = await createSigningIdentity(), key = new Uint8Array(32).fill(19), named = epochKeyCommitment(key)
  const authority: ContentAuthority = {
    applicationId, isReader: () => true, currentEpoch: () => named,
    epochKey: epoch => epoch === named ? key : null,
  }
  const instance = new ApplicationContent({ store, authority, identity, storageId: applicationId })
  cleanup.push(() => instance.close())
  return instance
}

describe('shared content retention', () => {
  it('keeps public content owned by another closed log when the source discards its copy', async () => {
    const store = new MemoryBytesStore(), sourceId = 'a'.repeat(64), branchId = 'b'.repeat(64)
    const source = await content(store, sourceId), branch = await content(store, branchId)
    const bytes = payload(CONTENT_CHUNK_BYTES + 17)
    const reference = await source.put(bytes, { visibility: 'public' })
    expect(await branch.get(reference)).toEqual(bytes)
    await branch.close()
    await source.discard(reference)
    const collector = new ContentAddressedStore({ store })
    await collector.collectGarbage([])
    const reopened = await content(store, branchId)
    expect(await reopened.get(reference, { localOnly: true })).toEqual(bytes)
    await reopened.discard(reference)
    await collector.collectGarbage([])
    expect(await collector.get(reference.hash, 'public')).toBeNull()
  })

  it('holds upload chunks across a competing sweep before publishing the manifest and cache entry', async () => {
    const store = new MemoryBytesStore(), writer = await content(store, 'c'.repeat(64))
    const entered = deferred<string>(), resume = deferred<void>(), conditionalBatch = store.conditionalBatch.bind(store)
    let paused = false
    store.conditionalBatch = async (condition, changes, options) => {
      const committed = await conditionalBatch(condition, changes, options)
      const node = changes.find(change => change.key.startsWith('cas/pub/') && change.value !== null)
      if (committed && node !== undefined && !paused) {
        paused = true; entered.resolve(node.key.slice('cas/pub/'.length)); await resume.promise
      }
      return committed
    }
    const bytes = payload(CONTENT_CHUNK_BYTES * 2 + 3)
    const upload = writer.put(bytes, { visibility: 'public' })
    const first = await entered.promise, collector = new ContentAddressedStore({ store })
    try {
      await collector.collectGarbage([])
      expect(await collector.get(first, 'public')).not.toBeNull()
    } finally { resume.resolve() }
    const reference = await upload
    await writer.close()
    await collector.collectGarbage([])
    const reopened = await content(store, 'c'.repeat(64))
    expect(await reopened.get(reference, { localOnly: true })).toEqual(bytes)
  })

  it('does not let an old download overwrite a concurrent discard, but permits a later explicit download', async () => {
    const appId = 'e'.repeat(64)
    const source = await content(new MemoryBytesStore(), appId), store = new MemoryBytesStore()
    const first = await content(store, appId), second = await content(store, appId)
    const bytes = payload(CONTENT_CHUNK_BYTES + 3), reference = await source.put(bytes)
    const peer = source.source(), entered = deferred<void>(), resume = deferred<void>()
    first.attachSource('delayed', { ...peer, manifest: async (ref, options) => {
      entered.resolve(); await resume.promise; return peer.manifest(ref, options)
    } })
    const download = first.get(reference), rejected = expect(download).rejects.toThrow('CONTENT_DISCARDED')
    await entered.promise
    await second.discard(reference)
    resume.resolve(); await rejected
    const collector = new ContentAddressedStore({ store })
    await collector.collectGarbage([])
    expect(await collector.get(reference.id, 'public')).toBeNull()
    expect((await second.stats()).privateItems).toBe(0)
    second.attachSource('source', peer)
    expect(await second.get(reference)).toEqual(bytes)
    await second.close()
    await collector.collectGarbage([])
    const reopened = await content(store, appId)
    expect(await reopened.get(reference, { localOnly: true })).toEqual(bytes)
  })

  it('retires cancelled publication holds and prunes unpublished cache generations', async () => {
    const store = new MemoryBytesStore(), writer = await content(store, 'f'.repeat(64))
    const entered = deferred<void>(), resume = deferred<void>(), stop = new AbortController()
    const conditionalBatch = store.conditionalBatch.bind(store)
    let paused = false
    store.conditionalBatch = async (condition, changes, options) => {
      const committed = await conditionalBatch(condition, changes, options)
      if (committed && !paused && changes.some(change => change.key.startsWith('cas/pub/') && change.value !== null)) {
        paused = true; entered.resolve(); await resume.promise
      }
      return committed
    }
    const putting = writer.put(payload(CONTENT_CHUNK_BYTES + 3), { visibility: 'public', signal: stop.signal })
    const rejected = expect(putting).rejects.toThrow('cancel-upload')
    await entered.promise; stop.abort(new Error('cancel-upload')); resume.resolve(); await rejected
    expect((await writer.stats()).publicBlobs).toBe(0)
    await writer.pruneCache({ maxBytes: 0 })
    const collector = new ContentAddressedStore({ store })
    await collector.collectGarbage([])
    expect(await store.keys('cas/pub/')).toEqual([])
    expect((await collector.retention.snapshot()).owners).toEqual([])
  })

  it('keeps an active stream through cache discard and retires its last hold when content closes', async () => {
    const store = new MemoryBytesStore(), writer = await content(store, '1'.repeat(64))
    const bytes = payload(CONTENT_CHUNK_BYTES + 7), reference = await writer.put(bytes)
    const iterator = writer.get(reference, { stream: true })[Symbol.asyncIterator]()
    expect((await iterator.next()).value).toEqual(bytes.subarray(0, CONTENT_CHUNK_BYTES))
    await writer.discard(reference)
    const collector = new ContentAddressedStore({ store })
    await collector.collectGarbage([])
    expect(await collector.get(reference.id, 'public')).not.toBeNull()
    await writer.close()
    await collector.collectGarbage([])
    expect(await collector.get(reference.id, 'public')).toBeNull()
    await iterator.return?.()
  })

  it('serializes concurrent puts and reads on the same retention store without CONTENT_CACHE_CONTENTION', async () => {
    const store = new MemoryBytesStore(), writer = await content(store, '2'.repeat(64))
    const blobs = Array.from({ length: 24 }, (_, i) => payload(1024 + i * 37))
    const refs = await Promise.all(blobs.map((bytes, i) =>
      writer.put(bytes, i % 2 === 0 ? { visibility: 'private' } : { visibility: 'public' }),
    ))
    const readBack = await Promise.all(refs.map(ref => writer.get(ref)))
    for (let i = 0; i < blobs.length; i++) expect(readBack[i]).toEqual(blobs[i])
    // Concurrent private reads on a fresh instance fetching from a peer source also serialize cleanly.
    const reader = await content(new MemoryBytesStore(), '2'.repeat(64))
    reader.attachSource('peer', writer.source())
    const privateIndexes = blobs.map((_, i) => i).filter(i => i % 2 === 0)
    const peerReadBack = await Promise.all(privateIndexes.map(i => reader.get(refs[i]!)))
    for (let j = 0; j < privateIndexes.length; j++) expect(peerReadBack[j]).toEqual(blobs[privateIndexes[j]!]!)
  })
})
