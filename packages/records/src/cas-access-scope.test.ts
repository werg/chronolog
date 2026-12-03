import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { NativeBytesStore } from './native.js'
import { ContentAddressedStore, encodeCasNode, hashCasNode, prepareCasNode } from './cas.js'
import { decodePrivateCasEnvelope, encodePrivateCasEnvelope } from './private-cas-envelope.js'

const parentId = '11'.repeat(32), childId = '22'.repeat(32)
const limits = { maxBodyBytes: 4 * 1024 * 1024 + 65_536 }

describe('private CAS access scopes', () => {
  it('requires explicit bytes for each private grant, including trusted indexing and linked descendants', async () => {
    const store = new MemoryBytesStore()
    const parent = new ContentAddressedStore({ store, scope: parentId })
    const child = new ContentAddressedStore({ store, scope: childId })
    const publication = await parent.beginPublication()
    const leaf = await publication.cas.put(utf8('omitted private source data'))
    const root = await publication.cas.put(utf8('source provenance'), [leaf])
    await publication.finish({ owners: [{ owner: 'source', roots: [root] }] })
    child.indexPersistedKey(`cas/priv/${root}`)
    child.indexPersistedEntry({ key: `cas/priv/${root}`, value: (await store.get(`cas/priv/${root}`))! }, { verifyHash: false })
    expect(child.hasSync(root)).toBe(false)
    expect(child.getSync(root)).toBeNull()
    expect(await child.get(root)).toBeNull()
    expect(await child.getRaw(root)).toBeNull()
    expect(await child.ensureLoaded(root)).toBe(false)
    child.markPartial()
    await child.indexAll()
    expect(child.listKnownHashes()).not.toContain(root)
    expect(child.listKnownHashes()).not.toContain(leaf)
    expect(await child.collectSubgraph([root])).toEqual([])

    const pointer = await child.put(utf8('hash knowledge is not access'), [root])
    expect((await child.get(pointer))?.links).toEqual([root])
    expect(await child.get(root)).toBeNull()
    const raw = (await parent.getRaw(root, 'private'))!
    await child.putRaw(root, raw, 'private')
    expect((await child.get(root, 'private'))?.links).toEqual([leaf])
    expect(await child.get(leaf)).toBeNull()
    expect(await child.get(root, 'public')).toBeNull()
    const exported = await child.collectSubgraph([root])
    expect(exported.map(node => node.hash)).toEqual([root])
    expect(exported[0]?.bytes).toEqual(raw)
    expect(await child.collectGarbage([])).toMatchObject({ deleted: 1 })
    expect((await new ContentAddressedStore({ store, scope: parentId }).get(leaf))?.bytes).toEqual(utf8('omitted private source data'))
    expect(await new ContentAddressedStore({ store, scope: childId }).get(leaf)).toBeNull()
  })

  it('atomically unions concurrent grants while storing one physical canonical body', async () => {
    const store = new MemoryBytesStore(), raw = encodeCasNode(utf8('same private bytes in independently authorized logs'))
    const hash = hashCasNode(raw)
    const scopes = Array.from({ length: 20 }, (_, index) => (index + 1).toString(16).padStart(64, '0'))
    await Promise.all(scopes.map(scope => new ContentAddressedStore({ store, scope }).putRaw(hash, raw, 'private')))
    expect(await store.keys('cas/')).toEqual([`cas/priv/${hash}`])
    expect(decodePrivateCasEnvelope((await store.get(`cas/priv/${hash}`))!, limits)).toEqual({ body: raw, scopes })
    expect(await new ContentAddressedStore({ store }).getRaw(hash)).toEqual(raw)
    for (const scope of scopes) expect(await new ContentAddressedStore({ store, scope }).getRaw(hash)).toEqual(raw)
    expect(await new ContentAddressedStore({ store, scope: 'ff'.repeat(32) }).getRaw(hash)).toBeNull()
  })

  it('rechecks a stale prepared writer after collection and preserves the new owner grant', async () => {
    const store = new MemoryBytesStore(), prepared = prepareCasNode(utf8('immutable bytes, fresh private ownership'))
    const parent = new ContentAddressedStore({ store, scope: parentId })
    const child = new ContentAddressedStore({ store, scope: childId })
    await parent.putPrepared(prepared)
    child.markPartial()
    expect((await child.collectGarbage([])).deleted).toBe(1)
    await child.putPrepared(prepared)
    expect(await new ContentAddressedStore({ store, scope: parentId }).getRaw(prepared.hash)).toBeNull()
    await parent.putPrepared(prepared)
    expect(decodePrivateCasEnvelope((await store.get(`cas/priv/${prepared.hash}`))!, limits).scopes).toEqual([parentId, childId])
    expect((await child.get(prepared.hash))?.bytes).toEqual(utf8('immutable bytes, fresh private ownership'))
  })

  it('forgets its own swept grant before a key-only reindex and a new durable write', async () => {
    const store = new MemoryBytesStore(), prepared = prepareCasNode(utf8('same body after its original grant was collected'))
    const parent = new ContentAddressedStore({ store, scope: parentId })
    const child = new ContentAddressedStore({ store, scope: childId })
    await parent.putPrepared(prepared)
    expect((await parent.collectGarbage([])).deleted).toBe(1)
    await child.putPrepared(prepared)
    parent.indexPersistedKey(`cas/priv/${prepared.hash}`)
    expect(parent.hasSync(prepared.hash)).toBe(false)
    await parent.putPrepared(prepared)
    expect(decodePrivateCasEnvelope((await store.get(`cas/priv/${prepared.hash}`))!, limits).scopes).toEqual([parentId, childId])
    expect(await new ContentAddressedStore({ store, scope: parentId }).getRaw(prepared.hash)).toEqual(encodeCasNode(utf8('same body after its original grant was collected')))
  })

  it('resolves private grants before exporting a complete keys-only index', async () => {
    const store = new MemoryBytesStore(), parent = new ContentAddressedStore({ store, scope: parentId })
    const hash = await parent.put(utf8('granted historical resource'))
    for (const [scope, permitted] of [[parentId, true], [childId, false]] as const) {
      const reopened = new ContentAddressedStore({ store, scope })
      reopened.indexPersistedKey(`cas/priv/${hash}`)
      expect(reopened.hasSync(hash)).toBe(false)
      expect(reopened.partial).toBe(true)
      await reopened.indexAll()
      expect(reopened.partial).toBe(false)
      expect(reopened.listKnownHashes('private')).toEqual(permitted ? [hash] : [])
      expect((await reopened.collectSubgraph([hash])).map(node => node.hash)).toEqual(permitted ? [hash] : [])
    }
  })

  it('keeps a public cache entry separate from an ungranted private key and a rolled-back private write', async () => {
    const store = new MemoryBytesStore(), prepared = prepareCasNode(utf8('same bytes, distinct partition permissions'))
    const parent = new ContentAddressedStore({ store, scope: parentId })
    const child = new ContentAddressedStore({ store, scope: childId })
    await parent.putPrepared(prepared, 'private')
    await child.putPrepared(prepared, 'public')
    child.indexPersistedKey(`cas/priv/${prepared.hash}`)
    expect(child.getSync(prepared.hash, 'public')?.bytes).toEqual(utf8('same bytes, distinct partition permissions'))
    expect(child.getSync(prepared.hash, 'private')).toBeNull()
    expect(child.hasSync(prepared.hash, 'private')).toBe(false)
    expect(await child.getRaw(prepared.hash, 'private')).toBeNull()

    const batch = child.beginBatch()
    child.putPreparedSync(prepared, 'private')
    expect(child.getSync(prepared.hash, 'private')?.bytes).toEqual(utf8('same bytes, distinct partition permissions'))
    expect(child.hasSync(prepared.hash, 'private')).toBe(true)
    expect(await child.getRaw(prepared.hash, 'private')).toEqual(encodeCasNode(utf8('same bytes, distinct partition permissions')))
    child.rollbackBatch(batch)
    expect(child.getSync(prepared.hash, 'private')).toBeNull()
    expect(child.hasSync(prepared.hash, 'private')).toBe(false)
    expect(await child.getRaw(prepared.hash, 'private')).toBeNull()
    expect(child.getSync(prepared.hash, 'public')).not.toBeNull()
    expect(decodePrivateCasEnvelope((await store.get(`cas/priv/${prepared.hash}`))!, limits).scopes).toEqual([parentId])
  })

  it('does not retain a public fallback under an ungranted private partition', async () => {
    const store = new MemoryBytesStore(), parent = new ContentAddressedStore({ store, scope: parentId })
    const child = new ContentAddressedStore({ store, scope: childId }), bytes = utf8('partition-specific retained reads')
    const hash = await parent.put(bytes, [], 'private')
    await child.put(bytes, [], 'public')
    child.indexPersistedKey(`cas/priv/${hash}`)
    const release = child.retainReads()
    try {
      expect(await child.ensureLoaded(hash)).toBe(true)
      expect(child.getSync(hash, 'public')?.bytes).toEqual(bytes)
      expect(child.getSync(hash, 'private')).toBeNull()
    } finally { release() }
  })

  it('repairs a corrupt physical body from verified bytes while preserving existing log grants', async () => {
    const store = new MemoryBytesStore(), prepared = prepareCasNode(utf8('verified repair'))
    const parent = new ContentAddressedStore({ store, scope: parentId })
    await parent.putPrepared(prepared)
    await store.put(`cas/priv/${prepared.hash}`, encodePrivateCasEnvelope(encodeCasNode(utf8('corrupt body')), [parentId], limits))
    await expect(new ContentAddressedStore({ store, scope: parentId }).get(prepared.hash)).rejects.toThrow('CAS_CORRUPT')
    await new ContentAddressedStore({ store, scope: childId }).putPrepared(prepared)
    expect(decodePrivateCasEnvelope((await store.get(`cas/priv/${prepared.hash}`))!, limits).scopes).toEqual([parentId, childId])
    for (const scope of [parentId, childId]) expect((await new ContentAddressedStore({ store, scope }).get(prepared.hash))?.bytes).toEqual(utf8('verified repair'))
  })

  it.each(['memory', 'native'] as const)('repairs both partitions on %s after warm-cache corruption while preserving private grants', async kind => {
    const store = kind === 'memory' ? new MemoryBytesStore() : await NativeBytesStore.open(':memory:')
    try {
      const raw = encodeCasNode(utf8('verified immutable repair')), hash = hashCasNode(raw)
      const parent = new ContentAddressedStore({ store, scope: parentId })
      const child = new ContentAddressedStore({ store, scope: childId })
      await parent.putRaw(hash, raw, 'private')
      await child.putRaw(hash, raw, 'private')
      await parent.putRaw(hash, raw, 'public')
      const corrupt = encodeCasNode(utf8('corrupt persisted content'))
      await store.put(`cas/pub/${hash}`, corrupt)
      await store.put(`cas/priv/${hash}`, encodePrivateCasEnvelope(corrupt, [parentId, childId], limits))
      await expect(new ContentAddressedStore({ store, scope: parentId }).getRaw(hash, 'private')).rejects.toThrow('CAS_CORRUPT')
      await expect(new ContentAddressedStore({ store }).getRaw(hash, 'public')).rejects.toThrow('CAS_CORRUPT')
      // Cached known hashes cannot suppress an explicit verified repair.
      await parent.putRaw(hash, raw, 'private')
      await parent.putRaw(hash, raw, 'public')
      expect(await store.get(`cas/pub/${hash}`)).toEqual(raw)
      expect(decodePrivateCasEnvelope((await store.get(`cas/priv/${hash}`))!, limits)).toEqual({ body: raw, scopes: [parentId, childId] })
      for (const scope of [parentId, childId]) expect(await new ContentAddressedStore({ store, scope }).getRaw(hash, 'private')).toEqual(raw)
      expect(await new ContentAddressedStore({ store, scope: 'ff'.repeat(32) }).getRaw(hash, 'private')).toBeNull()
    } finally { if (store instanceof NativeBytesStore) await store.close() }
  })

  it('treats compact host-only records as ungranted and requires atomic storage for private grants', async () => {
    const store = new MemoryBytesStore(), trusted = new ContentAddressedStore({ store })
    const hash = await trusted.put(utf8('host-only input'))
    const scoped = new ContentAddressedStore({ store, scope: childId })
    await scoped.preload()
    expect(scoped.hasSync(hash)).toBe(false)
    expect(await scoped.get(hash)).toBeNull()
    const publicHash = await trusted.put(utf8('shared public input'), [], 'public')
    expect((await scoped.get(publicHash, 'public'))?.bytes).toEqual(utf8('shared public input'))

    const minimal = new ContentAddressedStore({ scope: childId, store: {
      get: key => store.get(key), put: (key, value) => store.put(key, value), entries: () => store.entries(),
    } })
    await expect(minimal.put(utf8('private grant'))).rejects.toThrow('CAS_SCOPE_REQUIRES_ATOMIC_STORE')
    expect(() => minimal.putSync(utf8('staged private grant'))).toThrow('CAS_SCOPE_REQUIRES_ATOMIC_STORE')
    expect((await minimal.get(publicHash))?.bytes).toEqual(utf8('shared public input'))
  })
})
