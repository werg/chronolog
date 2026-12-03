import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore, computeCasHash, encodeCasNode } from './cas.js'

describe('partial persisted CAS indexes', () => {
  it('faults unlisted descendants within their partition and lists untouched nodes before GC', async () => {
    const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store })
    const publicLeaf = await writer.put(utf8('public leaf'), [], 'public')
    const privateLeaf = await writer.put(utf8('private leaf'), [], 'private')
    const root = await writer.put(utf8('root'), [publicLeaf, privateLeaf], 'public')
    const garbage = await writer.put(utf8('unindexed garbage'), [], 'private')
    const cas = new ContentAddressedStore({ store })
    cas.markPartial()
    expect(cas.hasSync(root)).toBe(false)
    expect(await cas.ensureLoaded(root, 'public')).toBe(true)
    expect(cas.getSync(publicLeaf, 'public')?.bytes).toEqual(utf8('public leaf'))
    expect(cas.getSync(privateLeaf, 'public')).toBeNull()
    expect(cas.hasSync(privateLeaf)).toBe(false)
    expect(cas.partial).toBe(true)
    expect(await cas.collectGarbage([root])).toMatchObject({ deleted: 1 })
    expect(cas.partial).toBe(false)
    expect(await store.get(`cas/priv/${garbage}`)).toBeNull()
    expect((await cas.get(privateLeaf, 'private'))?.bytes).toEqual(utf8('private leaf'))
    expect(cas.getSync(privateLeaf, 'public')).toBeNull()
  })

  it.each([false, true])('never publishes corrupt prefetched nodes as durable writes (staged=%s)', async staged => {
    const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store })
    const childBytes = utf8('verified child')
    const childHash = computeCasHash(childBytes, [])
    const root = await writer.put(utf8('root'), [childHash], 'private')
    await store.put(`cas/priv/${childHash}`, encodeCasNode(utf8('different content')))
    const cas = new ContentAddressedStore({ store })
    cas.markPartial()
    await expect(cas.ensureLoaded(root, 'private')).rejects.toThrow(`CAS_CORRUPT: ${childHash}`)
    expect(cas.hasSync(childHash, 'private')).toBe(false)
    const batch = staged ? cas.beginBatch() : undefined
    await cas.put(childBytes, [], 'private', { staged })
    if (batch !== undefined) await cas.flushBatch(batch)
    const reopened = new ContentAddressedStore({ store })
    expect((await reopened.get(childHash, 'private'))?.bytes).toEqual(childBytes)
    expect(await reopened.get(childHash, 'public')).toBeNull()
  })
})
