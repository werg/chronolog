import { afterEach, describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { ApplicationContent, type ContentAuthority } from './content.js'
import { contentFixture, payload } from './content-test-fixture.js'

const cleanup: Array<() => Promise<unknown>> = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })

describe('inherited encrypted content scopes', () => {
  it.each([false, true])('reads a copied CAS closure with the original scope and keeps new writes in the child (deduplicate=%s)', async deduplicate => {
    const f = await contentFixture(); cleanup.push(f.close)
    const parent = f.contents[0]!, bytes = payload(70_013)
    const reference = await parent.put(bytes, { deduplicate, mediaType: 'application/octet-stream' })
    const root = await parent.cas.get(reference.id, 'public')
    expect(root).not.toBeNull()
    expect(root!.links).toHaveLength(2)
    const closure = await parent.cas.collectSubgraph([reference.id], { allowedPartition: 'public' })
    const childStore = new MemoryBytesStore()
    const childCas = new ContentAddressedStore({ store: childStore })
    await childCas.putManyVerified(closure)
    const childId = 'a1'.repeat(32), childKey = new Uint8Array(32).fill(0xa1)
    const authority: ContentAuthority = {
      applicationId: childId, isReader: () => true, currentEpoch: () => 0,
      epochKey: epoch => epoch === 0 ? childKey : null,
      inheritedScope: applicationId => applicationId === f.applicationId
        ? { epochKey: epoch => epoch === 0 ? f.epochKey : null } : null,
    }
    const child = new ApplicationContent({ store: childStore, cas: childCas, authority, identity: f.identities[1]!, storageId: 'child' })
    cleanup.push(() => child.close())
    // No parent store metadata, live content source, or parent application session is needed.
    expect(await childStore.get(`content/${childId}/manifest/${reference.id}`)).toBeNull()
    expect(await child.get(reference, { maxBytes: bytes.length })).toEqual(bytes)
    expect((await child.source().manifest(reference))?.reference.applicationId).toBe(f.applicationId)
    const own = await child.put(bytes, { deduplicate })
    expect(own.applicationId).toBe(childId)
    expect(own.id).not.toBe(reference.id)
    expect(await child.get(own, { maxBytes: bytes.length })).toEqual(bytes)
    await expect(parent.get(own, { maxBytes: bytes.length })).rejects.toThrow('CONTENT_SCOPE_INVALID')
    // The authenticated manifest prevents relabeling inherited ciphertext as child content.
    await expect(child.get({ ...reference, applicationId: childId }, { maxBytes: bytes.length })).rejects.toThrow('CONTENT_MANIFEST_INVALID')
  })

  it('does not substitute the child key or grant a new recipient access to source ciphertext', async () => {
    const f = await contentFixture(); cleanup.push(f.close)
    const parent = f.contents[0]!, bytes = payload(17), reference = await parent.put(bytes)
    const childStore = new MemoryBytesStore()
    const childCas = new ContentAddressedStore({ store: childStore })
    await childCas.putManyVerified(await parent.cas.collectSubgraph([reference.id], { allowedPartition: 'public' }))
    let sourceKey: Uint8Array | null = null
    let reader = true
    const child = new ApplicationContent({
      store: childStore, cas: childCas, identity: f.identities[1]!, storageId: 'new-child-reader',
      authority: {
        applicationId: 'b2'.repeat(32), isReader: () => reader, currentEpoch: () => 0,
        // Even equal destination key bytes must not stand in for an original recipient grant.
        epochKey: () => f.epochKey,
        inheritedScope: applicationId => applicationId === f.applicationId ? { epochKey: () => sourceKey } : null,
      },
    })
    cleanup.push(() => child.close())
    await expect(child.get(reference, { maxBytes: bytes.length })).rejects.toThrow('CONTENT_KEY_MISSING')
    await expect(child.get({ ...reference, applicationId: 'c3'.repeat(32) }, { maxBytes: bytes.length })).rejects.toThrow('CONTENT_SCOPE_INVALID')
    sourceKey = new Uint8Array(32).fill(0xc3)
    await expect(child.get(reference, { maxBytes: bytes.length })).rejects.toThrow()
    sourceKey = f.epochKey
    expect(await child.get(reference, { maxBytes: bytes.length })).toEqual(bytes)
    reader = false
    await expect(child.get(reference, { maxBytes: bytes.length })).rejects.toThrow('CONTENT_READER_REQUIRED')
  })

  it('validates a repeated reference against the cached manifest and discards its transferable root', async () => {
    const f = await contentFixture(); cleanup.push(f.close)
    const content = f.contents[0]!, reference = await content.put(new Uint8Array())
    expect(await content.source().manifest(reference)).not.toBeNull()
    // The zero-byte case has no AEAD chunk to catch metadata relabeling later.
    await expect(content.get({ ...reference, epoch: 1 }, { maxBytes: 0 })).rejects.toThrow('CONTENT_MANIFEST_INVALID')
    await content.discard(reference)
    expect(await content.cas.get(reference.id, 'public')).toBeNull()
    expect(await content.source().manifest(reference)).toBeNull()
  })
})
