import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, PersistentOverlayBytesStore } from './index.js'

describe('PersistentOverlayBytesStore & ContentAddressedStore.createPersistentOverlay', () => {
  it('reads through to base, persists isolated writes/tombstones under prefix, and clears cleanly', async () => {
    const base = new MemoryBytesStore()
    await base.put('shared/a', utf8('base-a'))
    await base.put('shared/b', utf8('base-b'))

    const overlay = new PersistentOverlayBytesStore(base, 'lp/log1/cas/branch1/')
    expect(await overlay.get('shared/a')).toEqual(utf8('base-a'))

    await overlay.put('shared/a', utf8('local-a'))
    await overlay.put('local/c', utf8('local-c'))
    await overlay.delete('shared/b')

    // Base keys are completely untouched!
    expect(await base.get('shared/a')).toEqual(utf8('base-a'))
    expect(await base.get('shared/b')).toEqual(utf8('base-b'))
    expect(await base.get('local/c')).toBeNull()

    // Reopening a fresh PersistentOverlayBytesStore over the same base restores every local mutation.
    const reopened = new PersistentOverlayBytesStore(base, 'lp/log1/cas/branch1/')
    expect(await reopened.get('shared/a')).toEqual(utf8('local-a'))
    expect(await reopened.get('shared/b')).toBeNull()
    expect(await reopened.get('local/c')).toEqual(utf8('local-c'))
    expect(await reopened.keys()).toEqual(['local/c', 'shared/a'])
    expect(await reopened.overlayKeys()).toEqual(['local/c', 'shared/a'])

    // Clearing wipes only the overlay prefix, restoring base view completely.
    await reopened.clear()
    expect(await reopened.get('shared/a')).toEqual(utf8('base-a'))
    expect(await reopened.get('shared/b')).toEqual(utf8('base-b'))
    expect(await reopened.get('local/c')).toBeNull()
    expect((await base.keys('lp/log1/cas/branch1/'))).toEqual([])
  })

  it('persists isolated CAS nodes across reopen and promotes them cleanly to parent CAS', async () => {
    const base = new MemoryBytesStore()
    const parentCas = new ContentAddressedStore({ store: base })
    const sharedHash = await parentCas.put(utf8('shared-blob'), [], 'public')

    const { cas: branchCas, overlay } = parentCas.createPersistentOverlay('lp/log1/cas/private-os/', { readThrough: true })
    expect((await branchCas.get(sharedHash, 'public'))?.bytes).toEqual(utf8('shared-blob'))

    const localHash = await branchCas.put(utf8('private-persisted-blob'), [sharedHash], 'public')
    // Parent CAS does NOT see the local node.
    expect(await parentCas.get(localHash, 'public')).toBeNull()

    // Reopen fresh persistent overlay CAS on the same base store -> node survives!
    const { cas: reopenedCas } = parentCas.createPersistentOverlay('lp/log1/cas/private-os/', { readThrough: true })
    expect((await reopenedCas.get(localHash, 'public'))?.bytes).toEqual(utf8('private-persisted-blob'))

    // Explicit promoteOverlay copies locally created public nodes into parent CAS.
    const promoted = await parentCas.promoteOverlay(overlay)
    expect(promoted).toBe(1)
    expect((await parentCas.get(localHash, 'public'))?.bytes).toEqual(utf8('private-persisted-blob'))
  })
})

it('keeps prior saves readable and distinguishes deletion from empty bytes', async () => {
  const base = new MemoryBytesStore()
  await base.put('local/v/a', utf8('prior'))
  await base.put('local/t/b', new Uint8Array())
  await base.put('b', utf8('base'))
  const overlay = new PersistentOverlayBytesStore(base, 'local/')
  expect(await overlay.getMany(['a', 'b'])).toEqual([utf8('prior'), null])
  await overlay.delete('a')
  await overlay.put('b', new Uint8Array())
  const reopened = new PersistentOverlayBytesStore(base, 'local/')
  expect(await reopened.getMany(['a', 'b'])).toEqual([null, new Uint8Array()])
  expect(await reopened.overlayKeys()).toEqual(['b'])
})

it('publishes a conditional overlay batch atomically across handles and quota failures', async () => {
  const base = new MemoryBytesStore({ quotaBytes: 16 })
  const open = () => new PersistentOverlayBytesStore(base, 'private/')
  const winners = await Promise.all(['1', '2'].map(value => open().compareAndSwap!('head', null, utf8(value))))
  expect(winners.filter(Boolean)).toHaveLength(1)
  const head = await open().get('head')
  await expect(open().conditionalBatch!({ key: 'head', expected: head }, [
    { key: 'head', value: utf8('next') }, { key: 'body', value: new Uint8Array(20) },
  ])).rejects.toThrow('BYTES_STORE_QUOTA_EXCEEDED')
  expect(await open().getMany(['head', 'body'])).toEqual([head, null])
})

it('rejects a corrupt overlay before granting its contents to the parent', async () => {
  const parent = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { overlay } = parent.createPersistentOverlay('private/')
  const hash = 'a'.repeat(64)
  await overlay.put('cas/pub/' + hash, utf8('corrupt'))
  await expect(parent.promoteOverlay(overlay)).rejects.toThrow('CAS_CORRUPT')
  expect(await parent.get(hash, 'public')).toBeNull()
})

it.each(['memory', 'saved'])('invalidates a warm %s overlay without clearing the parent', async kind => {
  const parent = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const shared = await parent.put(utf8('shared'), [], 'public')
  const open = () => parent.createOverlay(kind === 'saved' ? { persistPrefix: 'private/' } : {})
  const cas = open()
  const hash = await cas.put(utf8('local'), [], 'public')
  expect(await cas.get(hash)).not.toBeNull()
  await cas.clearOverlay()
  expect(await cas.get(hash)).toBeNull()
  expect(await cas.get(shared)).not.toBeNull()
  expect(await cas.put(utf8('local'), [], 'public')).toBe(hash)
  expect(await parent.get(hash)).toBeNull()
  expect(Boolean(await open().get(hash))).toBe(kind === 'saved')
})

it('reads each cold transfer hash once and gives duplicate callers independent buffers', async () => {
  const store = new MemoryBytesStore()
  const writer = new ContentAddressedStore({ store })
  const hash = await writer.put(utf8('shared'), [], 'public')
  const reads: string[] = []
  const reader = new ContentAddressedStore({ store: {
    get: key => store.get(key),
    put: (key, value) => store.put(key, value),
    getMany: async keys => {
      reads.push(...keys)
      return Promise.all(keys.map(key => store.get(key)))
    },
  } })
  const results = await reader.getTransferBodies([hash, hash], 'deflate-raw')
  const bodies = results.map(result => {
    if (!result.ok) throw result.error
    return result.value!.body
  })
  expect(reads).toEqual(['cas/pub/' + hash])
  expect(bodies[0]).toEqual(bodies[1])
  expect(bodies[0]!.buffer).not.toBe(bodies[1]!.buffer)
})
