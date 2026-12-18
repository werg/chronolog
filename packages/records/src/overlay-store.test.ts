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
