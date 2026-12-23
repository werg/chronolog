import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from './bytes-store.js'
import { NativeBytesStore } from './native.js'

type Kind = 'memory' | 'native'
type Store = MemoryBytesStore | NativeBytesStore
async function withStore(kind: Kind, run: (store: Store) => Promise<void>): Promise<void> {
  const options = { quotaBytes: 128, maxValueBytes: 128 }
  const store = kind === 'memory' ? new MemoryBytesStore(options) : await NativeBytesStore.open(':memory:', options)
  try { await run(store) } finally { if (store instanceof NativeBytesStore) await store.close() }
}

describe.each(['memory', 'native'] as const)('%s atomic compare-and-swap', kind => {
  it('distinguishes absent and empty values and requires an exact byte match', async () => {
    await withStore(kind, async store => {
      await store.put('other', Uint8Array.of(6))
      expect(await store.compareAndSwap('head', new Uint8Array(), Uint8Array.of(1))).toBe(false)
      expect(await store.compareAndSwap('head', null, new Uint8Array(), { durability: 'strict' })).toBe(true)
      expect(await store.compareAndSwap('head', null, Uint8Array.of(1))).toBe(false)
      expect(await store.compareAndSwap('head', new Uint8Array(), Uint8Array.of(2, 3))).toBe(true)
      const before = await store.entries()
      expect(await store.compareAndSwap('head', Uint8Array.of(2), Uint8Array.of(4))).toBe(false)
      expect(await store.compareAndSwap('head', Uint8Array.of(2, 4), Uint8Array.of(5))).toBe(false)
      expect(await store.entries()).toEqual(before)
      expect(await store.compareAndSwap('head', Uint8Array.of(2, 3), Uint8Array.of(7))).toBe(true)
      expect(await store.get('head')).toEqual(Uint8Array.of(7))
      expect(await store.get('other')).toEqual(Uint8Array.of(6))
    })
  })
})
