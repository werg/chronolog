import { rm } from 'node:fs/promises'
import { ownedTempDir } from '../../../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from './bytes-store.js'
import { NativeBytesStore } from './native.js'

type Kind = 'memory' | 'native'
type Store = MemoryBytesStore | NativeBytesStore
async function withStore(kind: Kind, run: (store: Store) => Promise<void>, quotaBytes = 128): Promise<void> {
  const options = { quotaBytes, maxValueBytes: quotaBytes }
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

  it('admits exactly one concurrent initializer and one replacement of the same value', async () => {
    await withStore(kind, async store => {
      const first = await Promise.all(Array.from({ length: 16 }, (_, index) =>
        store.compareAndSwap('head', null, Uint8Array.of(index))))
      expect(first.filter(Boolean)).toHaveLength(1)
      expect(await store.get('head')).toEqual(Uint8Array.of(first.indexOf(true)))
      await store.put('head', Uint8Array.of(1, 2, 3))
      const replaced = await Promise.all(Array.from({ length: 16 }, (_, index) =>
        store.compareAndSwap('head', Uint8Array.of(1, 2, 3), Uint8Array.of(index))))
      expect(replaced.filter(Boolean)).toHaveLength(1)
      expect(await store.get('head')).toEqual(Uint8Array.of(replaced.indexOf(true)))
    })
  })

  it('captures both buffers before a queued write and never exposes the stored result', async () => {
    await withStore(kind, async store => {
      const expected = Buffer.from([1, 2]), next = Buffer.from([3, 4])
      const initial = store.put('head', expected)
      const swapping = store.compareAndSwap('head', expected, next)
      expected.fill(8); next.fill(9)
      await initial
      expect(await swapping).toBe(true)
      const result = await store.get('head')
      expect(result).toEqual(Uint8Array.of(3, 4))
      result!.fill(0)
      expect(await store.get('head')).toEqual(Uint8Array.of(3, 4))
    })
  })

  it('rolls back failed quota checks without changing values, usage or the changelog', async () => {
    await withStore(kind, async store => {
      await store.put('head', Uint8Array.of(1))
      await store.put('other', Uint8Array.of(2))
      const before = await store.entries()
      const seq = store instanceof MemoryBytesStore ? await store.latestChangeSeq() : null
      expect(await store.compareAndSwap('head', Uint8Array.of(0), new Uint8Array(4))).toBe(false)
      await expect(store.compareAndSwap('head', Uint8Array.of(1), new Uint8Array(4))).rejects.toThrow('BYTES_STORE_QUOTA_EXCEEDED')
      await expect(store.compareAndSwap('head', Uint8Array.of(1), new Uint8Array(5))).rejects.toThrow('BYTES_STORE_VALUE_TOO_LARGE')
      expect(await store.entries()).toEqual(before)
      if (store instanceof MemoryBytesStore) {
        expect(await store.latestChangeSeq()).toBe(seq)
        expect((await store.readChangesSince(seq!)).changes).toEqual([])
      } else expect(store.usageBytes()).toBe(2)
      expect(await store.compareAndSwap('head', Uint8Array.of(1), Uint8Array.of(3, 4))).toBe(true)
      if (store instanceof NativeBytesStore) expect(store.usageBytes()).toBe(3)
    }, 4)
  })
})

it('publishes one memory changelog entry for a successful swap and none for a mismatch', async () => {
  const store = new MemoryBytesStore()
  expect(await store.compareAndSwap('index', null, Uint8Array.of(1))).toBe(true)
  expect(await store.compareAndSwap('index', null, Uint8Array.of(2))).toBe(false)
  expect(await store.readChangesSince(0)).toEqual({ latestSeq: 1, changes: [{ seq: 1, key: 'index', deleted: false }] })
  expect(await store.compareAndSwap('index', Uint8Array.of(1), Uint8Array.of(3))).toBe(true)
  expect(await store.readChangesSince(1)).toEqual({ latestSeq: 2, changes: [{ seq: 2, key: 'index', deleted: false }] })
})

it('persists only the winning native swap and its quota accounting across reopen', async () => {
  const directory = ownedTempDir('chronolog-store-cas-'), path = join(directory, 'records.sqlite')
  let store = await NativeBytesStore.open(path, { quotaBytes: 4 })
  try {
    expect(await store.compareAndSwap('index', null, Uint8Array.of(1, 2), { durability: 'strict' })).toBe(true)
    expect(await store.compareAndSwap('index', Uint8Array.of(1, 2), Uint8Array.of(3, 4, 5), { durability: 'relaxed' })).toBe(true)
    expect(await store.compareAndSwap('index', Uint8Array.of(1, 2), Uint8Array.of(9))).toBe(false)
    await expect(store.compareAndSwap('other', null, Uint8Array.of(6, 7))).rejects.toThrow('BYTES_STORE_QUOTA_EXCEEDED')
    await store.close()
    store = await NativeBytesStore.open(path, { quotaBytes: 4 })
    expect(await store.entries()).toEqual([{ key: 'index', value: Uint8Array.of(3, 4, 5) }])
    expect(store.usageBytes()).toBe(3)
    expect(await store.compareAndSwap('other', null, Uint8Array.of(6))).toBe(true)
    expect(store.usageBytes()).toBe(4)
  } finally { await store.close(); await rm(directory, { recursive: true, force: true }) }
})
