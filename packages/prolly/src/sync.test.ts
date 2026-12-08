import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  buildProllyTree,
  createEmptyProllyTreeSync,
  getProllyEntrySync,
  getProllyRootInfoSync,
  mutateProllyTreeSync,
  rangeProllyEntriesSync,
} from './index.js'

describe('Milestone 1: Synchronous CAS Prolly tree parity with async Prolly tree', () => {
  it('produces bit-for-bit identical roots to async buildProllyTree across inserts, updates, deletes, and prefix scans', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    let root = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed', domain: 'vfs', partition: 'public' })
    expect(getProllyRootInfoSync(cas, root, { partition: 'public' }).count).toBe(0)

    const initialEntries: Array<[string, string]> = []
    for (let i = 0; i < 60; i++) {
      const k = `/dir/${String(i).padStart(3, '0')}.txt`
      const v = JSON.stringify({ ino: i + 1, size: i * 10 })
      initialEntries.push([k, v])
    }
    root = mutateProllyTreeSync(
      cas,
      root,
      initialEntries.map(([k, v]) => ({ type: 'set', key: utf8(k), value: utf8(v) })),
      { partition: 'public' },
    )
    expect(getProllyRootInfoSync(cas, root, { partition: 'public' }).count).toBe(60)
    expect(new TextDecoder().decode(getProllyEntrySync(cas, root, utf8('/dir/025.txt'), { partition: 'public' })!)).toBe(
      JSON.stringify({ ino: 26, size: 250 }),
    )

    // Delete 15 entries and update 5 entries synchronously
    const muts = []
    const remaining = new Map(initialEntries)
    for (let i = 0; i < 15; i++) {
      const k = `/dir/${String(i * 3).padStart(3, '0')}.txt`
      muts.push({ type: 'delete' as const, key: utf8(k) })
      remaining.delete(k)
    }
    for (let i = 1; i <= 5; i++) {
      const k = `/dir/${String(i).padStart(3, '0')}.txt`
      const v = JSON.stringify({ ino: i + 100, size: 999 })
      muts.push({ type: 'set' as const, key: utf8(k), value: utf8(v) })
      remaining.set(k, v)
    }
    root = mutateProllyTreeSync(cas, root, muts, { partition: 'public' })

    // Async rebuild from scratch MUST match bit-for-bit!
    const asyncRoot = await buildProllyTree(
      cas,
      [...remaining.entries()].map(([k, v]) => ({ key: utf8(k), value: utf8(v) })),
      { keyMode: 'order-keyed', domain: 'vfs', partition: 'public' },
    )
    expect(root).toBe(asyncRoot)

    // Range scan returns exact ordered slice
    const slice = rangeProllyEntriesSync(cas, root, {
      start: utf8('/dir/010.txt'),
      end: utf8('/dir/015.txt'),
      partition: 'public',
    })
    expect(slice.map(e => new TextDecoder().decode(e.key))).toEqual([
      '/dir/010.txt',
      '/dir/011.txt',
      '/dir/013.txt',
      '/dir/014.txt',
    ])
  })
})
