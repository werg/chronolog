import { describe, expect, it } from 'vitest'
import { BYTES_STORE_BATCH_LIMIT, MemoryBytesStore, readBytesMany, writeBytesMany } from './bytes-store.js'
import { NativeBytesStore } from './native.js'

type Store = MemoryBytesStore | NativeBytesStore
async function using(kind: 'memory' | 'native', run: (store: Store) => Promise<void>, quotaBytes = 256): Promise<void> {
  const options = { quotaBytes, maxValueBytes: quotaBytes }
  const store = kind === 'memory' ? new MemoryBytesStore(options) : await NativeBytesStore.open(':memory:', options)
  try { await run(store) } finally { if (store instanceof NativeBytesStore) await store.close() }
}

describe.each(['memory', 'native'] as const)('%s conditional batches', kind => {
  it('publishes puts, deletion and guard together and changes nothing after a mismatch', async () => {
    await using(kind, async store => {
      await store.put('old', Uint8Array.of(4))
      expect(await store.conditionalBatch({ key: 'revision', expected: null }, [
        { key: 'revision', value: Uint8Array.of(1) }, { key: 'old', value: null }, { key: 'new', value: Uint8Array.of(2, 3) },
      ], { durability: 'strict' })).toBe(true)
      const before = await store.entries()
      expect(before).toEqual([{ key: 'new', value: Uint8Array.of(2, 3) }, { key: 'revision', value: Uint8Array.of(1) }])
      expect(await store.conditionalBatch({ key: 'revision', expected: null }, [
        { key: 'revision', value: Uint8Array.of(2) }, { key: 'new', value: null }, { key: 'wrong', value: Uint8Array.of(9) },
      ])).toBe(false)
      expect(await store.entries()).toEqual(before)
      if (!(store instanceof MemoryBytesStore)) expect(store.usageBytes()).toBe(3)
      expect(await store.conditionalBatch({ key: 'revision', expected: Uint8Array.of(1) }, [])).toBe(true)
      expect(await store.entries()).toEqual(before)
    })
  })

  it('permits one concurrent publisher and captures keys and buffers before enqueue', async () => {
    await using(kind, async store => {
      const winners = await Promise.all(Array.from({ length: 16 }, (_, index) => store.conditionalBatch(
        { key: 'revision', expected: null }, [
          { key: 'revision', value: Uint8Array.of(index) }, { key: 'winner/' + index, value: Uint8Array.of(index) },
        ],
      )))
      expect(winners.filter(Boolean)).toHaveLength(1)
      expect((await store.keys()).filter(key => key.startsWith('winner/'))).toEqual(['winner/' + winners.indexOf(true)])
      const expected = Buffer.from([7]), next = Buffer.from([8]), item = { key: 'captured', value: next }
      const check = { key: 'revision', expected }
      const writing = store.put('revision', expected)
      const committing = store.conditionalBatch(check, [item])
      check.key = 'wrong'; item.key = 'wrong'
      await writing
      expect(await committing).toBe(true)
      expect(await store.get('captured')).toEqual(Uint8Array.of(8))
      expect(await store.get('wrong')).toBeNull()
    })
  })

  it('validates bounded unique mutations and rolls back every mutation on quota failure', async () => {
    await using(kind, async store => {
      await store.put('revision', Uint8Array.of(1)); await store.put('old', Uint8Array.of(2, 3))
      const before = await store.entries()
      await expect(store.conditionalBatch({ key: 'revision', expected: Uint8Array.of(1) }, [
        { key: 'old', value: null }, { key: 'new', value: new Uint8Array(4) },
      ])).rejects.toThrow('BYTES_STORE_QUOTA_EXCEEDED')
      expect(await store.entries()).toEqual(before)
      await expect(store.conditionalBatch({ key: 'revision', expected: Uint8Array.of(1) }, [
        { key: 'old', value: null }, { key: 'old', value: Uint8Array.of(3) },
      ])).rejects.toThrow('BYTES_STORE_DUPLICATE_KEY')
      await expect(store.conditionalBatch({ key: 'revision', expected: Uint8Array.of(1) },
        Array.from({ length: store.conditionalBatchLimit + 1 }, (_, index) => ({ key: String(index), value: null })),
      )).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
      expect(await store.entries()).toEqual(before)
      expect(await store.conditionalBatch({ key: 'revision', expected: Uint8Array.of(1) }, [
        { key: 'old', value: null }, { key: 'new', value: Uint8Array.of(4, 5, 6) },
      ])).toBe(true)
      if (store instanceof NativeBytesStore) expect(store.usageBytes()).toBe(4)
    }, 4)
  })

  it('without a condition applies any number of mutations, all or none', async () => {
    await using(kind, async store => {
      await store.put('old', Uint8Array.of(9))
      const rows = Array.from({ length: 200 }, (_, i) => ({ key: 'row/' + String(i).padStart(3, '0'), value: Uint8Array.of(i) }))
      await expect(store.conditionalBatch(null, [...rows, { key: 'big', value: new Uint8Array(100) }])).rejects.toThrow('BYTES_STORE_QUOTA_EXCEEDED')
      expect(await store.keys()).toEqual(['old'])
      expect(await store.conditionalBatch(null, [{ key: 'old', value: null }, ...rows])).toBe(true)
      expect(await store.entries()).toEqual(rows)
    })
  })
})

it('seeks to a bounded tail, preserving snapshot order through splits, batches and deletes', async () => {
  const store = new MemoryBytesStore()
  const key = (n: number) => 'row/' + String(n).padStart(6, '0')
  const rows = Array.from({ length: 4096 }, (_, i) => ({ key: key(i), value: Uint8Array.of(i) }))
  await store.putMany(rows.filter((_, i) => i % 2 === 0))
  expect(await store.keys('missing')).toEqual([])
  await store.putMany(rows.filter((_, i) => i % 2 !== 0).reverse())
  const scan = store.iteratePrefix('row/', { after: key(3999), before: key(4010), limit: 3 })[Symbol.asyncIterator]()
  expect((await scan.next()).value).toEqual(rows[4000])
  expect(await store.conditionalBatch({ key: key(4001), expected: null }, [{ key: key(4001), value: null }])).toBe(false)
  expect(await store.conditionalBatch({ key: key(4001), expected: rows[4001]!.value }, [{ key: key(4001), value: null }])).toBe(true)
  await store.put(key(4002), Uint8Array.of(0))
  expect((await scan.next()).value).toEqual(rows[4001])
  expect((await scan.next()).value).toEqual(rows[4002])
  expect((await scan.next()).done).toBe(true)
  await store.deleteMany(rows.slice(0, 4000).map(r => r.key))
  expect(await store.keys('row/')).toEqual(rows.slice(4000).filter(r => r.key !== key(4001)).map(r => r.key))
  const bounded = []
  for await (const row of store.iteratePrefix('row/', { before: key(4003) })) bounded.push(row.key)
  expect(bounded).toEqual([key(4000), key(4002)])
})

it('reads more keys than a store takes in one batch, in their order', async () => {
  const store = await NativeBytesStore.open(':memory:'), keys = Array.from({ length: 2 * BYTES_STORE_BATCH_LIMIT + 5 }, (_, i) => `k${i}`)
  try {
    for (const [i, key] of keys.entries()) if (i % 3 !== 0) await store.put(key, Uint8Array.of(i % 251))
    await expect(store.getMany(keys)).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
    expect(await readBytesMany(store, keys)).toEqual(keys.map((_, i) => i % 3 === 0 ? null : Uint8Array.of(i % 251)))
  } finally { await store.close() }
})

it('answers whoever iterates a prefix in the middle of it', async () => {
  const store = await NativeBytesStore.open(':memory:')
  try {
    for (const key of ['k/1', 'k/2', 'k/3']) await store.put(key, Uint8Array.of(1))
    for await (const { key } of store.iteratePrefix('k/')) await store.put(`seen/${key}`, (await store.get(key))!)
    expect(await store.keys('seen/')).toEqual(['seen/k/1', 'seen/k/2', 'seen/k/3'])
  } finally { await store.close() }
})

it('chunks writeBytesMany past BYTES_STORE_BATCH_LIMIT and scans bounded prefixes cleanly on NativeBytesStore', async () => {
  const store = await NativeBytesStore.open(':memory:', { quotaBytes: 1024 * 1024 })
  try {
    const rows = Array.from({ length: BYTES_STORE_BATCH_LIMIT + 75 }, (_, i) => ({
      key: `batch/${String(i).padStart(4, '0')}`,
      value: Uint8Array.of(i % 251),
    }))
    await writeBytesMany(store, rows)
    expect(await store.keys('batch/')).toEqual(rows.map(r => r.key))
    // Prefix bounds stop before unrelated trailing keys
    await store.put('z/after', Uint8Array.of(99))
    const seen: string[] = []
    for await (const entry of store.iteratePrefix('batch/')) seen.push(entry.key)
    expect(seen).toEqual(rows.map(r => r.key))
    expect(await store.get('z/after')).toEqual(Uint8Array.of(99))
  } finally {
    await store.close()
  }
})
