import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from './bytes-store.js'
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
      const seq = store instanceof MemoryBytesStore ? await store.latestChangeSeq() : null
      expect(await store.conditionalBatch({ key: 'revision', expected: null }, [
        { key: 'revision', value: Uint8Array.of(2) }, { key: 'new', value: null }, { key: 'wrong', value: Uint8Array.of(9) },
      ])).toBe(false)
      expect(await store.entries()).toEqual(before)
      if (store instanceof MemoryBytesStore) expect(await store.latestChangeSeq()).toBe(seq)
      else expect(store.usageBytes()).toBe(3)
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
      check.key = 'wrong'; expected.fill(9); item.key = 'wrong'; next.fill(9)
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
        Array.from({ length: 129 }, (_, index) => ({ key: String(index), value: null })),
      )).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
      expect(await store.entries()).toEqual(before)
      expect(await store.conditionalBatch({ key: 'revision', expected: Uint8Array.of(1) }, [
        { key: 'old', value: null }, { key: 'new', value: Uint8Array.of(4, 5, 6) },
      ])).toBe(true)
      if (store instanceof NativeBytesStore) expect(store.usageBytes()).toBe(4)
    }, 4)
  })
})
