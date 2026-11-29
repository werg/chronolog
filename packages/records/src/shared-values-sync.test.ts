import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, hexToBytes, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore } from './cas.js'
import {
  lookupSharedMapSync,
  lookupSharedPath,
  lookupSharedPathSync,
  putSharedMap,
  putSharedValue,
  readSharedValue,
  readSharedValueSync,
  readSharedMapEntries,
  sharedRef,
  sharedMapSize,
  sharedMapSizeSync,
  SharedValueMissingDependencyError,
  type SharedJsonValue,
} from './shared-values.js'

describe('synchronous shared-value reads', () => {
  it('reuses prepared work for a bounded shared history across independently populated replicas', async () => {
    const input = Object.fromEntries(Array.from({ length: 1200 }, (_, n) => [`receipt-${n}`, `${n}:${'x'.repeat(1024)}`]))
    const original = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const root = await putSharedMap(original, input, 'public')
    const replica = new ContentAddressedStore({ store: new MemoryBytesStore() })
    resetPerfCounters()
    expect(await putSharedMap(replica, input, 'public')).toBe(root)
    expect(perfCounters()['cbor.encode'] ?? 0).toBe(0)
    expect(perfCounters().sha256Sync ?? 0).toBe(0)
    expect(readSharedValueSync(replica, root, 'public')).toEqual(input)
    expect(perfCounters()['cbor.decode'] ?? 0).toBe(0)
  })

  it('reads locally constructed canonical metadata without decoding it again, with identical cold-reader values and charges', async () => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const input = { ['topic-🌳']: 'text-🦑', rows: [null, true, -0, 'a'.repeat(65_535) + '🌳'] }
    const root = await putSharedValue(writer, input, 'private')
    await expect(putSharedValue(writer, '\uD800', 'private')).rejects.toThrow('unpaired UTF-16 surrogate')
    input.rows[1] = false
    const warmCharges: number[] = [], coldCharges: number[] = []
    resetPerfCounters()
    const actual = readSharedValueSync<Record<string, SharedJsonValue>>(writer, root, 'private', { onRead: bytes => warmCharges.push(bytes) })
    expect(actual).toEqual({ ['topic-🌳']: 'text-🦑', rows: [null, true, 0, 'a'.repeat(65_535) + '🌳'] })
    expect(perfCounters()['cbor.decode'] ?? 0).toBe(0)
    const reader = new ContentAddressedStore({ store })
    expect(await readSharedValue(reader, root, 'private', { onRead: bytes => coldCharges.push(bytes) })).toEqual(actual)
    expect(coldCharges).toEqual(warmCharges)
    expect(perfCounters()['cbor.decode']).toBeGreaterThan(0)
    Object.assign(actual.rows as object, { 1: false })
    expect(readSharedValueSync(writer, root, 'private')).not.toEqual(actual)
    expect(() => readSharedValueSync(writer, root, 'public')).toThrow(SharedValueMissingDependencyError)
  })

  it('reads a committed map size from the root alone without hydrating its entry graph', async () => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const root = await putSharedMap(writer, { first: { data: 'one' }, second: { data: 'two' } }, 'public')
    const reader = new ContentAddressedStore({ store })
    expect(() => sharedMapSizeSync(reader, root, 'public')).toThrow(SharedValueMissingDependencyError)
    const reads: number[] = []
    expect(await sharedMapSize(reader, root, 'public', { onRead: size => reads.push(size) })).toBe(2)
    expect(reads).toHaveLength(1)
    expect(sharedMapSizeSync(reader, root, 'public')).toBe(2)
    expect(() => lookupSharedMapSync(reader, root, 'first', 'public')).toThrow(SharedValueMissingDependencyError)
    const scalar = await putSharedValue(reader, 'not a map', 'public')
    await expect(sharedMapSize(reader, scalar, 'public')).rejects.toThrow('SHARED_VALUE_MAP_REQUIRED')
  })

  it('uses the same canonical traversal and metering as async reads, including shared subtrees', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const value = { rows: [null, true, -0, 'a'.repeat(65_535) + '🌳'], title: 'shared' }
    const child = await putSharedValue(cas, value, 'public')
    const root = await putSharedValue(cas, [sharedRef(child), sharedRef(child)], 'public')
    const syncBytes: number[] = [], asyncBytes: number[] = []
    expect(readSharedValueSync(cas, root, 'public', { onRead: bytes => syncBytes.push(bytes) }))
      .toEqual(await readSharedValue(cas, root, 'public', { onRead: bytes => asyncBytes.push(bytes) }))
    expect(syncBytes).toEqual(asyncBytes)
    expect(syncBytes.length).toBeGreaterThan(10)
    const selected = lookupSharedPathSync(cas, root, [1, 'rows', 3], 'public')!
    expect(selected).toEqual(await lookupSharedPath(cas, root, [1, 'rows', 3], 'public'))
    expect(readSharedValueSync(cas, selected.ref, 'public')).toBe(value.rows[3])
    expect(lookupSharedPathSync(cas, root, [2], 'public')).toBeUndefined()
    expect(lookupSharedPathSync(cas, root, ['1'], 'public')).toBeUndefined()
  })

  it('enumerates map keys and value references without hydrating unavailable values', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const root = await putSharedMap(cas, { zeta: { data: 'later' }, alpha: { data: 'earlier' } }, 'public')
    const before = await readSharedMapEntries(cas, root, 'public')
    expect(before.map(([key]) => key)).toEqual(['alpha', 'zeta'])
    await cas.deleteNodes(before.map(([, ref]) => ref.ref.slice(11)), 'public')
    expect(await readSharedMapEntries(cas, root, 'public')).toEqual(before)
    await expect(readSharedValue(cas, root, 'public')).rejects.toThrow(SharedValueMissingDependencyError)
    await expect(readSharedMapEntries(cas, root, 'public', { maxEntries: 1 })).rejects.toThrow('SHARED_VALUE_ENTRIES_EXCEEDED')
  })

  it('hydrates only a selected map path and value, leaving unrelated sibling graphs cold', async () => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const root = await putSharedMap(writer, Object.fromEntries(Array.from({ length: 512 }, (_, n) => [`item-${n}`, { value: n }])), 'public')
    const reader = new ContentAddressedStore({ store })
    const loaded = new Set<string>()
    let value: unknown
    for (;;) {
      try {
        const ref = lookupSharedMapSync(reader, root, 'item-251', 'public')!
        value = readSharedValueSync(reader, ref.ref, 'public')
        break
      } catch (error) {
        if (!(error instanceof SharedValueMissingDependencyError)) throw error
        expect(loaded.has(error.hash)).toBe(false)
        loaded.add(error.hash)
        expect(await reader.ensureLoaded(error.hash, error.partition)).toBe(true)
      }
    }
    expect(value).toEqual({ value: 251 })
    expect(loaded.size).toBeLessThan(30)
    expect(() => readSharedValueSync(reader, root, 'public')).toThrow(SharedValueMissingDependencyError)
  })

  it('preserves partition isolation and never treats an unavailable dependency as an absent entry', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const secret = await putSharedMap(cas, { receipt: 'accepted' }, 'private')
    expect(() => lookupSharedMapSync(cas, secret, 'receipt', 'public'))
      .toThrow(SharedValueMissingDependencyError)
    expect(lookupSharedMapSync(cas, secret, 'missing', 'private')).toBeUndefined()
    const selected = lookupSharedMapSync(cas, secret, 'receipt', 'private')!
    expect(readSharedValueSync(cas, selected.ref, 'private')).toBe('accepted')
    // Host-side decoded nodes must not bypass a later read's partition or work limits.
    expect(() => lookupSharedMapSync(cas, secret, 'receipt', 'public'))
      .toThrow(SharedValueMissingDependencyError)
    expect(() => readSharedValueSync(cas, secret, 'private', { maxNodes: 1 }))
      .toThrow('SHARED_VALUE_NODES_EXCEEDED')
  })

  it('rechecks CAS availability after warming decoded nodes and meters every repeated traversal', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheEntries: 2 })
    const ref = await putSharedValue(cas, 'retained decoded value', 'public')
    const first: number[] = [], second: number[] = []
    expect(readSharedValueSync(cas, ref, 'public', { onRead: bytes => first.push(bytes) })).toBe('retained decoded value')
    expect(readSharedValueSync(cas, ref, 'public', { onRead: bytes => second.push(bytes) })).toBe('retained decoded value')
    expect(second).toEqual(first)
    await putSharedValue(cas, 'eviction one', 'public')
    await putSharedValue(cas, 'eviction two', 'public')
    expect(() => readSharedValueSync(cas, ref, 'public')).toThrow(SharedValueMissingDependencyError)
    expect(await readSharedValue(cas, ref, 'public')).toBe('retained decoded value')
  })

  it('enforces canonical links, limits and caller aborts identically in synchronous reads', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const child = await putSharedValue(cas, { a: [1, 2] }, 'public')
    const invalid = await cas.put(encodeCanonicalCbor(['chronolog-shared/v1', 'object', 1n, hexToBytes(child.slice(11))]), [], 'public')
    expect(() => readSharedValueSync(cas, invalid, 'public')).toThrow('SHARED_VALUE_LINKS_INVALID')
    expect(() => readSharedValueSync(cas, child, 'public', { maxNodes: 2 })).toThrow('SHARED_VALUE_NODES_EXCEEDED')
    expect(() => readSharedValueSync(cas, child, 'public', { maxEntries: 1 })).toThrow('SHARED_VALUE_ENTRIES_EXCEEDED')
    const abort = new Error('budget exhausted')
    expect(() => readSharedValueSync(cas, child, 'public', { onRead: () => { throw abort } })).toThrow(abort)
  })
})
