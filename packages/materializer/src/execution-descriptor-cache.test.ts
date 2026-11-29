import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, SharedValueMissingDependencyError } from '@chronolog/records'
import { commitExecutionPartition, readExecutionPartitionSync } from './execution-state.js'

describe('execution descriptor host cache', () => {
  it('reuses immutable decoded metadata while charging every read and checking scope and CAS residency', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheEntries: 2 })
    const state = await commitExecutionPartition(cas, {}, 'default', { coverage: { ['1'.repeat(64)]: true } })
    const root = state.default!
    const first: number[] = [], second: number[] = []
    resetPerfCounters()
    const descriptor = readExecutionPartitionSync(cas, root, 'private', { onRead: bytes => first.push(bytes) })
    expect(Object.isFrozen(descriptor)).toBe(true)
    expect(readExecutionPartitionSync(cas, root, 'private', { onRead: bytes => second.push(bytes) })).toBe(descriptor)
    expect(second).toEqual(first)
    expect(perfCounters()['cbor.decode'] ?? 0).toBe(0)
    expect(perfCounters()['cbor.encode'] ?? 0).toBe(0)
    expect(() => readExecutionPartitionSync(cas, root, 'public')).toThrow(SharedValueMissingDependencyError)
    const stopped = new Error('fuel exhausted')
    expect(() => readExecutionPartitionSync(cas, root, 'private', { onRead: () => { throw stopped } })).toThrow(stopped)
    await cas.put(utf8('descriptor cache eviction one'), [], 'private')
    await cas.put(utf8('descriptor cache eviction two'), [], 'private')
    expect(() => readExecutionPartitionSync(cas, root, 'private')).toThrow(SharedValueMissingDependencyError)
    expect(await cas.ensureLoaded(root.slice(11), 'private')).toBe(true)
    expect(readExecutionPartitionSync(cas, root, 'private')).toEqual(descriptor)
    // Cached decoding never exempts the current CAS node's explicit links from validation.
    const getSync = cas.getSync.bind(cas)
    cas.getSync = (hash, partition) => {
      const raw = getSync(hash, partition)
      return raw === null ? null : { ...raw, links: [] }
    }
    expect(() => readExecutionPartitionSync(cas, root, 'private')).toThrow('EXECUTION_STATE_INVALID')
  })
})
