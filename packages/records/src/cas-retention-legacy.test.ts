import { describe, expect, it } from 'vitest'
import { MemoryBytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from './bytes-store.js'
import { ContentAddressedStore, encodeCasNode, hashCasNode } from './cas.js'
import { CasRetention } from './cas-retention.js'

const payload = new TextEncoder().encode('authenticated frozen per-log evidence')
const scope = 'a'.repeat(64)
function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>(yes => { resolve = yes })
  return { promise, resolve }
}
async function legacyNode(store: MemoryBytesStore, value: string, partition: 'public' | 'private' = 'private') {
  const bytes = encodeCasNode(new TextEncoder().encode(value)), hash = hashCasNode(bytes)
  const key = `cas/${partition === 'public' ? 'pub' : 'priv'}/${hash}`
  await store.put(key, bytes)
  return { hash, key, bytes, partition }
}

describe('trusted legacy CAS maintenance bootstrap', () => {
  it('fences new writers and collection, retains every old body, and grants no private access', async () => {
    const store = new MemoryBytesStore(), first = await legacyNode(store, 'old private code'), second = await legacyNode(store, 'old encrypted attachment', 'public')
    const entered = deferred(), release = deferred(), retention = new CasRetention(store)
    const opening = retention.bootstrapLegacy({ prepare: async nodes => {
      expect(nodes).toEqual([first, second].map(({ hash, partition }) => ({ hash, partition })).sort((a, b) => a.partition.localeCompare(b.partition)))
      entered.resolve(); await release.promise
      return payload
    } })
    await entered.promise
    const contender = new ContentAddressedStore({ store, scope })
    await expect(contender.put(Uint8Array.of(7), [], 'private')).rejects.toThrow('CAS_RETENTION_LEGACY_IN_PROGRESS')
    await expect(contender.collectGarbage([])).rejects.toThrow('CAS_RETENTION_LEGACY_IN_PROGRESS')
    await expect(new CasRetention(store).snapshot()).rejects.toThrow('CAS_RETENTION_LEGACY_IN_PROGRESS')
    expect(await store.get(first.key)).toEqual(first.bytes)
    expect(await store.get(second.key)).toEqual(second.bytes)
    release.resolve()
    expect(await opening).toEqual(payload)
    expect((await retention.snapshot()).roots).toEqual([first.hash, second.hash].sort())
    expect(await contender.get(first.hash, 'private')).toBeNull()
    const host = new ContentAddressedStore({ store })
    expect((await host.get(first.hash, 'private'))?.bytes).toEqual(new TextEncoder().encode('old private code'))
    expect((await host.collectGarbage([])).deleted).toBe(0)
    expect(await store.get(first.key)).toEqual(first.bytes)
    expect(await store.get(second.key)).toEqual(second.bytes)
  })

  it('selects one frozen candidate across independent initializers and never expands it from later writes', async () => {
    const store = new MemoryBytesStore(), old = await legacyNode(store, 'old body')
    const entered = deferred(), release = deferred()
    const slow = new CasRetention(store).bootstrapLegacy({ prepare: async () => { entered.resolve(); await release.promise; return Uint8Array.of(1) } })
    await entered.promise
    const selected = await new CasRetention(store).bootstrapLegacy({ prepare: () => Uint8Array.of(2) })
    expect(selected).toEqual(Uint8Array.of(2))
    const current = new ContentAddressedStore({ store, scope })
    const later = await current.put(Uint8Array.of(3), [], 'private')
    release.resolve()
    expect(await slow).toEqual(selected)
    let prepared = false
    expect(await new CasRetention(store).bootstrapLegacy({ prepare: () => { prepared = true; return Uint8Array.of(9) } })).toEqual(selected)
    expect(prepared).toBe(false)
    expect(await new ContentAddressedStore({ store, scope }).get(old.hash, 'private')).toBeNull()
    expect((await new CasRetention(store).snapshot()).roots).not.toContain(later)
  })

  it('resumes more than 65,536 roots across bounded batches after a committed owner batch loses its acknowledgement', async () => {
    class InterruptedStore extends MemoryBytesStore {
      fail = true
      batches = 0
      override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        expect(changes.length).toBeLessThanOrEqual(128)
        const ownerBatch = changes.some(change => change.key.includes('/owners/'))
        const committed = await super.conditionalBatch(condition, changes, options)
        if (committed && ownerBatch) {
          this.batches++
          if (this.fail) { this.fail = false; throw new Error('LOST_UPGRADE_REPLY') }
        }
        return committed
      }
    }
    const store = new InterruptedStore()
    const roots = Array.from({ length: 65_537 }, (_, index) => index.toString(16).padStart(64, '0'))
    await store.putMany(roots.map(hash => ({ key: `cas/priv/${hash}`, value: Uint8Array.of(1) })))
    let prepares = 0
    await expect(new CasRetention(store).bootstrapLegacy({ prepare: () => { prepares++; return payload } })).rejects.toThrow('LOST_UPGRADE_REPLY')
    await expect(new CasRetention(store).snapshot()).rejects.toThrow('CAS_RETENTION_LEGACY_IN_PROGRESS')
    expect(await new CasRetention(store).bootstrapLegacy({ prepare: () => { throw new Error('MUST_NOT_REPREPARE_SELECTED_EVIDENCE') } })).toEqual(payload)
    const complete = await new CasRetention(store).snapshot()
    expect(complete.revision).toEqual({ revision: 1n, sweep: 0n })
    expect(complete.roots).toEqual(roots)
    expect(complete.owners.length).toBeGreaterThan(128)
    expect(store.batches).toBe(2)
    expect(prepares).toBe(1)
    expect(await store.keys('cas/')).toHaveLength(roots.length)
  }, 30_000)

  it('recovers the selected payload after the final publication commits but its acknowledgement is lost', async () => {
    class FinalReplyStore extends MemoryBytesStore {
      fail = true
      override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        const committed = await super.conditionalBatch(condition, changes, options)
        if (committed && this.fail && changes.some(change => change.key.endsWith('/legacy/completed'))) {
          this.fail = false; throw new Error('LOST_FINAL_REPLY')
        }
        return committed
      }
    }
    const store = new FinalReplyStore(), old = await legacyNode(store, 'keep')
    await expect(new CasRetention(store).bootstrapLegacy({ prepare: () => payload })).rejects.toThrow('LOST_FINAL_REPLY')
    const result = await new CasRetention(store).bootstrapLegacy({ prepare: () => { throw new Error('MUST_NOT_REPREPARE') } })
    expect(result).toEqual(payload)
    result![0] = 0
    expect(await new CasRetention(store).bootstrapLegacy({ prepare: () => new Uint8Array() })).toEqual(payload)
    expect((await new CasRetention(store).snapshot()).roots).toEqual([old.hash])
  })

  it('refuses to publish a ready catalogue when an interrupted bootstrap has lost a staged owner', async () => {
    class InterruptedStore extends MemoryBytesStore {
      override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        const committed = await super.conditionalBatch(condition, changes, options)
        if (committed && changes.some(change => change.key.includes('/owners/'))) throw new Error('INTERRUPTED')
        return committed
      }
    }
    const store = new InterruptedStore(), old = await legacyNode(store, 'preserve despite metadata damage')
    await expect(new CasRetention(store).bootstrapLegacy({ prepare: () => payload })).rejects.toThrow('INTERRUPTED')
    const owner = (await store.keys()).find(key => key.includes('/owners/'))!
    await store.delete(owner)
    await expect(new CasRetention(store).bootstrapLegacy({ prepare: () => payload })).rejects.toThrow('CAS_RETENTION_LEGACY_CORRUPT')
    await expect(new CasRetention(store).snapshot()).rejects.toThrow('CAS_RETENTION_LEGACY_IN_PROGRESS')
    expect(await store.get(old.key)).toEqual(old.bytes)
  })

  it('keeps failed preparation resumable without touching original bytes or permitting ordinary CAS use', async () => {
    const store = new MemoryBytesStore(), old = await legacyNode(store, 'recoverable old code')
    await expect(new CasRetention(store).bootstrapLegacy({ prepare: () => { throw new Error('AUTHENTICATED_CACHE_INVALID') } })).rejects.toThrow('AUTHENTICATED_CACHE_INVALID')
    await expect(new ContentAddressedStore({ store, scope }).beginPublication()).rejects.toThrow('CAS_RETENTION_LEGACY_IN_PROGRESS')
    expect(await store.get(old.key)).toEqual(old.bytes)
    expect(await new CasRetention(store).bootstrapLegacy({ prepare: () => payload })).toEqual(payload)
    expect(await store.get(old.key)).toEqual(old.bytes)
  })

  it('checks caller exclusion before mutating a legacy store, but skips the assertion for fresh and ordinary stores', async () => {
    const fail = () => { throw new Error('EXCLUSIVE_OLD_WRITERS_REQUIRED') }
    const fresh = new MemoryBytesStore()
    expect(await new CasRetention(fresh).bootstrapLegacy({ beforePrepare: fail, prepare: fail })).toBeNull()
    await new ContentAddressedStore({ store: fresh }).put(Uint8Array.of(8), [], 'public')
    expect(await new CasRetention(fresh).bootstrapLegacy({ beforePrepare: fail, prepare: fail })).toBeNull()
    const old = new MemoryBytesStore()
    await legacyNode(old, 'unchanged')
    const before = await old.entries()
    await expect(new CasRetention(old).bootstrapLegacy({ beforePrepare: fail, prepare: () => payload })).rejects.toThrow('EXCLUSIVE_OLD_WRITERS_REQUIRED')
    expect(await old.entries()).toEqual(before)
  })

  it('verifies selected payload chunks on cold reopen and does not enumerate an initialized store', async () => {
    class CountingStore extends MemoryBytesStore {
      listings = 0
      override async keys(prefix?: string): Promise<readonly string[]> { this.listings++; return super.keys(prefix) }
      override async *iteratePrefix(prefix: string) { this.listings++; yield* super.iteratePrefix(prefix) }
    }
    const store = new CountingStore()
    await legacyNode(store, 'body')
    const large = new Uint8Array(150_000).fill(17)
    await new CasRetention(store).bootstrapLegacy({ prepare: () => large })
    store.listings = 0
    expect(await new CasRetention(store).bootstrapLegacy({ prepare: () => { throw new Error('MUST_NOT_REPREPARE') } })).toEqual(large)
    expect(store.listings).toBe(0)
    const blob = (await store.entries()).find(entry => entry.key.includes('/legacy/blobs/') && entry.value.length === 65_536)!
    const corrupt = blob.value.slice(); corrupt[0] = 18
    await store.put(blob.key, corrupt)
    await expect(new CasRetention(store).bootstrapLegacy({ prepare: () => large })).rejects.toThrow('CAS_RETENTION_LEGACY_CORRUPT')
  })

  it('detects an excluded writer changing the captured physical inventory and preserves both old and unexpected bytes', async () => {
    const store = new MemoryBytesStore(), old = await legacyNode(store, 'old')
    let unexpected: Awaited<ReturnType<typeof legacyNode>> | undefined
    await expect(new CasRetention(store).bootstrapLegacy({ prepare: async () => {
      unexpected = await legacyNode(store, 'violating old writer')
      return payload
    } })).rejects.toThrow('CAS_RETENTION_LEGACY_CHANGED')
    expect(await store.get(old.key)).toEqual(old.bytes)
    expect(await store.get(unexpected!.key)).toEqual(unexpected!.bytes)
    await expect(new CasRetention(store).snapshot()).rejects.toThrow('CAS_RETENTION_LEGACY_IN_PROGRESS')
  })
})
