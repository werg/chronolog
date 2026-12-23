import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from './bytes-store.js'
import { ContentAddressedStore, encodeCasNode, hashCasNode, prepareCasNode } from './cas.js'
import { CasRetention } from './cas-retention.js'

function collector(store: MemoryBytesStore): ContentAddressedStore {
  const cas = new ContentAddressedStore({ store })
  cas.markPartial()
  return cas
}

describe('CAS retention across shared store owners', () => {
  it('marks roots from every log and their descendants before sweeping a partial index', async () => {
    const store = new MemoryBytesStore(), a = new ContentAddressedStore({ store }), b = new ContentAddressedStore({ store })
    const first = await a.beginPublication(), second = await b.beginPublication()
    const leaf = await first.cas.put(utf8('first log leaf'), [], 'private')
    const rootA = await first.cas.put(utf8('first log root'), [leaf], 'private')
    const rootB = await second.cas.put(utf8('second log root'), [], 'public')
    expect(await first.finish({ owners: [{ owner: 'log:a', roots: [rootA] }] })).toBe(true)
    expect(await second.finish({ owners: [{ owner: 'log:b', roots: [rootB] }] })).toBe(true)
    const dead = await a.put(utf8('unreferenced transient value'))
    const gc = collector(store)
    expect((await gc.collectGarbage([])).deleted).toBe(1)
    const reopened = new ContentAddressedStore({ store })
    expect((await reopened.get(rootA, 'private'))?.links).toEqual([leaf])
    expect((await reopened.get(leaf, 'private'))?.bytes).toEqual(utf8('first log leaf'))
    expect((await reopened.get(rootB, 'public'))?.bytes).toEqual(utf8('second log root'))
    expect(await store.get(`cas/priv/${dead}`)).toBeNull()
  })

  it('re-marks when another owner publishes a root immediately before conditional deletion', async () => {
    class PausingStore extends MemoryBytesStore {
      beforeSweep: (() => Promise<void>) | undefined
      override async conditionalBatch(check: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        if (changes.some(change => change.key.startsWith('cas/') && change.value === null) && this.beforeSweep !== undefined) {
          const action = this.beforeSweep
          this.beforeSweep = undefined
          await action()
        }
        return super.conditionalBatch(check, changes, options)
      }
    }
    const store = new PausingStore(), writer = new ContentAddressedStore({ store })
    const newlyReferenced = await writer.put(utf8('another log publishes before sweep'))
    let intervened = false
    store.beforeSweep = async () => {
      intervened = true
      await writer.retention.commit({ owners: [{ owner: 'log:concurrent', roots: [newlyReferenced] }] })
    }
    const result = await collector(store).collectGarbage([])
    expect(intervened).toBe(true)
    expect(result.deleted).toBe(0)
    expect((await new ContentAddressedStore({ store }).get(newlyReferenced))?.bytes).toEqual(utf8('another log publishes before sweep'))
  })

  it.each([false, true])('re-persists a prepared node after another instance sweeps cached presence (staged=%s)', async staged => {
    const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store })
    const prepared = prepareCasNode(utf8('known in RAM is not a persistence guarantee'))
    await writer.putPrepared(prepared, 'private')
    expect(writer.hasSync(prepared.hash, 'private')).toBe(true)
    const batch = staged ? writer.beginBatch() : undefined
    if (batch !== undefined) writer.putPreparedSync(prepared, 'private')
    expect((await collector(store).collectGarbage([])).deleted).toBe(1)
    expect(await store.get(`cas/priv/${prepared.hash}`)).toBeNull()
    if (batch === undefined) await writer.putPrepared(prepared, 'private')
    else await writer.flushBatch(batch)
    expect((await new ContentAddressedStore({ store }).get(prepared.hash, 'private'))?.bytes).toEqual(utf8('known in RAM is not a persistence guarantee'))
    expect(await store.get(`cas/pub/${prepared.hash}`)).toBeNull()
  })

  it('learns what another instance deleted also from putting a node it holds already', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), other = new ContentAddressedStore({ store })
    const [held, gone] = [await cas.put(utf8('held'), [], 'public'), await cas.put(utf8('gone'), [], 'public')]
    const before = cas.readCacheIdentity
    expect(await cas.put(utf8('held'), [], 'public')).toBe(held)
    expect(cas.readCacheIdentity).toBe(before)
    await other.deleteNodes([gone], 'public')
    await cas.put(utf8('held'), [], 'public')
    expect(cas.readCacheIdentity).not.toBe(before)
  })

  it('does not close a sibling replay when an old batch handle is rolled back or flushed again', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const rolledBack = cas.beginBatch(), live = cas.beginBatch()
    const shared = cas.putSync(utf8('read by both replays'))
    cas.rollbackBatch(rolledBack)
    cas.rollbackBatch(rolledBack)
    await cas.flushBatch(rolledBack)
    const later = cas.putSync(utf8('produced only after the first replay closed'))
    expect(await store.keys('cas/')).toEqual([])
    expect(cas.getSync(shared)?.bytes).toEqual(utf8('read by both replays'))
    expect(cas.getSync(later)?.bytes).toEqual(utf8('produced only after the first replay closed'))
    await cas.flushBatch(live)
    const reopened = new ContentAddressedStore({ store })
    expect((await reopened.get(shared))?.bytes).toEqual(utf8('read by both replays'))
    expect((await reopened.get(later))?.bytes).toEqual(utf8('produced only after the first replay closed'))
  })

  it('keeps an interrupted publication across a cold collector until explicit discard', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const publication = await cas.beginPublication()
    const held = await publication.cas.put(utf8('upload before its reference is committed'))
    const gc = collector(store)
    expect((await gc.collectGarbage([])).deleted).toBe(0)
    expect((await new ContentAddressedStore({ store }).get(held))?.bytes).toEqual(utf8('upload before its reference is committed'))
    await publication.abort()
    expect((await gc.collectGarbage([])).deleted).toBe(1)
    expect(await store.get(`cas/priv/${held}`)).toBeNull()
    await expect(publication.cas.put(utf8('late completion of discarded upload'))).rejects.toThrow('CAS_PUBLICATION_CLOSED')
  })

  it('closes a publication synchronously while its final reference transaction is pending', async () => {
    let entered!: () => void, resume!: () => void
    const started = new Promise<void>(resolve => { entered = resolve }), barrier = new Promise<void>(resolve => { resume = resolve })
    class FinishBarrierStore extends MemoryBytesStore {
      override async conditionalBatch(check: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        if (changes.some(change => change.key === 'reference')) { entered(); await barrier }
        return super.conditionalBatch(check, changes, options)
      }
    }
    const store = new FinishBarrierStore(), cas = new ContentAddressedStore({ store }), publication = await cas.beginPublication()
    const root = await publication.cas.put(utf8('complete before finish'))
    const finishing = publication.finish({ owners: [{ owner: 'log:complete', roots: [root] }], writes: [{ key: 'reference', value: Uint8Array.of(1) }] })
    await started
    await expect(publication.cas.put(utf8('late unowned write'))).rejects.toThrow('CAS_PUBLICATION_CLOSED')
    await expect(publication.finish()).rejects.toThrow('CAS_PUBLICATION_CLOSED')
    expect(() => publication.cas.beginBatch()).toThrow('CAS_PUBLICATION_CLOSED')
    resume()
    expect(await finishing).toBe(true)
    expect((await collector(store).collectGarbage([])).deleted).toBe(0)
    expect((await new ContentAddressedStore({ store }).get(root))?.bytes).toEqual(utf8('complete before finish'))
  })

  it('preserves committed references and prevents scope resurrection after a lost finish acknowledgement', async () => {
    class LostAcknowledgementStore extends MemoryBytesStore {
      failed = false
      override async conditionalBatch(check: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        const committed = await super.conditionalBatch(check, changes, options)
        if (committed && !this.failed && changes.some(change => change.key === 'reference')) {
          this.failed = true
          throw new Error('lost commit acknowledgement')
        }
        return committed
      }
    }
    const store = new LostAcknowledgementStore(), cas = new ContentAddressedStore({ store }), publication = await cas.beginPublication()
    const root = await publication.cas.put(utf8('reference committed despite missing reply'))
    await expect(publication.finish({ owners: [{ owner: 'log:committed', roots: [root] }], writes: [{ key: 'reference', value: Uint8Array.of(7) }] })).rejects.toThrow('lost commit acknowledgement')
    expect(await store.get('reference')).toEqual(Uint8Array.of(7))
    await expect(publication.cas.put(utf8('cannot reopen this scope'))).rejects.toThrow('CAS_PUBLICATION_CLOSED')
    await Promise.all([publication.abort(), publication.abort()])
    expect((await collector(store).collectGarbage([])).deleted).toBe(0)
    expect((await new ContentAddressedStore({ store }).get(root))?.bytes).toEqual(utf8('reference committed despite missing reply'))
    expect((await cas.retention.snapshot()).owners.map(owner => owner.owner)).toEqual(['log:committed'])
  })

  it('allows a guarded finish to retry after a definite revision conflict', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), publication = await cas.beginPublication()
    const root = await publication.cas.put(utf8('still held after rejected guard')), stale = await cas.retention.revision()
    await cas.retention.commit({ owners: [{ owner: 'other', roots: [] }] })
    expect(await publication.finish({ owners: [{ owner: 'log:retry', roots: [root] }] }, { revision: stale })).toBe(false)
    const later = await publication.cas.put(utf8('allowed after definite conflict'))
    expect(await publication.finish({ owners: [{ owner: 'log:retry', roots: [root, later] }] })).toBe(true)
    expect((await collector(store).collectGarbage([])).deleted).toBe(0)
    expect((await new ContentAddressedStore({ store }).get(later))?.bytes).toEqual(utf8('allowed after definite conflict'))
  })

  it('skips destructive collection when the store lacks atomic conditional batches', async () => {
    const store = new MemoryBytesStore(), raw = encodeCasNode(utf8('data on a minimal custom backend')), hash = hashCasNode(raw)
    await store.put(`cas/priv/${hash}`, raw)
    const cas = new ContentAddressedStore({ store: {
      get: key => store.get(key), put: (key, value) => store.put(key, value),
      keys: prefix => store.keys(prefix), deleteMany: keys => store.deleteMany(keys),
    } })
    cas.markPartial()
    expect(cas.retention.supported).toBe(false)
    expect((await cas.collectGarbage([])).deleted).toBe(0)
    expect(await store.get(`cas/priv/${hash}`)).toEqual(raw)
    const catalogue = new CasRetention(store)
    await expect(catalogue.snapshot()).rejects.toThrow('CAS_RETENTION_UNINITIALIZED')
  })

  // A store whose CAS write batches each wait for one more retention commit first: the commit
  // lands inside the write's window unless it is queued behind the write. Holds and releases
  // that keep arriving while a page writes (pins, publications, reader views) look like this.
  class InterveningStore extends MemoryBytesStore {
    intervene: (() => Promise<unknown>) | undefined
    readonly interventions: Promise<unknown>[] = []
    override async conditionalBatch(check: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
      if (this.intervene !== undefined && changes.some(change => change.key.startsWith('cas/') && change.value !== null)) {
        const intervention = this.intervene()
        this.interventions.push(intervention)
        // Waits for a commit that can run now; one queued behind this write cannot hold it up
        await Promise.race([intervention, new Promise(resolve => setTimeout(resolve, 0))])
      }
      return super.conditionalBatch(check, changes, options)
    }
  }
  const rootOf = (index: number): string => index.toString(16).padStart(64, '0')

  it('commits a CAS write while the same store takes a new hold inside every write window', async () => {
    const store = new InterveningStore(), cas = new ContentAddressedStore({ store })
    store.intervene = () => cas.pin(rootOf(store.interventions.length + 1))
    const bytes = utf8('written while holds keep landing')
    // A retry outside the catalogue's lanes would lose to the next hold every time and end in
    // CAS_RETENTION_CONTENTION.
    const { hash } = prepareCasNode(bytes)
    await expect(cas.put(bytes)).resolves.toBe(hash)
    store.intervene = undefined
    await Promise.all(store.interventions)
    // The first attempt lost to the hold that landed; the retry held the lanes and committed.
    expect(store.interventions).toHaveLength(2)
    expect((await new ContentAddressedStore({ store }).get(hash))?.bytes).toEqual(bytes)
    expect((await cas.retention.snapshot()).roots).toEqual([rootOf(1), rootOf(2)])
    expect(cas.isPinned(rootOf(2))).toBe(true)
  })

  it('still refuses a CAS write that another handle on the store outruns on every attempt', async () => {
    const store = new InterveningStore(), cas = new ContentAddressedStore({ store }), other = new CasRetention(store)
    store.intervene = () => other.commit({ owners: [{ owner: 'log:other', roots: [rootOf(store.interventions.length + 1)] }] })
    const bytes = utf8('outrun by another device on the same store')
    await expect(cas.put(bytes)).rejects.toThrow('CAS_RETENTION_CONTENTION')
    store.intervene = undefined
    await Promise.all(store.interventions)
    // Bounded: one attempt in the commit lane and 127 retries, each a definite stale guard
    expect(store.interventions).toHaveLength(128)
    expect(await store.get(`cas/priv/${prepareCasNode(bytes).hash}`)).toBeNull()
    expect((await other.snapshot()).roots).toHaveLength(128)
    // Once the other handle stops, the same write commits
    const hash = await cas.put(bytes)
    expect((await new ContentAddressedStore({ store }).get(hash))?.bytes).toEqual(bytes)
  }, 20_000) // The backoff between retries adds about 4.5 s

  it('backs off with jittered doubling pauses while another handle outruns a CAS write, then commits', async () => {
    const store = new InterveningStore(), cas = new ContentAddressedStore({ store }), other = new CasRetention(store)
    store.intervene = () => store.interventions.length < 4
      ? other.commit({ owners: [{ owner: 'log:other', roots: [rootOf(store.interventions.length + 1)] }] })
      : Promise.resolve()
    const timer = vi.spyOn(globalThis, 'setTimeout')
    try {
      const bytes = utf8('outrun four times by another handle')
      const hash = await cas.put(bytes)
      expect((await new ContentAddressedStore({ store }).get(hash))?.bytes).toEqual(bytes)
      // Four lost attempts: the first retry runs at once (exclusive in this handle's lanes),
      // the next three wait 1, 2 and 4 ms ceilings, each jittered to at least half of it.
      const pauses = timer.mock.calls.map(([, delay]) => delay ?? 0).filter(delay => delay > 0)
      expect(pauses).toHaveLength(3)
      pauses.forEach((delay, index) => {
        expect(delay).toBeGreaterThanOrEqual(2 ** index / 2)
        expect(delay).toBeLessThanOrEqual(2 ** index)
      })
    } finally { timer.mockRestore() }
    expect(store.interventions).toHaveLength(5)
  })
})
