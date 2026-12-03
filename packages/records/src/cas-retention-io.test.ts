import { describe, expect, it } from 'vitest'
import { MemoryBytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from './bytes-store.js'
import { CasRetention } from './cas-retention.js'

const a = 'a'.repeat(64), b = 'b'.repeat(64), c = 'c'.repeat(64)
const revisionKey = 'cas-retention/v1/cas%2F/revision'
const ownerKey = (owner: string): string => 'cas-retention/v1/cas%2F/owners/' + encodeURIComponent(owner)

class ObservedStore extends MemoryBytesStore {
  readonly reads: string[] = []
  readonly comparisons: boolean[] = []
  lostReply: Error | null = null
  override async get(key: string): Promise<Uint8Array | null> {
    this.reads.push(key)
    return super.get(key)
  }
  override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
    const committed = await super.conditionalBatch(condition, changes, options)
    this.comparisons.push(committed)
    if (committed && this.lostReply !== null) {
      const error = this.lostReply
      this.lostReply = null
      throw error
    }
    return committed
  }
}

describe('retention metadata IO', () => {
  it('reuses automatic revision guards while public reads and required owner checks stay fresh', async () => {
    const store = new ObservedStore(), retention = new CasRetention(store)
    const first = await retention.createOwner({ label: 'first', roots: [a] })
    await retention.commit({ owners: [{ owner: first.owner, roots: [b] }] })
    const second = await retention.createOwner({ label: 'second', roots: [c] })
    expect(store.reads.filter(key => key === revisionKey)).toHaveLength(1)

    await retention.revision(); await retention.revision()
    expect(store.reads.filter(key => key === revisionKey)).toHaveLength(3)
    expect((await retention.snapshot()).roots).toEqual([b, c])
    expect(store.reads.filter(key => key === revisionKey)).toHaveLength(5)

    store.reads.length = 0
    await retention.commit({ owners: [{ owner: first.owner, release: true }] })
    expect(store.reads).toEqual([])
    await retention.commit({ owners: [{ owner: first.owner, release: true }] })
    expect(store.reads).toEqual([]) // Idempotent allocated release has no prior-row dependency.
    await retention.commit({ owners: [{ owner: second.owner, release: true }], requireActive: [second.owner] })
    expect(store.reads).toEqual([ownerKey(second.owner)])
    await expect(retention.commit({ owners: [{ owner: second.owner, release: true }], requireActive: [second.owner] })).rejects.toThrow('CAS_RETENTION_OWNER_RELEASED')
    expect((await retention.snapshot()).owners).toEqual([])

    await expect(retention.commit({ writes: [{ key: revisionKey, value: Uint8Array.of(1) }] })).rejects.toThrow('CAS_RETENTION_WRITE_INVALID')
    await expect(retention.commit({ writes: [{ key: 'cas-retention/v1/other/owners/direct', value: null }] })).rejects.toThrow('CAS_RETENTION_WRITE_INVALID')
  })

  it('refreshes a stale hint after contention without losing roots or reviving a released parent', async () => {
    const store = new ObservedStore(), first = new CasRetention(store), second = new CasRetention(store)
    await first.commit({ owners: [{ owner: 'inputs', roots: [a] }] })
    await second.commit({ owners: [{ owner: 'inputs', roots: [b] }] })
    store.reads.length = 0
    const before = store.comparisons.length
    await first.commit({ owners: [{ owner: 'inputs', roots: [c] }] })
    expect(store.comparisons.slice(before)).toEqual([false, true])
    expect(store.reads.filter(key => key === revisionKey)).toHaveLength(1)
    expect((await first.snapshot()).roots).toEqual([a, b, c])

    const parent = await first.createOwner({ label: 'parent', roots: [] })
    await second.commit({ owners: [{ owner: parent.owner, release: true }] })
    await expect(first.createOwner({ label: 'orphan', parent: parent.owner, roots: [a] })).rejects.toThrow('CAS_RETENTION_PARENT_INVALID')
    await expect(first.commit({ owners: [{ owner: parent.owner, roots: [b] }] })).rejects.toThrow('CAS_RETENTION_OWNER_RELEASED')
    expect((await first.snapshot()).owners.map(owner => owner.owner)).toEqual(['inputs'])
  })

  it.each(['commit', 'allocation', 'prune', 'sweep'] as const)('drops the hint after an uncertain %s without retrying that action', async kind => {
    const store = new ObservedStore(), retention = new CasRetention(store)
    const initial = await retention.createOwner({ label: 'initial', roots: [] })
    let perform: () => Promise<unknown>
    let removedChild: string | null = null
    if (kind === 'commit') perform = () => retention.commit({ owners: [{ owner: 'inputs', roots: [a] }] })
    else if (kind === 'allocation') perform = () => retention.createOwner({ label: 'uncertain', roots: [a] })
    else if (kind === 'prune') {
      const child = await retention.createOwner({ label: 'child', parent: initial.owner, roots: [a] })
      removedChild = child.owner
      await retention.commit({ owners: [{ owner: initial.owner, release: true }] })
      const revision = await retention.revision()
      perform = () => retention.prune(revision, [child.owner])
    } else {
      await retention.commit({ writes: [{ key: 'cas/priv/' + a, value: Uint8Array.of(1) }] })
      const revision = await retention.revision()
      perform = () => retention.sweep(revision, [{ hash: a, partition: 'private' }])
    }
    const error = new Error('COMMITTED_REPLY_LOST'), before = store.comparisons.length
    store.lostReply = error
    await expect(perform()).rejects.toBe(error)
    expect(store.comparisons.slice(before)).toEqual([true])
    store.reads.length = 0
    await retention.createOwner({ label: 'after-uncertainty', roots: [] })
    expect(store.reads.filter(key => key === revisionKey)).toHaveLength(1)
    expect(store.comparisons.slice(before)).toEqual([true, true])
    const snapshot = await retention.snapshot()
    if (kind === 'commit') expect(snapshot.roots).toEqual([a])
    if (kind === 'allocation') expect(snapshot.owners.filter(owner => owner.owner.endsWith('/uncertain'))).toHaveLength(1)
    if (removedChild !== null) expect(snapshot.owners.some(owner => owner.owner === removedChild)).toBe(false)
    if (kind === 'sweep') expect(await store.get('cas/priv/' + a)).toBeNull()
  })
})
