import { describe, expect, it } from 'vitest'
import { MemoryBytesStore, type BytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from './bytes-store.js'
import { CasRetention, casRetentionOwner } from './cas-retention.js'

const a = 'a'.repeat(64), b = 'b'.repeat(64), c = 'c'.repeat(64)
const key = (hash: string) => 'cas/priv/' + hash
const data = (hash: string) => ({ key: key(hash), value: Uint8Array.of(1) })

describe('shared CAS retention catalogue', () => {
  it('protects all logs across reopen and fences a sweep against concurrent ownership changes', async () => {
    const store = new MemoryBytesStore(), first = new CasRetention(store), second = new CasRetention(store)
    await first.commit({ owners: [{ owner: 'log:a', roots: [a] }], writes: [data(a)] })
    const marked = await first.snapshot()
    await second.commit({ owners: [{ owner: 'log:b', roots: [b] }], writes: [data(b)] })
    expect(await first.sweep(marked.revision, [{ hash: b, partition: 'private' }])).toBeNull()
    expect(await store.get(key(b))).not.toBeNull()
    const cold = new CasRetention(store)
    expect((await cold.snapshot()).roots).toEqual([a, b])
    await cold.commit({ owners: [{ owner: 'log:b', release: true }] })
    const beforeSweep = await cold.snapshot()
    expect(beforeSweep.roots).toEqual([a])
    const swept = await cold.sweep(beforeSweep.revision, [{ hash: b, partition: 'private' }])
    expect(swept?.sweep).toBe(1n)
    expect(swept?.revision).toBe(beforeSweep.revision.revision + 1n)
    expect(await store.get(key(a))).not.toBeNull()
    expect(await store.get(key(b))).toBeNull()
  })

  it('merges independent stale durable-root publications without losing any roots', async () => {
    const store = new MemoryBytesStore(), stores = Array.from({ length: 16 }, () => new CasRetention(store))
    const roots = stores.map((_, index) => index.toString(16).padStart(64, '0'))
    await Promise.all(stores.map((retention, index) => retention.commit({ owners: [{ owner: 'log:inputs', mode: 'union', roots: [roots[index]!] }] })))
    expect((await stores[0]!.snapshot()).roots).toEqual(roots)
    const saved = await stores[0]!.revision()
    expect(saved.revision).toBe(16n); expect(saved.sweep).toBe(0n)
  })

  it('queues forty same-helper allocations and commits without rebasing explicit stale transactions', async () => {
    const store = new MemoryBytesStore(), retention = new CasRetention(store)
    const roots = Array.from({ length: 40 }, (_, index) => index.toString(16).padStart(64, '0'))
    const before = await retention.revision()
    const views = await Promise.all(roots.map(root => retention.createOwner({ label: 'view', roots: [root] })))
    expect(new Set(views.map(view => view.owner)).size).toBe(40)
    expect((await retention.snapshot()).roots).toEqual(roots)
    await Promise.all(views.map((view, index) => retention.commit({ owners: [
      { owner: 'durable:inputs', roots: [roots[index]!] }, { owner: view.owner, release: true },
    ] })))
    const snapshot = await retention.snapshot()
    expect(snapshot.owners).toHaveLength(1); expect(snapshot.roots).toEqual(roots)
    expect(await retention.tryCommit(before, { owners: [{ owner: 'stale', roots: [a] }] })).toBeNull()
    const failing = retention.createOwner({ label: 'orphan', parent: views[0]!.owner, roots: [a] })
    const following = retention.createOwner({ label: 'after-failure', roots: [b] })
    await expect(failing).rejects.toThrow('CAS_RETENTION_PARENT_INVALID')
    expect((await following).owner).toContain('/after-failure')
  })

  it('propagates uncertain allocation and pruning acknowledgements without retrying committed mutations', async () => {
    class LostReplyStore extends MemoryBytesStore {
      failNext = false
      override async conditionalBatch(check: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
        const committed = await super.conditionalBatch(check, changes, options)
        if (committed && this.failNext) { this.failNext = false; throw new Error('LOST_RETENTION_REPLY') }
        return committed
      }
    }
    const store = new LostReplyStore(), retention = new CasRetention(store)
    store.failNext = true
    await expect(retention.createOwner({ label: 'unacknowledged', roots: [a] })).rejects.toThrow('LOST_RETENTION_REPLY')
    const uncertain = await retention.snapshot()
    expect(uncertain.revision.revision).toBe(1n)
    expect(uncertain.owners).toHaveLength(1); expect(uncertain.roots).toEqual([a])
    await retention.commit({ owners: [{ owner: uncertain.owners[0]!.owner, release: true }] })
    const parent = await retention.createOwner({ label: 'parent', roots: [] })
    const child = await retention.createOwner({ label: 'child', parent: parent.owner, roots: [b] })
    await retention.commit({ owners: [{ owner: parent.owner, release: true }] })
    const beforePrune = await retention.snapshot()
    store.failNext = true
    await expect(retention.prune(beforePrune.revision, [child.owner])).rejects.toThrow('LOST_RETENTION_REPLY')
    const afterPrune = await retention.snapshot()
    expect(afterPrune.revision.revision).toBe(beforePrune.revision.revision + 1n)
    expect(afterPrune.owners).toEqual([])
  })

  it('keeps interrupted publication chunks across restart until explicit completion or discard', async () => {
    const store = new MemoryBytesStore(), writer = new CasRetention(store)
    const before = await writer.revision(), pending = await writer.createOwner({ label: 'pending', roots: [] })
    const chunk = await writer.createOwner({ label: 'chunk', parent: pending.owner, roots: [a, b], writes: [data(a), data(b)] })
    const restarted = new CasRetention(store)
    expect((await restarted.snapshot()).roots).toEqual([a, b])
    const stale = await writer.revision(), staleToken = casRetentionOwner(stale, 'chunk')
    await restarted.commit({ owners: [{ owner: pending.owner, release: true }], requireActive: [pending.owner] })
    const discarded = await restarted.snapshot()
    expect(discarded.roots).toEqual([]); expect(discarded.obsoleteOwners).toEqual([chunk.owner])
    expect(await writer.tryCommit(stale, { owners: [{ owner: staleToken, create: true, parent: pending.owner, roots: [c] }], writes: [data(c)] })).toBeNull()
    await expect(writer.createOwner({ label: 'chunk', parent: pending.owner, roots: [c], writes: [data(c)] })).rejects.toThrow('CAS_RETENTION_PARENT_INVALID')
    await expect(writer.commit({ owners: [{ owner: pending.owner, roots: [c] }] })).rejects.toThrow('CAS_RETENTION_OWNER_RELEASED')
    expect(await restarted.prune(discarded.revision, discarded.obsoleteOwners)).not.toBeNull()
    expect((await restarted.snapshot()).owners).toEqual([])
    expect(await writer.tryCommit(before, { owners: [{ owner: pending.owner, create: true, roots: [] }] })).toBeNull()
    await expect(writer.tryCommit(await writer.revision(), { owners: [{ owner: pending.owner, create: true, roots: [] }] })).rejects.toThrow('CAS_RETENTION_CREATE_INVALID')
    await expect(writer.commit({ owners: [{ owner: chunk.owner, roots: [c] }] })).rejects.toThrow('CAS_RETENTION_OWNER_RELEASED')
    expect(await store.get(key(c))).toBeNull()
    const second = await restarted.createOwner({ label: 'pending', roots: [] })
    await restarted.createOwner({ label: 'chunk', parent: second.owner, roots: [c], writes: [data(c)] })
    await restarted.commit({ requireActive: [second.owner], owners: [
      { owner: 'log:committed', roots: [c] }, { owner: second.owner, release: true },
    ], writes: [{ key: 'log/cache', value: Uint8Array.of(9) }] })
    expect((await restarted.snapshot()).roots).toEqual([c])
    expect(await store.get('log/cache')).toEqual(Uint8Array.of(9))
  })

  it('retains captured views independently of a rewound replica and deletes retired view metadata', async () => {
    const store = new MemoryBytesStore(), retention = new CasRetention(store)
    const session = await retention.createOwner({ label: 'session', roots: [a] })
    const first = await retention.createOwner({ label: 'view', roots: [a] }), second = await retention.createOwner({ label: 'view', roots: [a] })
    await retention.commit({ owners: [{ owner: session.owner, roots: [b] }] })
    expect((await retention.snapshot()).roots).toEqual([a, b])
    await retention.commit({ owners: [{ owner: first.owner, release: true }] })
    expect((await retention.snapshot()).roots).toEqual([a, b])
    await retention.commit({ owners: [{ owner: second.owner, release: true }, { owner: first.owner, release: true }] })
    expect((await retention.snapshot()).roots).toEqual([b])
    expect((await retention.snapshot()).owners.map(owner => owner.owner)).toEqual([session.owner])
    for (let index = 0; index < 100; index++) {
      const view = await retention.createOwner({ label: 'view', roots: [a] })
      await retention.commit({ owners: [{ owner: view.owner, release: true }] })
    }
    expect((await store.keys()).filter(key => key.includes('/owners/'))).toHaveLength(1)
    await expect(retention.commit({ owners: [{ owner: first.owner, roots: [c] }] })).rejects.toThrow('CAS_RETENTION_OWNER_RELEASED')
  })

  it('requires a guarded atomic reference write to replace a named durable owner', async () => {
    const store = new MemoryBytesStore(), retention = new CasRetention(store)
    await retention.commit({ owners: [{ owner: 'cache', roots: [a] }] })
    await retention.commit({ owners: [{ owner: 'cache', roots: [b] }] })
    expect((await retention.snapshot()).roots).toEqual([a, b])
    const update = { owners: [{ owner: 'cache', roots: [c], mode: 'replace' as const }], writes: [{ key: 'cache-ref', value: Uint8Array.of(3) }] }
    await expect(retention.commit(update)).rejects.toThrow('CAS_RETENTION_REPLACEMENT_UNGUARDED')
    await expect(retention.tryCommit(await retention.revision(), { owners: update.owners })).rejects.toThrow('CAS_RETENTION_REPLACEMENT_UNGUARDED')
    const marked = await retention.revision()
    await retention.commit({ owners: [{ owner: 'input', roots: [a] }] })
    expect(await retention.tryCommit(marked, update)).toBeNull()
    expect(await store.get('cache-ref')).toBeNull()
    expect(await retention.tryCommit(await retention.revision(), update)).not.toBeNull()
    expect((await retention.snapshot()).roots).toEqual([a, c])
    expect(await store.get('cache-ref')).toEqual(Uint8Array.of(3))
  })

  it('allocates a node batch hold in its data transaction and prunes children only after retirement', async () => {
    const store = new MemoryBytesStore(), retention = new CasRetention(store)
    const parent = await retention.createOwner({ label: 'publication', roots: [] }), revision = await retention.revision()
    const child = casRetentionOwner(revision, 'chunk')
    expect(await retention.tryCommit(revision, { owners: [{ owner: child, create: true, parent: parent.owner, roots: [a] }], writes: [data(a)] })).not.toBeNull()
    await expect(retention.prune(await retention.revision(), [child])).rejects.toThrow('CAS_RETENTION_PRUNE_INVALID')
    const beforeRelease = await retention.revision()
    await retention.commit({ owners: [{ owner: parent.owner, release: true }] })
    expect(await retention.prune(beforeRelease, [child])).toBeNull()
    const retired = await retention.snapshot()
    expect(retired.roots).toEqual([]); expect(retired.obsoleteOwners).toEqual([child])
    expect(await retention.prune(retired.revision, [child])).not.toBeNull()
    expect((await retention.snapshot()).owners).toEqual([])
    expect(await store.get(key(a))).not.toBeNull()
  })

  it('captures mutable arguments, counts all bookkeeping toward the batch limit and leaves failed transactions empty', async () => {
    const store = new MemoryBytesStore(), retention = new CasRetention(store)
    const roots = [a], bytes = Buffer.from([7]), change = { owner: 'log:one', roots }, write = { key: 'reference', value: bytes }
    const committing = retention.commit({ owners: [change], writes: [write] })
    roots[0] = b; change.owner = 'wrong'; write.key = 'wrong'; bytes.fill(8)
    await committing
    expect((await retention.snapshot()).roots).toEqual([a]); expect(await store.get('reference')).toEqual(Uint8Array.of(7))
    const revision = await retention.revision()
    await expect(retention.commit({ owners: [{ owner: 'overflow', roots: [b] }], writes: Array.from({ length: 127 }, (_, i) => ({ key: 'batch/' + i, value: Uint8Array.of(i) })) })).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
    expect(await retention.revision()).toEqual(revision)
    expect((await store.keys()).some(name => name.startsWith('batch/'))).toBe(false)
    const tiny = new MemoryBytesStore({ quotaBytes: 64 }), tinyRetention = new CasRetention(tiny)
    await expect(tinyRetention.commit({ owners: [{ owner: 'log:one', roots: [a, b] }], writes: [data(a)] })).rejects.toThrow('BYTES_STORE_QUOTA_EXCEEDED')
    expect(await tiny.entries()).toEqual([])
  })

  it('fails closed on unsupported stores, incomplete catalogues and corrupt or invalid ownership metadata', async () => {
    const memory = new MemoryBytesStore()
    const unsupported: BytesStore = { get: key => memory.get(key), put: (key, value) => memory.put(key, value), keys: () => memory.keys() }
    const absent = new CasRetention(unsupported)
    expect(absent.supported).toBe(false)
    await expect(absent.snapshot()).rejects.toThrow('CAS_RETENTION_UNSUPPORTED')
    await expect(absent.commit({ owners: [{ owner: 'log', roots: [a] }] })).rejects.toThrow('CAS_RETENTION_UNSUPPORTED')
    await memory.put(key(a), Uint8Array.of(1))
    const incomplete = new CasRetention(memory)
    await expect(incomplete.snapshot()).rejects.toThrow('CAS_RETENTION_UNINITIALIZED')
    await expect(incomplete.commit({ owners: [{ owner: 'log', roots: [] }] })).rejects.toThrow('CAS_RETENTION_UNINITIALIZED')
    expect(await memory.get(key(a))).not.toBeNull()
    const store = new MemoryBytesStore(), retention = new CasRetention(store)
    await expect(retention.commit({ owners: [{ owner: 'log', roots: ['wrong'] }] })).rejects.toThrow('CAS_RETENTION_ROOTS_INVALID')
    await expect(retention.commit({ owners: [{ owner: 'child', parent: 'absent', roots: [a] }] })).rejects.toThrow('CAS_RETENTION_PARENT_INVALID')
    await retention.commit({ owners: [{ owner: 'log', roots: [a] }] })
    const ownerKey = (await store.keys()).find(name => name.includes('/owners/'))!
    const corrupt = (await store.get(ownerKey))!
    corrupt[4] = 9
    await store.put(ownerKey, corrupt)
    await expect(retention.snapshot()).rejects.toThrow('CAS_RETENTION_OWNER_CORRUPT')
  })

  it('isolates custom CAS namespaces and prevents nested or reparented publication holds', async () => {
    const store = new MemoryBytesStore(), left = new CasRetention(store), right = new CasRetention(store, { casPrefix: 'other-cas/' })
    await left.commit({ owners: [{ owner: 'parent', roots: [a] }, { owner: 'child', parent: 'parent', roots: [b] }] })
    await right.commit({ owners: [{ owner: 'parent', roots: [c] }] })
    expect((await left.snapshot()).roots).toEqual([a, b]); expect((await right.snapshot()).roots).toEqual([c])
    await expect(left.commit({ owners: [{ owner: 'grandchild', parent: 'child', roots: [c] }] })).rejects.toThrow('CAS_RETENTION_PARENT_INVALID')
    await expect(left.commit({ owners: [{ owner: 'child', parent: 'other', roots: [c] }] })).rejects.toThrow('CAS_RETENTION_PARENT_INVALID')
    expect((await left.snapshot()).roots).toEqual([a, b])
  })
})

it('interleaves view allocation and release without starving either automatic mutation',async()=>{
  const retention=new CasRetention(new MemoryBytesStore());
  const roots=Array.from({length:96},(_,i)=>i.toString(16).padStart(64,'0'));
  await Promise.all(roots.map(async root=>{
    const view=await retention.createOwner({label:'query-view',roots:[root]});
    await retention.commit({owners:[{owner:'durable:inputs',roots:[root]},{owner:view.owner,release:true}]});
  }));
  const snapshot=await retention.snapshot();
  expect(snapshot.roots).toEqual(roots);
  expect(snapshot.owners).toHaveLength(1);
});
