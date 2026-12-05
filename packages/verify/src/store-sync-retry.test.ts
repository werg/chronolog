import { expect, it } from 'vitest'
import fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { StoreChangeFeed, syncStoreChanges } from '../../peer-session/src/store-sync.js'

it('a transient ingestion failure retries every outstanding sibling fact', async () => {
  await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: 7 }), async failAt => {
    const store = new MemoryBytesStore()
    const keys = Array.from({ length: 8 }, (_, i) => `log/${i}`)
    for (const key of keys) await store.put(key, new Uint8Array([1]))
    const feed = new StoreChangeFeed(store, 'log/', 0)
    const held = new Set<string>()
    let failed = false, firstMaterialization = true
    const deps = {
      holds: (key: string) => held.has(key),
      indexCas() {},
      async materialize() {
        if (firstMaterialization) { firstMaterialization = false; throw Error('temporary materialization failure') }
      },
      async ingest({ key }: { key: string }) {
        if (!failed && key === keys[failAt]) { failed = true; throw Error('temporary read failure') }
        held.add(key)
        return true
      },
    }
    await expect(syncStoreChanges(feed, store, deps)).rejects.toThrow('temporary read failure')
    await expect(syncStoreChanges(feed, store, deps)).rejects.toThrow('temporary materialization failure')
    expect(await syncStoreChanges(feed, store, deps)).toBe(true)
    expect([...held]).toEqual(keys)
    expect(await syncStoreChanges(feed, store, deps)).toBe(false)
  }), { numRuns: 12 })
})

it('group topic bindings precede subsequent explicit-time writes', async () => {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey }, privateLog: true })
  const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
  try {
    await session.rotateEpoch({ authorTimestampMs: 1n })
    const group = await session.groups.create({ members: [], authorTimestampMs: 200n, topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } } })
    expect((await group.operation.materialized()).outcome).toBe('accepted')
    const put = await session.submit({ authorTimestampMs: 210n, updates: [{ topic: 'notes', input: { command: 'set', arguments: { key: 'name', value: 'ready' } } }] })
    expect((await put.materialized()).outcome).toBe('accepted')
  } finally { await session.close() }
})
