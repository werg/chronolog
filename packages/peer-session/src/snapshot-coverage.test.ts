/**
 * A replica booted from a snapshot keeps the adopted frontier's coverage (one format:
 * `chronolog-coverage/v1`, read with `readCoverageIds`) and its state-only checkpoint base across
 * a reopen, and sync counts the covered ops as held.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { readCoverageIds } from '@chronolog/materializer'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

describe('adopted frontier coverage and state base', () => {
  it('survive a reopen; covered ops count as held for sync', async () => {
    const identity = await createSigningIdentity()
    const pair = await createWrapKeyPair()
    const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
    const created = await createLogGenesis({
      creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = async (store: BytesStore, create: boolean): Promise<ApplicationSession> => {
      const device = await openApplicationDevice({ store, ...(create ? { create: true as const } : {}), managedSigner: identity, managedWrapKey: wrap })
      const s = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
      closes.push(() => s.close())
      return s
    }
    const source = await open(new MemoryBytesStore(), true)
    for (let i = 0; i < 4; i++) await (await source.command('set', { key: `k${i}`, value: i })).materialized()
    const bundle = (await source.exportMaterializedSnapshot())!
    const history = source.factIds('public').ids('')

    // Another device of the same identity adopts the bundle (its own seal: verified).
    const store = new MemoryBytesStore()
    const booted = await open(store, true)
    expect(await booted.importMaterializedSnapshot(bundle)).toBe(true)
    expect(booted.factIds('public').size).toBe(0)
    const ref = booted.adoptedCoverageRef
    expect(ref).not.toBeNull()
    expect([...await readCoverageIds(booted.cas, ref!)]).toEqual([...history].sort())
    expect([...booted.coveredFactIds('public')].sort()).toEqual([...history].sort())
    const view = booted.syncFactIds('public')
    for (const id of history) expect(view.has(id)).toBe(true)
    await (await booted.command('set', { key: 'after', value: 1 })).materialized()
    await booted.close()

    // Reopen: coverage and the state-only base are back without any history.
    const reopened = await open(store, false)
    await expect.poll(() => reopened.adoptedCoverageRef).toBe(ref)
    expect(reopened.factIds('public').size).toBe(1)
    for (const id of history) expect(reopened.syncFactIds('public').has(id)).toBe(true)
    // A derivation-bearing export replays only the op after the adopted state.
    const withDerivation = await reopened.exportMaterializedSnapshot({ includeDerivation: true })
    expect(withDerivation).not.toBeNull()
  })
})
