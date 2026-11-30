/**
 * A private-log replica that booted its control state from a checkpoint keeps it across a reopen:
 * the control kernel's frontier is persisted with the local cache and restored on open, so it never
 * replays the few held public ops from genesis (where a later rotation would be rejected and its
 * lockbox never opened). Compaction drops only public ops that persisted frontier covers.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function identity() {
  const id = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { id, wrapPublic: pair.publicKey, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

describe('persisted control frontier (private log)', () => {
  it('a device booted from its own control bundle keeps that control state after a reopen', async () => {
    const [a, c] = await Promise.all([identity(), identity()])
    const created = await createLogGenesis({
      creator: { publicKey: a.id.publicKey, wrapKey: a.wrapPublic, reader: true, writer: true, administrator: true },
      privateLog: true,
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = async (store: BytesStore, create: boolean): Promise<ApplicationSession> => {
      const device = await openApplicationDevice({ store, ...(create ? { create: true as const } : {}), managedSigner: a.id, managedWrapKey: a.wrap })
      const s = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
      closes.push(() => s.close())
      return s
    }
    const source = await open(new MemoryBytesStore(), true)
    await (await source.admitMember({ publicKey: c.id.publicKey, wrapKey: c.wrapPublic, reader: true, writer: true })).materialized()
    for (let i = 0; i < 3; i++) await (await source.rotateEpoch()).operation.materialized()
    await (await source.command('set', { key: 'k', value: 1 })).materialized()
    const bundle = (await source.exportControlSnapshot())!
    expect(bundle).not.toBeNull()

    // The same identity on a fresh device adopts its own control bundle: no public op held.
    const store = new MemoryBytesStore()
    const booted = await open(store, true)
    expect(await booted.importControlSnapshot(bundle)).toBe(true)
    expect(booted.factIds('public').size).toBe(0)
    expect(booted.controlSnapshot).toBeNull()
    expect(booted.currentEpoch()).toBe(source.currentEpoch())
    expect(await booted.exportControlSnapshot({ includeDerivation: true })).not.toBeNull()
    await booted.close()

    // Reopen: the control kernel restores the persisted frontier (no replay from genesis).
    const reopened = await open(store, false)
    expect(reopened.partitionRoots().public).toEqual(source.partitionRoots().public)
    // The restored frontier is a state-only base: a control checkpoint needs no history.
    expect(await reopened.exportControlSnapshot({ includeDerivation: true })).not.toBeNull()
    // A later rotation folds on top of that frontier, so its lockbox opens.
    const before = new Set(source.factIds('public').ids(''))
    const rotation = await source.rotateEpoch()
    await rotation.operation.materialized()
    const fresh = source.factIds('public').ids('').filter(id => !before.has(id))
    await reopened.mergeFacts({ ...(await source.exportFactsById('public', fresh)), encryptedEnvelopes: [], retentions: [], evidence: [] })
    await expect.poll(() => reopened.hasEpochKey(rotation.epoch)).toBe(true)
    expect(reopened.partitionRoots().public).toEqual(source.partitionRoots().public)
  })

  it('a verified state bundle (sealed by this identity) also seeds the control kernel', async () => {
    const [a, c, d] = await Promise.all([identity(), identity(), identity()])
    const created = await createLogGenesis({
      creator: { publicKey: a.id.publicKey, wrapKey: a.wrapPublic, reader: true, writer: true, administrator: true },
      privateLog: true,
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = async (): Promise<ApplicationSession> => {
      const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: a.id, managedWrapKey: a.wrap })
      const s = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
      closes.push(() => s.close())
      return s
    }
    const sa = await open()
    await (await sa.admitMember({ publicKey: c.id.publicKey, wrapKey: c.wrapPublic, reader: true, writer: false })).materialized()
    await (await sa.rotateEpoch()).operation.materialized()
    const controlBundle = (await sa.exportControlSnapshot())!
    // Covered by the state bundle only: a public admission after the control bundle.
    await (await sa.admitMember({ publicKey: d.id.publicKey, wrapKey: d.wrapPublic, reader: true, writer: false })).materialized()
    await (await sa.command('set', { key: 'k', value: 1 })).materialized()
    const bundle = (await sa.exportMaterializedSnapshot())!
    expect(bundle).not.toBeNull()

    // Another device of the same identity: both bundles are its own seal, so they are adopted
    // verified (the control bundle first: it holds the key the state bundle is sealed under).
    const sb = await open()
    expect(await sb.importControlSnapshot(controlBundle)).toBe(true)
    await expect.poll(() => sb.hasEpochKey(sa.currentEpoch())).toBe(true)
    expect(await sb.importMaterializedSnapshot(bundle)).toBe(true)
    expect(sb.snapshotProvisional).toBe(false)
    expect(sb.snapshotTrusted).toBe(false)
    expect(sb.factIds('public').size).toBe(0)
    // A rotation sealed to every reader (d included): the control kernel, where lockboxes open,
    // accepts it only if it holds d's admission from the state bundle.
    const before = new Set(sa.factIds('public').ids(''))
    const rotation = await sa.rotateEpoch()
    await rotation.operation.materialized()
    const fresh = sa.factIds('public').ids('').filter(id => !before.has(id))
    await sb.mergeFacts({ ...(await sa.exportFactsById('public', fresh)), encryptedEnvelopes: [], retentions: [], evidence: [] })
    await expect.poll(() => sb.hasEpochKey(rotation.epoch)).toBe(true)
    expect(sb.partitionRoots().public).toEqual(sa.partitionRoots().public)
  })
})
