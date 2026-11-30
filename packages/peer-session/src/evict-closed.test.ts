/**
 * History closing on a replica: behind a closed history-admission frontier, held ops the settled
 * adopted frontier covers can be evicted (`evictClosedOps`, e.g. anonymous authors on an
 * open-write page). The state keeps their effect, sync still counts them as held, and a reopen
 * needs none of them.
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

describe('evictClosedOps', () => {
  it('drops selected ops behind the closed frontier that the adopted frontier covers; state, sync and reopen are unaffected', async () => {
    const identity = await createSigningIdentity()
    const pair = await createWrapKeyPair()
    const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
    const created = await createLogGenesis({
      creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      admissionSchedule: [{ effectiveAfterMs: 0, policy: { kind: 'signed-frontier', signer: identity.publicKey } }],
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = async (store: BytesStore, create: boolean): Promise<ApplicationSession> => {
      const device = await openApplicationDevice({ store, ...(create ? { create: true as const } : {}), managedSigner: identity, managedWrapKey: wrap })
      const s = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
      closes.push(() => s.close())
      return s
    }
    const source = await open(new MemoryBytesStore(), true)
    for (let i = 0; i < 4; i++) await (await source.command('set', { key: `k${i}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })).materialized()
    const ids = source.factIds('public').ids('')
    const { evidence } = await source.admission.createCheckpoint({ throughMs: 2_000n })
    await source.admission.submitEvidence([evidence])
    expect(source.admission.status().closedThroughMs).toBe(2_000n)
    const bundle = (await source.exportMaterializedSnapshot())!

    const store = new MemoryBytesStore()
    const booted = await open(store, true)
    // Nothing to evict without a closed frontier or an adopted frontier.
    expect(await booted.evictClosedOps()).toBe(0)
    expect(await booted.importMaterializedSnapshot(bundle)).toBe(true)
    await booted.mergeFacts(await source.exportFacts())
    expect(booted.admission.status().closedThroughMs).toBe(2_000n)
    const held = booted.factIds('public').size
    expect(held).toBeGreaterThanOrEqual(4)

    // The selected ops: the first two (stand-ins for anonymous authors).
    const selected = (op: { readonly authorTimestampMs: bigint }) => op.authorTimestampMs <= 1_001n
    expect(await booted.evictClosedOps(selected)).toBe(2)
    expect(booted.factIds('public').size).toBe(held - 2)
    for (const id of ids) expect(booted.syncFactIds('public').has(id)).toBe(true)
    expect(booted.topic('notes')).toEqual(source.topic('notes'))
    // Evicted once; the unselected ones stay.
    expect(await booted.evictClosedOps(selected)).toBe(0)
    await booted.close()

    const reopened = await open(store, false)
    await expect.poll(() => reopened.topic('notes')).toEqual(source.topic('notes'))
    expect(reopened.factIds('public').size).toBe(held - 2)
    for (const id of ids) expect(reopened.syncFactIds('public').has(id)).toBe(true)
  })
})
