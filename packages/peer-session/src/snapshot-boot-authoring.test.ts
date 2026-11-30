/**
 * A replica booted from a trusted snapshot holds no ops before its frontier. An op it authors with
 * a clock behind the snapshot's newest op must still order after the frontier: otherwise the kernel
 * would have to rewind into history it does not hold.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const device = (): Promise<ApplicationDevice> => openApplicationDevice({ store: new MemoryBytesStore(), create: true })
const seed = (d: ApplicationDevice) => ({ publicKey: d.identity.publicKey, wrapKey: d.wrapKey.publicKey, pqWrapKey: d.pqWrapKey!.publicKey })

describe('authoring after a snapshot boot', () => {
  it('stamps a new op after the adopted frontier even when the device clock is behind it', async () => {
    const [admin, writer] = await Promise.all([device(), device()])
    const created = await createLogGenesis({
      creator: { ...seed(admin), reader: true, writer: true, administrator: true },
      privateLog: true,
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
      snapshotTrust: 'administrators',
    })
    const open = async (dev: ApplicationDevice, withKey = false): Promise<ApplicationSession> => {
      const s = await createApplicationSession({ device: dev, genesis: created.genesisBytes, casNodes: created.casNodes, ...(withKey ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}) })
      closes.push(() => s.close())
      return s
    }
    const sa = await open(admin, true)
    // The administrator's clock runs a day ahead of the writer's.
    const ahead = BigInt(Date.now()) + 86_400_000n
    await (await sa.admitMember({ ...seed(writer), reader: true, writer: true, authorTimestampMs: ahead })).materialized()
    for (let i = 0; i < 3; i++) await (await sa.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: ahead + BigInt(i + 1) })).materialized()
    const control = (await sa.exportControlSnapshot())!
    const app = (await sa.exportMaterializedSnapshot())!

    const thin = await open(writer)
    expect(await thin.importControlSnapshot(control)).toBe(true)
    expect(await thin.importMaterializedSnapshot(app)).toBe(true)
    expect(thin.snapshotTrusted).toBe(true)
    expect(thin.factIds('public').size).toBe(0)
    await expect.poll(() => thin.hasEpochKey(0)).toBe(true)

    const op = await thin.command('set', { key: 'late', value: 'from a slow clock' })
    expect((await op.materialized()).outcome).toBe('accepted')
    expect(await thin.query('notes', { key: 'n2' })).toMatchObject({ value: 2 })
    expect(await thin.query('notes', { key: 'late' })).toMatchObject({ value: 'from a slow clock' })
    // Ordered after the frontier's newest op.
    expect(BigInt((await op.inspect()).authorTimestampMs!)).toBeGreaterThan(ahead + 3n)
  })
})
