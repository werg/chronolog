/**
 * `snapshotTrust: 'administrators'` trusts a bundle without replay only while its sealer is still an
 * administrator in the replica's current control state (CRDT contract §7). A removed admin can seal
 * a bundle claiming an old frontier, when it still was one; that bundle is never trusted, and a
 * trusted state whose sealer is removed later is verified by replay again.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { readSnapshotBundleHeader } from './snapshot-codec.js'
import type { ApplicationSession } from './session.js'
import type { SessionFacts } from './session-model.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const opIdOf = (raw: Uint8Array): string => Buffer.from(operationIdDigest(decodeSignedOperation(raw).coreBytes)).toString('hex')
const device = (): Promise<ApplicationDevice> => openApplicationDevice({ store: new MemoryBytesStore(), create: true })
const publicFacts = (publicOps: readonly Uint8Array[]): SessionFacts => ({ publicOps, encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [] })

/**
 * Private log, `snapshotTrust: 'administrators'`: admins `a` (the future sealer) and `x`, notes
 * written by `a`, then (`removeA()`) `x` removes `a`.
 */
async function fixture() {
  const [a, x] = await Promise.all([device(), device()])
  const created = await createLogGenesis({
    creator: { publicKey: x.identity.publicKey, wrapKey: x.wrapKey.publicKey, pqWrapKey: x.pqWrapKey!.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: a.identity.publicKey, wrapKey: a.wrapKey.publicKey, pqWrapKey: a.pqWrapKey!.publicKey, reader: true, writer: true, administrator: true }],
    privateLog: true,
    topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    snapshotTrust: 'administrators',
  })
  const open = async (dev: ApplicationDevice, withKey = false): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: dev, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(withKey ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
    })
    closes.push(() => session.close())
    return session
  }
  const sa = await open(a, true)
  const sx = await open(x, true)
  let ts = 1_000n
  const tick = (): bigint => (ts += 10n)
  const reader = await device()
  await (await sa.admitMember({ publicKey: reader.identity.publicKey, wrapKey: reader.wrapKey.publicKey, pqWrapKey: reader.pqWrapKey!.publicKey, reader: true, writer: false, authorTimestampMs: tick() })).materialized()
  for (let i = 0; i < 3; i++) await (await sa.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: tick() })).materialized()
  // Bundles `a` seals while it is still an administrator (an old frontier, once `a` is removed).
  const appBundle = (await sa.exportMaterializedSnapshot())!
  const controlBundle = (await sa.exportControlSnapshot())!
  const removeA = async (): Promise<void> => {
    await sx.mergeFacts(await sa.exportFacts())
    await (await sx.removeMember(a.identity.publicKey, { authorTimestampMs: tick() })).materialized()
  }
  return { a, x, sa, sx, open, appBundle, controlBundle, removeA, reader }
}

describe('snapshotTrust: administrators, removed sealer (C1)', () => {
  it('never trusts an app bundle a removed administrator sealed at an old frontier', async () => {
    const { a, sx, open, appBundle, removeA } = await fixture()
    expect((await readSnapshotBundleHeader(appBundle, sx.logId))!.sealer).toBe(a.identity.publicKey)
    await removeA()
    const victim = await open(await device(), true)
    // The victim's own control state knows the removal.
    await victim.mergeFacts(publicFacts((await sx.exportPublicControlFacts()).publicOps))
    expect(victim.isAdministrator(a.identity.publicKey)).toBe(false)
    expect(await victim.importMaterializedSnapshot(appBundle)).toBe(true)
    expect(victim.snapshotTrusted).toBe(false)
    expect(victim.snapshotProvisional).toBe(true)
    expect(victim.status.snapshot).toBe('provisional')
    // Replay of the covered ops verifies it (here: honest, so it settles).
    await victim.mergeFacts(await sx.exportFacts())
    await expect.poll(() => victim.snapshotProvisional).toBe(false)
    expect(victim.revision().digest).toBe(sx.revision().digest)
  })

  it('drops a trusted app state to provisional when its sealer is removed, then verifies it by replay', async () => {
    const { a, sx, open, appBundle, removeA } = await fixture()
    const victim = await open(await device(), true)
    const before = (await sx.exportPublicControlFacts()).publicOps
    await victim.mergeFacts(publicFacts(before))
    expect(await victim.importMaterializedSnapshot(appBundle)).toBe(true)
    expect(victim.snapshotTrusted).toBe(true)
    expect(victim.status.snapshot).toBe('trusted')
    await removeA()
    const known = new Set(before.map(opIdOf))
    const removal = (await sx.exportPublicControlFacts()).publicOps.filter(raw => !known.has(opIdOf(raw)))
    await victim.mergeFacts(publicFacts(removal))
    expect(victim.isAdministrator(a.identity.publicKey)).toBe(false)
    expect(victim.snapshotTrusted).toBe(false)
    expect(victim.status.snapshot).toBe('provisional')
    await victim.mergeFacts(await sx.exportFacts())
    await expect.poll(() => victim.snapshotProvisional).toBe(false)
    expect(victim.revision().digest).toBe(sx.revision().digest)
  })

  it('stops trusting a control bundle once its sealer\'s removal arrives, and replays the held control ops', async () => {
    const { a, sx, open, controlBundle, removeA, reader } = await fixture()
    const fresh = await open(reader)
    expect(await fresh.importControlSnapshot(controlBundle)).toBe(true)
    expect(fresh.controlSnapshot).toBe('trusted')
    expect(fresh.isAdministrator(a.identity.publicKey)).toBe(true)
    await removeA()
    const covered = new Set((await readSnapshotBundleHeader(controlBundle, sx.logId))!.ops.ids)
    const all = (await sx.exportPublicControlFacts()).publicOps
    await fresh.mergeFacts(publicFacts(all.filter(raw => !covered.has(opIdOf(raw)))))
    // The sealer is removed: the bundle's state is no longer trusted.
    await expect.poll(() => fresh.controlSnapshot).not.toBe('trusted')
    // Once the covered ops arrive, the replica's own replay gives exactly the full control state.
    await fresh.mergeFacts(publicFacts(all))
    await expect.poll(() => fresh.isAdministrator(a.identity.publicKey)).toBe(false)
    const full = await open(await device())
    await full.mergeFacts(publicFacts(all))
    await expect.poll(() => fresh.partitionRoots().public).toEqual(full.partitionRoots().public)
    expect(fresh.controlSnapshot).toBeNull()
  })
})
