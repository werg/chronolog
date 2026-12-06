/**
 * Backward key chain (`chronolog-key-chain/v1`): every rotation publishes the previous epoch's key
 * sealed under the new one, so a member needs a lockbox for the current epoch only, reads every older
 * epoch from a trusted snapshot without old lockboxes or history, and `$keys` keeps a small header
 * per epoch. `history: 'from-join'` rotates admissions without a link; removal semantics are
 * unchanged; concurrent rotations converge.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { decryptEpochPayload, epochKeyCommitment } from '@chronolog/crypto'
import { decodeEncryptedEnvelope, decodeOperationCore, decodeSignedOperation, envelopeAad, type JsonValue } from '@chronolog/protocol'
import { createLogGenesis, hpkeSealEpochKey, type KeysPolicy } from './genesis.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { keyedMapKeys } from '@chronolog/protocol'
import { memberUpdate } from './admission.js'
import type { ApplicationSession } from './session.js'
import type { KeyGroupEpoch, KeysTopicState } from './session-model.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const device = (): Promise<ApplicationDevice> => openApplicationDevice({ store: new MemoryBytesStore(), create: true })
const seed = (d: ApplicationDevice) => ({ publicKey: d.identity.publicKey, wrapKey: d.wrapKey.publicKey, })

async function fixture(keysPolicy?: KeysPolicy, extraAdmin = false) {
  const admin = await device()
  const second = await device()
  const created = await createLogGenesis({
    creator: { ...seed(admin), reader: true, writer: true, administrator: true },
    ...(extraAdmin ? { members: [{ ...seed(second), reader: true, writer: true, administrator: true }] } : {}),
    privateLog: true,
    topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    ...(keysPolicy === undefined ? {} : { keysPolicy }),
  })
  const open = async (dev: ApplicationDevice, withKey = false): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: dev, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(withKey ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
    })
    closes.push(() => session.close())
    return session
  }
  const sa = await open(admin, true)
  // Publish epoch 0 (the genesis key) on the log with a first reader's admission.
  const filler = await device()
  await (await sa.admitMember({ ...seed(filler), reader: true, writer: false, history: 'visible' })).materialized()
  expect(sa.currentEpoch()).toBe(0)
  return { admin, second, created, open, sa, filler }
}

function keys(session: ApplicationSession): KeysTopicState { return session.topic('$keys') as unknown as KeysTopicState }
function epochOf(session: ApplicationSession, epoch: number): KeyGroupEpoch { return keys(session).groups.default!.epochs[String(epoch)]! }

/** Decrypt one encrypted envelope with the session's held key for its epoch: the first update's input. */
async function readEnvelope(session: ApplicationSession, bytes: Uint8Array): Promise<JsonValue | null> {
  const env = decodeEncryptedEnvelope(bytes)
  const group = env.group ?? 'default'
  const key = session.groups.key(group, env.epoch)
  if (key === null) return null
  const plain = await decryptEpochPayload(key, { epoch: BigInt(env.epoch), nonce: env.nonce, ciphertext: env.ciphertext }, envelopeAad(env.logId, env.opId, env.author, group))
  return decodeOperationCore(decodeSignedOperation(plain).coreBytes).updates[0]!.input
}

/** Writes an epoch-0 note, then rotates `rotations` times writing one note per epoch; returns the epoch-0 envelope. */
async function history(sa: ApplicationSession, rotations: number): Promise<Uint8Array> {
  await (await sa.command('set', { key: 'n0', value: 'epoch-0 secret' })).materialized()
  const [epoch0] = (await sa.exportFacts()).encryptedEnvelopes
  for (let i = 1; i <= rotations; i++) {
    await (await sa.rotateEpoch()).operation.materialized()
    await (await sa.command('set', { key: `n${i}`, value: i })).materialized()
  }
  expect(sa.currentEpoch()).toBe(rotations)
  return epoch0!
}

/** A fresh device that boots from the administrator's control snapshot alone: no ops, no old lockboxes. */
async function snapshotBoot(sa: ApplicationSession, open: (d: ApplicationDevice) => Promise<ApplicationSession>, member: ApplicationDevice): Promise<ApplicationSession> {
  const bundle = (await sa.exportControlSnapshot())!
  const thin = await open(member)
  expect(await thin.importControlSnapshot(bundle)).toBe(true)
  expect(thin.controlSnapshot).toBe('pending-verification')
  expect(thin.factIds('public').size).toBe(0)
  await thin.mergeFacts({...await sa.exportPublicControlFacts(),encryptedEnvelopes:[],retentions:[]})
  await expect.poll(()=>thin.controlSnapshot).toBeNull()
  return thin
}

/** The first envelope of `epoch` in `facts`. */
function encodeEnvelopeOf(facts: { readonly encryptedEnvelopes: readonly Uint8Array[] }, epoch: number): Uint8Array {
  return facts.encryptedEnvelopes.find(raw => decodeEncryptedEnvelope(raw).epoch === epoch)!
}

describe('backward key chain', () => {
  it("visible history: a member admitted at epoch 10 reads epoch 0 after verified control replay through the chain alone", async () => {
    const { sa, open } = await fixture()
    const epoch0 = await history(sa, 10)
    const m = await device()
    const before = sa.factIds('public').ids('')
    await (await sa.admitMember({ ...seed(m), reader: true, writer: false })).materialized()
    // Admission: one op carrying exactly one lockbox, for the current epoch.
    const admitted = (await sa.exportFactsById('public', sa.factIds('public').ids('').filter(id => !before.includes(id)))).publicOps
    expect(admitted).toHaveLength(1)
    const grant = decodeOperationCore(decodeSignedOperation(admitted[0]!).coreBytes).updates.find(u => u.topic === '$keys')!.input as { epochBoxes: Record<string, unknown> }
    expect(Object.keys(grant.epochBoxes)).toEqual(['10'])
    // `$keys` holds lockboxes for the current epoch only; every older epoch is a header + chain link.
    for (let ep = 0; ep < 10; ep++) {
      const entry = epochOf(sa, ep)
      expect(keyedMapKeys(entry.boxes)).toEqual([])  // the filler and the admin moved on to epoch 10
      expect(entry.activeMembers ?? []).toEqual([])
      expect(entry.boxesRef ?? entry.treeRef).toBeUndefined()
      if (ep > 0) expect(entry.prev).toMatchObject({ nonce: expect.stringMatching(/^[0-9a-f]{48}$/), ciphertext: expect.stringMatching(/^[0-9a-f]{98}$/) })
    }
    expect(keyedMapKeys(epochOf(sa, 10).boxes)).toContain(m.identity.publicKey)

    const thin = await snapshotBoot(sa, open, m)
    await expect.poll(() => thin.hasEpochKey(0)).toBe(true)
    for (let ep = 0; ep <= 10; ep++) expect(thin.groups.key('default', ep)).toEqual(sa.groups.key('default', ep))
    expect(await readEnvelope(thin, epoch0)).toMatchObject({ command: 'set', arguments: { key: 'n0', value: 'epoch-0 secret' } })
  })

  it("from-join history: the same member reads from its join epoch only", async () => {
    const { sa, open, filler } = await fixture({ history: 'from-join' })
    const epoch0 = await history(sa, 10)
    const m = await device()
    await (await sa.admitMember({ ...seed(m), reader: true, writer: false })).materialized()
    // The admission rotated into an unlinked epoch 11; epoch 10 keeps its holders' lockboxes.
    expect(sa.currentEpoch()).toBe(11)
    expect(epochOf(sa, 11).prev).toBeUndefined()
    expect(keyedMapKeys(epochOf(sa, 10).boxes)).toEqual([sa.identity.publicKey, filler.identity.publicKey].sort())
    const thin = await snapshotBoot(sa, open, m)
    await expect.poll(() => thin.hasEpochKey(11)).toBe(true)
    for (let ep = 0; ep <= 10; ep++) expect(thin.hasEpochKey(ep)).toBe(false)
    expect(await readEnvelope(thin, epoch0)).toBeNull()
  })

  it("from-join: the reducer refuses a chain link on a rotation that adds a recipient", async () => {
    const { sa } = await fixture({ history: 'from-join' })
    await (await sa.rotateEpoch()).operation.materialized()
    // A reader admitted without lockboxes, then a hand-built rotation that links and includes it.
    const m = await device()
    await (await sa.submit({ visibility: 'public', awaitMaterialized: true, updates: [memberUpdate({ ...seed(m), reader: true, writer: false })] })).materialized()
    const key = crypto.getRandomValues(new Uint8Array(32))
    const boxes = {
      [sa.identity.publicKey]: await hpkeSealEpochKey(sa.device.wrapKey.publicKey, key, sa.logId, 2),
      [m.identity.publicKey]: await hpkeSealEpochKey(m.wrapKey.publicKey, key, sa.logId, 2),
    }
    expect(sa.currentEpoch()).toBe(1)
    const rotation = (prev?: JsonValue) => ({
      topic: '$keys',
      input: { action: 'rotateGroupEpoch', epoch: 2, scopeLogId: sa.logId, suite: 'hpke-mlkem768-aes256gcm', keyCommitment: epochKeyCommitment(key), boxes, ...(prev === undefined ? {} : { prev }) } as unknown as JsonValue,
    })
    const linked = await (await sa.submit({ visibility: 'public', awaitMaterialized: true, updates: [rotation({ nonce: '00'.repeat(24), ciphertext: '00'.repeat(49) })] })).materialized()
    expect(linked).toMatchObject({ outcome: 'rejected', rejectionCode: 'history_from_join' })
    const unlinked = await (await sa.submit({ visibility: 'public', awaitMaterialized: true, updates: [rotation()] })).materialized()
    expect(unlinked.outcome).toBe('accepted')
  })

  it('a removed member keeps what it held and never derives the next epoch', async () => {
    const { sa, open } = await fixture()
    const m = await device()
    await (await sa.admitMember({ ...seed(m), reader: true, writer: true })).materialized()
    await history(sa, 3)
    const sm = await open(m)
    await sm.mergeFacts(await sa.exportFacts())
    await expect.poll(() => sm.hasEpochKey(3)).toBe(true)
    const atEpoch3 = encodeEnvelopeOf(await sa.exportFacts(), 3)
    await (await sa.removeMember(m.identity.publicKey)).materialized()
    expect(sa.currentEpoch()).toBe(4)
    await (await sa.command('set', { key: 'after', value: 'epoch-4 secret' })).materialized()
    const facts = await sa.exportFacts()
    await sm.mergeFacts(facts)
    // Epoch 4 links to 3 (the remaining members reach it) but names no key of the removed member.
    expect(epochOf(sa, 4).prev).toBeDefined()
    expect(keyedMapKeys(epochOf(sa, 4).boxes)).not.toContain(m.identity.publicKey)
    // Epoch 3 keeps only the removed member's box (it held that epoch already).
    expect(keyedMapKeys(epochOf(sa, 3).boxes)).toEqual([m.identity.publicKey])
    for (let ep = 0; ep <= 3; ep++) expect(sm.hasEpochKey(ep)).toBe(true)
    expect(sm.hasEpochKey(4)).toBe(false)
    const epoch4 = facts.encryptedEnvelopes.map(decodeEncryptedEnvelope).filter(e => e.epoch === 4)
    expect(epoch4.length).toBeGreaterThan(0)
    expect(sm.groups.key('default', 4)).toBeNull()
    expect(await readEnvelope(sm, encodeEnvelopeOf(facts, 4))).toBeNull()
    expect(await readEnvelope(sm, atEpoch3)).not.toBeNull()
  })

  it('concurrent rotations converge: the loser is rejected, its pending op rewrapped, and the chain reaches every epoch', async () => {
    const { sa, second, open } = await fixture(undefined, true)
    const sb = await open(second, true)
    await (await sa.command('set', { key: 'base', value: 0 })).materialized()
    await sb.mergeFacts(await sa.exportFacts())
    // Both administrators rotate to epoch 1 offline; A's (earlier) rotation wins in canonical order.
    const t = BigInt(Date.now()) + 1_000n
    await (await sa.rotateEpoch({ authorTimestampMs: t })).operation.materialized()
    await (await sa.command('set', { key: 'from-a', value: 1 }, { authorTimestampMs: t + 50n })).materialized()
    await (await sb.rotateEpoch({ authorTimestampMs: t + 100n })).operation.materialized()
    await (await sb.command('set', { key: 'from-b', value: 2 }, { authorTimestampMs: t + 200n })).materialized()
    await sb.mergeFacts(await sa.exportFacts())
    await sa.mergeFacts(await sb.exportFacts())
    await sb.mergeFacts(await sa.exportFacts())
    expect(sa.currentEpoch()).toBe(1)
    expect(sb.groups.key('default', 1)).toEqual(sa.groups.key('default', 1))
    expect(sa.partitionRoots().public).toEqual(sb.partitionRoots().public)
    await expect.poll(async () => (await sa.query('notes', { query: "get", arguments: { key: 'from-b' } }) as { value?: unknown } | null)?.value).toBe(2)
    // One more linked rotation by B, then a member admitted at epoch 2 reads both branches' notes.
    await (await sb.rotateEpoch({ authorTimestampMs: t + 300n })).operation.materialized()
    await sa.mergeFacts(await sb.exportFacts())
    expect(epochOf(sa, 2).prev).toBeDefined()
    const m = await device()
    await (await sa.admitMember({ ...seed(m), reader: true, writer: false, authorTimestampMs: t + 400n })).materialized()
    const thin = await snapshotBoot(sa, open, m)
    await expect.poll(() => thin.hasEpochKey(2)).toBe(true)
    await expect.poll(() => thin.hasEpochKey(0)).toBe(true)
    const facts = await sa.exportFacts()
    const values = await Promise.all(facts.encryptedEnvelopes.map(env => readEnvelope(thin, env)))
    expect(values).toEqual(expect.arrayContaining([
      expect.objectContaining({ command: 'set', arguments: expect.objectContaining({ key: 'base' }) }),
      expect.objectContaining({ command: 'set', arguments: expect.objectContaining({ key: 'from-a' }) }),
      expect.objectContaining({ command: 'set', arguments: expect.objectContaining({ key: 'from-b' }) }),
    ]))
    expect(values.every(v => v !== null)).toBe(true)
  })

  it('private groups chain their epochs; a from-join private group admits with an unlinked rotation', async () => {
    const registry = 'secrets'
    const admin = await device()
    const bob = await device()
    const created = await createLogGenesis({
      creator: { ...seed(admin), reader: true, writer: true, administrator: true },
      members: [{ ...seed(bob), reader: true, writer: true }],
      privateLog: true,
      topics: { [registry]: { module: 'chronolog/groups', export: 'privateGroups' } },
    })
    const sa = await createApplicationSession({ device: admin, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
    const sb = await createApplicationSession({ device: bob, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
    closes.push(() => sa.close(), () => sb.close())
    for (const [id, history] of [['visible-g', 'visible'], ['joined-g', 'from-join']] as const) {
      await (await sa.groups.create({ registry, id, members: [], history })).operation.materialized()
      const old = await sa.groups.seal(id, { epoch: 0 }, { registry })
      await (await sa.groups.rotate(id, { registry })).operation.materialized()
      await (await sa.groups.rotate(id, { registry })).operation.materialized()
      await (await sa.groups.addMember(id, bob.identity.publicKey, { registry })).materialized()
      await sb.mergeFacts(await sa.exportFacts())
      const state = sa.groups.get(id, { registry })!
      if (history === 'visible') {
        expect(state.currentEpoch).toBe(2)
        expect(keyedMapKeys(state.epochs['0']!.boxes)).toEqual([])
        await expect.poll(() => sb.groups.hasKey(id, 0, { registry })).toBe(true)
        expect(await sb.groups.unseal(old)).toEqual({ epoch: 0 })
      } else {
        expect(state.currentEpoch).toBe(3)
        expect(state.epochs['3']!.prev).toBeUndefined()
        await expect.poll(() => sb.groups.hasKey(id, 3, { registry })).toBe(true)
        expect(sb.groups.hasKey(id, 2, { registry })).toBe(false)
        expect(await sb.groups.unseal(old)).toBeNull()
      }
    }
  })
})
