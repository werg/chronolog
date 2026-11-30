/**
 * A blind host replaying from an accepted control state (`BlindHostControlOptions.base`): it needs
 * none of the ops the state covers, folds later ops on top of it, parks a late op before it, and
 * roots only the state plus later ops for GC, so a lockbox set the key chain pruned is collectable.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { bytesToHex } from '@chronolog/canonical'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createPqWrapKeyPair, createWrapKeyPair } from './wrap-keys.js'
import { controlStateBaseFromBundle, openBlindHostControl, replayBlindHostControl, type BlindHostControl } from './blind-host.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const input = (raw: Uint8Array) => {
  const signed = decodeSignedOperation(raw)
  return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes), verified: true as const }
}

async function member() {
  const identity = await createSigningIdentity()
  const wrap = await createWrapKeyPair()
  return { publicKey: identity.publicKey, wrapKey: wrap.publicKey, pqWrapKey: createPqWrapKeyPair().publicKey }
}

type Epoch = { readonly boxesRef?: string }
const epochOf = (session: ApplicationSession, epoch: number): Epoch =>
  (session.topic('$keys') as { groups: { default: { epochs: Record<string, Epoch> } } }).groups.default.epochs[String(epoch)]!

async function page() {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, ...(device.pqWrapKey ? { pqWrapKey: device.pqWrapKey.publicKey } : {}), reader: true, writer: true, administrator: true },
    privateLog: true,
    snapshotTrust: 'administrators',
    topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
  })
  const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
  closes.push(() => session.close())
  return { session, created }
}

const open = async (options: Parameters<typeof openBlindHostControl>[0]): Promise<BlindHostControl> => {
  const host = await openBlindHostControl(options)
  closes.push(async () => host.dispose())
  return host
}

describe('BlindHostControl from an accepted control state', () => {
  it('folds later ops on the base, parks a late earlier op, and stops rooting a pruned lockbox set', async () => {
    const { session, created } = await page()
    // Enough PQ members that each rotation writes a CAS lockbox set (`boxesRef`).
    for (let i = 0; i < 16; i++) expect((await (await session.admitMember({ ...(await member()), reader: true })).materialized()).outcome).toBe('accepted')
    await (await session.rotateEpoch()).operation.materialized()
    const oldSet = epochOf(session, 1).boxesRef!
    expect(oldSet).toMatch(/^cas:sha256-/)
    await (await session.rotateEpoch()).operation.materialized()
    // The linked rotation pruned epoch 1: `$keys` no longer names its lockbox set.
    expect(epochOf(session, 1).boxesRef).toBeUndefined()
    const currentSet = epochOf(session, 2).boxesRef!
    const covered = await session.exportPublicControlFacts()
    const coveredOps = covered.publicOps.map(input)

    // From genesis, the op that wrote the old set roots it forever.
    const full = await replayBlindHostControl({ genesis: created.genesis, publicOps: coveredOps, publicCasNodes: covered.casNodes })
    expect(full.referencedCasHashes.has(parseCasRef(oldSet))).toBe(true)

    // The host's own replica exports its state as a base; a new replica opens from it with no ops.
    const genesisHost = await open({ genesis: created.genesis, publicCasNodes: covered.casNodes })
    await genesisHost.apply({ publicOps: coveredOps })
    const base = await genesisHost.exportStateBase()
    const fromOwn = await open({ genesis: created.genesis, publicCasNodes: [...covered.casNodes, ...base.nodes], base: base.ref })
    expect(fromOwn.base).toBe(base.ref)
    expect(fromOwn.fingerprint).not.toBe('')

    // An accepted control bundle is a base too.
    const fromBundle = await controlStateBaseFromBundle({ genesis: created.genesis, bundle: (await session.exportControlSnapshot())!, publicCasNodes: covered.casNodes })
    const host = await open({ genesis: created.genesis, publicCasNodes: [...covered.casNodes, ...fromBundle.nodes], base: fromBundle.ref })

    // A later admission folds on top of the base and matches a full replay.
    const before = new Set(session.factIds('public').ids(''))
    await (await session.admitMember({ ...(await member()), reader: true })).materialized()
    const later = await session.exportFactsById('public', session.factIds('public').ids('').filter(id => !before.has(id)))
    const laterOps = later.publicOps.map(input)
    const laterCas = (await session.exportPublicControlFacts()).casNodes
    for (const replica of [host, fromOwn]) {
      const applied = await replica.apply({ publicOps: laterOps, publicCasNodes: laterCas })
      expect([...applied.outcomes.values()].map(o => o.outcome)).toEqual(laterOps.map(() => 'accepted'))
      expect(applied.pendingDependencies).toEqual([])
    }
    const all = await session.exportPublicControlFacts()
    const reference = await replayBlindHostControl({ genesis: created.genesis, publicOps: all.publicOps.map(input), publicCasNodes: all.casNodes })
    const summary = await host.summary()
    expect(summary.publicPartition).toEqual(reference.publicPartition)
    expect(summary.roster).toEqual(reference.roster)
    expect((await fromOwn.summary()).publicPartition).toEqual(reference.publicPartition)

    // GC: the base and the later ops are roots; the pruned set is not, the current one is.
    expect(reference.referencedCasHashes.has(parseCasRef(oldSet))).toBe(true)
    expect(summary.referencedCasHashes.has(parseCasRef(oldSet))).toBe(false)
    expect(summary.referencedCasHashes.has(parseCasRef(currentSet))).toBe(true)
    expect(summary.referencedCasHashes.has(parseCasRef(fromBundle.ref))).toBe(true)
    // Dropping it changes nothing: the replica never needs it again.
    const unreferenced = [...reference.referencedCasHashes].filter(hash => !summary.referencedCasHashes.has(hash))
    expect(unreferenced).toContain(parseCasRef(oldSet))
    await host.dropCasNodes(unreferenced)
    const after = await host.retract([])
    expect(after.pendingDependencies).toEqual([])
    expect((await host.summary()).publicPartition).toEqual(reference.publicPartition)

    // An op that sorts before the base and that it does not cover is parked, not folded.
    const beforeLate = new Set(session.factIds('public').ids(''))
    await (await session.admitMember({ ...(await member()), reader: true, authorTimestampMs: 1n })).materialized()
    const lateIds = session.factIds('public').ids('').filter(id => !beforeLate.has(id))
    const lateOps = (await session.exportFactsById('public', lateIds)).publicOps.map(input)
    const parked = await host.apply({ publicOps: lateOps, publicCasNodes: (await session.exportPublicControlFacts()).casNodes })
    for (const op of lateOps) expect(parked.pendingDependencies).toContain(`history/${bytesToHex(op.opId)}`)
  }, 300_000)

  it('refuses a base that is not an accepted control state', async () => {
    const { created } = await page()
    await expect(openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes, base: `cas:sha256-${'ab'.repeat(32)}` })).rejects.toThrow('BLIND_HOST_BASE_INVALID')
    await expect(controlStateBaseFromBundle({ genesis: created.genesis, bundle: new Uint8Array([1, 2, 3]) })).rejects.toThrow('BLIND_HOST_BASE_INVALID')
  })
})
