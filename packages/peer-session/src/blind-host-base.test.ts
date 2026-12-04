/**
 * A blind host replaying from an accepted control state (`BlindHostControlOptions.base`): it needs
 * none of the ops the state covers, folds later ops on top of it, parks a late op before it, and
 * roots only the state plus later ops for GC, so a lockbox set the key chain pruned is collectable.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { bytesToHex } from '@chronolog/canonical'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair } from './wrap-keys.js'
import { openBlindHostControl, replayBlindHostControl, type BlindHostControl } from './blind-host.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const input = (raw: Uint8Array) => {
  const signed = decodeSignedOperation(raw)
  return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes), verified: true as const }
}

async function member() {
  const identity = await createSigningIdentity()
  const wrap = await createWrapKeyPair()
  return { publicKey: identity.publicKey, wrapKey: wrap.publicKey, }
}

async function page() {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    privateLog: true,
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

describe('BlindHostControl requires original history', () => {
  it('serialized state cannot bootstrap without originals and exact originals reproduce cold state', async () => {
    const {session,created}=await page()
    await (await session.admitMember({...(await member()),reader:true})).materialized()
    const facts=await session.exportPublicControlFacts(),ops=facts.publicOps.map(input)
    const source=await open({genesis:created.genesis,publicCasNodes:facts.casNodes})
    await source.apply({publicOps:ops,evidence:facts.evidence})
    const state=await source.exportState()
    const withoutHistory=await open({genesis:created.genesis,publicCasNodes:facts.casNodes,restore:{state,publicOps:[]}})
    expect((await withoutHistory.summary()).publicPartition).not.toEqual((await source.summary()).publicPartition)
    const restored=await open({genesis:created.genesis,publicCasNodes:facts.casNodes,restore:{state,publicOps:ops,evidence:facts.evidence}})
    expect((await restored.summary()).publicPartition).toEqual((await source.summary()).publicPartition)
    const before=new Set(session.factIds('public').ids(''))
    await (await session.admitMember({...(await member()),reader:true,authorTimestampMs:1n})).materialized()
    const all=await session.exportPublicControlFacts()
    const late=all.publicOps.map(input).filter(op=>!before.has(bytesToHex(op.opId)))
    await restored.apply({publicOps:late,publicCasNodes:all.casNodes,evidence:all.evidence})
    const reference=await replayBlindHostControl({genesis:created.genesis,publicOps:all.publicOps.map(input),publicCasNodes:all.casNodes,evidence:all.evidence})
    expect((await restored.summary()).publicPartition).toEqual(reference.publicPartition)
  })
  it('rejects the retired raw CAS state-base option at the JavaScript boundary', async () => {
    const {created}=await page()
    await expect(openBlindHostControl({genesis:created.genesis,...{base:`cas:sha256-${'ab'.repeat(32)}`}})).rejects.toThrow('BLIND_HOST_STATE_BASE_UNSUPPORTED')
  })
})
