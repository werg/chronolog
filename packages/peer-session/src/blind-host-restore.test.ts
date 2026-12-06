import { afterEach, describe, expect, it } from 'vitest'

import { decodeCasNode, hashCasNode, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { openBlindHostControl, replayBlindHostControl, type BlindHostControl } from './blind-host.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const input = (raw: Uint8Array) => {
  const signed = decodeSignedOperation(raw)
  return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes), verified: true as const }
}

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

async function roots(host: BlindHostControl) {
  const s = await host.summary()
  return { stateRoot: s.stateRoot, historyDigest: s.historyDigest, executionState: s.executionState, fingerprint: host.fingerprint, roster: s.roster, outcomes: s.outcomes.map(o => [o.opId, o.outcome, o.rejectionCode]) }
}

describe('BlindHostControl exportState / restore', () => {
  it('checks saved state against original history and fully replays newer or late operations', async () => {
    const a = await member()
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      topics: { notes: { module: 'chronolog/reducer' } },
    })
    const session: ApplicationSession = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: a.identity, managedWrapKey: a.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]),
    })
    closes.push(() => session.close())
    const admit = async (ts: number) => {
      const m = await member()
      await (await session.admitMember({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, writer: true, authorTimestampMs: BigInt(ts) })).materialized()
    }
    for (let i = 0; i < 6; i++) await admit(1_000 + i * 10)
    const firstOps = (await session.exportPublicControlFacts()).publicOps.map(input)

    const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => host.dispose())
    await host.apply({ publicOps: firstOps })
    const saved = await host.exportState()
    const before = await roots(host)
    const executionRoot = parseCasRef(before.executionState.public!)
    expect(created.casNodes.some(node => node.hash === executionRoot)).toBe(false)
    const executionBytes = (await host.readPublicCas(executionRoot))!
    expect(hashCasNode(executionBytes)).toBe(executionRoot)
    // Every computed child can be fetched independently; no caller decodes the opaque saved
    // replica frame or needs to receive the whole graph with the snapshot header.
    const pending = [executionRoot], visited = new Set<string>()
    for (let index = 0; index < pending.length; index++) {
      const hash = pending[index]!
      if (visited.has(hash)) continue
      visited.add(hash)
      const bytes = (await host.readPublicCas(hash))!
      expect(hashCasNode(bytes)).toBe(hash)
      pending.push(...decodeCasNode(bytes).links)
    }
    // The descriptor and its op and handle maps (each one leaf at this size, chronolog-cas-map/v1).
    expect(visited.size).toBeGreaterThanOrEqual(3)
    expect(await host.readPublicCas('00'.repeat(32))).toBeNull()
    await expect(host.readPublicCas('../private')).rejects.toThrow('CAS_HASH_INVALID')

    // Even an exact candidate is checked by independently replaying every original.
    resetPerfCounters()
    const same = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes, restore: { state: saved, publicOps: firstOps } })
    closes.push(async () => same.dispose())
    expect(same.restored).toEqual({ resumed: true, replayed: 0 })
    // replayed counts only the final fold after candidate verification, not the verification work.
    expect(perfCounters()['vm.reduce'] ?? 0).toBeGreaterThanOrEqual(firstOps.length)
    expect(await roots(same)).toEqual(before)
    expect(await same.readPublicCas(executionRoot)).toEqual(executionBytes)

    // A candidate without the new suffix cannot supply state: replay the full signed input set.
    await admit(2_000)
    await admit(2_010)
    const newer = (await session.exportPublicControlFacts()).publicOps.map(input)
    const resumed = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes, restore: { state: saved, publicOps: newer } })
    closes.push(async () => resumed.dispose())
    expect(resumed.restored).toEqual({ resumed: false, replayed: newer.length })
    const full = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => full.dispose())
    await full.apply({ publicOps: newer })
    expect(await roots(resumed)).toEqual(await roots(full))
    const oneShot = await replayBlindHostControl({ genesis: created.genesis, publicOps: newer, publicCasNodes: created.casNodes })
    expect((await roots(resumed)).stateRoot).toBe(oneShot.stateRoot)
    expect((await roots(resumed)).historyDigest).toBe(oneShot.historyDigest)

    // A late op sorting before the saved state's last op, which the state does not cover: the
    // replica rebuilds, and still equals a full replay.
    await admit(1_005)
    const withLate = (await session.exportPublicControlFacts()).publicOps.map(input)
    const late = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes, restore: { state: saved, publicOps: withLate } })
    closes.push(async () => late.dispose())
    expect(late.restored?.replayed).toBe(withLate.length)
    const fullLate = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => fullLate.dispose())
    await fullLate.apply({ publicOps: withLate })
    expect(await roots(late)).toEqual(await roots(fullLate))

    // Unusable states rebuild from genesis: a covered op missing, another log, garbage bytes.
    const missing = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes, restore: { state: saved, publicOps: firstOps.slice(1) } })
    closes.push(async () => missing.dispose())
    expect(missing.restored?.resumed).toBe(false)
    const fullMissing = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => fullMissing.dispose())
    await fullMissing.apply({ publicOps: firstOps.slice(1) })
    expect(await roots(missing)).toEqual(await roots(fullMissing))
    const other = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
    })
    const foreign = await openBlindHostControl({ genesis: other.genesis, publicCasNodes: other.casNodes, restore: { state: saved, publicOps: [] } })
    closes.push(async () => foreign.dispose())
    expect(foreign.restored?.resumed).toBe(false)
    const garbage = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes, restore: { state: new Uint8Array([0, 0, 0, 9, 1, 2]), publicOps: firstOps } })
    closes.push(async () => garbage.dispose())
    expect(garbage.restored?.resumed).toBe(false)
    expect(await roots(garbage)).toEqual(before)
  })
})
