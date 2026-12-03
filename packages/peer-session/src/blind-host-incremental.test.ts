import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore, encodeCasNode, hashCasNode } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { openBlindHostControl, replayBlindHostControl } from './blind-host.js'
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

describe('BlindHostControl (incremental blind-host control replica)', () => {
  it('folds only new ops per push, reports outcomes, and matches the one-shot replay', async () => {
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
    const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => host.dispose())

    const pushes: Uint8Array[][] = []
    let held = 0
    for (let i = 0; i < 4; i++) {
      const m = await member()
      await (await session.admitMember({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, writer: true, authorTimestampMs: BigInt(1_000 + i) })).materialized()
      const all = (await session.exportPublicControlFacts()).publicOps
      pushes.push(all.slice(held))
      held = all.length
    }
    let last: Awaited<ReturnType<typeof host.apply>> | undefined
    for (const push of pushes) {
      last = await host.apply({ publicOps: push.map(input) })
      // Each push re-evaluates only its own (appended) ops.
      expect(last.replayed).toBe(push.length)
      for (const raw of push) expect(last.outcomes.get(bytesToHex(input(raw).opId))?.outcome).toBe('accepted')
    }
    const control = await session.exportPublicControlFacts()
    const oneShot = await replayBlindHostControl({ genesis: created.genesis, publicOps: control.publicOps.map(input), publicCasNodes: control.casNodes })
    expect(last?.stateRoot).toBe(oneShot.stateRoot)
    expect(last?.historyDigest).toBe(oneShot.historyDigest)
    expect(host.fingerprint).toBe(last?.fingerprint)
    expect((await host.summary()).roster).toEqual(oneShot.roster)
    // The cheap roster read matches the summary's, and tracks the admission decision.
    expect(await host.roster()).toEqual(oneShot.roster)
    expect(host.admission).not.toBeNull()
    // Quota cleanup can drop unused transferred nodes, while live reducer dependencies remain
    // protected. Re-adding the same graph leaves the control replay unchanged.
    const given = created.casNodes.map(n => n.hash)
    const unusedBytes = encodeCasNode(utf8('unused quota candidate'))
    const unusedHash = hashCasNode(unusedBytes)
    await host.addCasNodes([{ hash: unusedHash, bytes: unusedBytes }])
    expect(await host.dropCasNodes([...given, unusedHash, 'f'.repeat(64)])).toBe(1)
    expect(await host.dropCasNodes(given)).toBe(0)
    await host.addCasNodes(created.casNodes)
    expect((await host.retract([])).fingerprint).toBe(last?.fingerprint)

    // A forged op (not signed by an administrator's authority) is rejected in the same pass, and
    // the host can retract it to return to the previous fingerprint.
    const outsider = await member()
    const intruder: ApplicationSession = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: outsider.identity, managedWrapKey: outsider.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes,
    })
    closes.push(() => intruder.close())
    await intruder.mergeFacts({ publicOps: control.publicOps, encryptedEnvelopes: [], casNodes: control.casNodes, retentions: [], evidence: [] })
    const before = host.fingerprint
    await intruder.submit({
      visibility: 'public',
      updates: [{ topic: '$admission', input: { action: 'setMember', member: { publicKey: outsider.identity.publicKey, reader: true, writer: true, administrator: true, publisher: false } } }],
      authorTimestampMs: 9_000n,
    }).catch(() => undefined)
    const forged = (await intruder.exportPublicControlFacts()).publicOps.filter(raw => !control.publicOps.some(c => bytesToHex(c) === bytesToHex(raw)))
    expect(forged.length).toBe(1)
    const pushed = await host.apply({ publicOps: forged.map(input) })
    const forgedId = bytesToHex(input(forged[0]!).opId)
    expect(pushed.outcomes.get(forgedId)?.outcome).toBe('rejected')
    expect(pushed.replayed).toBe(1)
    const retracted = await host.retract([forgedId])
    expect(retracted.fingerprint).toBe(before)
  })
})
