/**
 * Superseded admission evidence is pruned: a signer's later checkpoint contains its earlier ones,
 * so replicas keep only the latest body (the older digests stay held ids for sync), a reopen
 * re-evaluates one record, and each new frontier closes from the admitted state plus its suffix.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { decodeDerivationNode, derivationInput, MemoryBytesStore, parseCasRef, type BytesStore } from '@chronolog/records'
import { evidenceDigest, type AdmissionCheckpointPayload, type AdmissionEvidence } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

describe('superseded admission evidence', () => {
  it('keeps only the latest checkpoint body, survives a reopen, and closes each frontier from the admitted state', async () => {
    const store: BytesStore = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const created = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      admissionSchedule: [{ effectiveAfterMs: 0, policy: { kind: 'signed-frontier', signer: device.identity.publicKey } }],
      imports: { counter: 'export default { reduce(state) { return { ok: true, state: state + 1 }; } };' },
      topics: { counter: { module: 'counter', initialState: 0 } },
    })
    const open = async (): Promise<ApplicationSession> => {
      const dev = await openApplicationDevice({ store })
      const session = await createApplicationSession({ device: dev, genesis: created.genesisBytes, casNodes: created.casNodes })
      closes.push(() => session.close())
      return session
    }
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    const checkpoints: AdmissionEvidence[] = []
    for (let round = 0; round < 4; round++) {
      for (let i = 0; i < 5; i++) {
        await (await session.submit({ authorTimestampMs: BigInt(round * 100 + i + 1), updates: [{ topic: 'counter', input: null }] })).materialized()
      }
      const { evidence } = await session.admission.createCheckpoint({ throughMs: BigInt(round * 100 + 50) })
      checkpoints.push(evidence)
      expect((await session.exportFacts()).evidence).toEqual([evidence])
      const payload = evidence.payload as AdmissionCheckpointPayload
      const drv = decodeDerivationNode((await session.cas.get(parseCasRef(payload.derivation.drvRef), 'public'))!.bytes)
      // After the first frontier, a step is the admitted state plus its own suffix, not a history base.
      if (round > 0) {
        expect(derivationInput(drv, 'state')).toMatch(/^cas:sha256-/u)
        expect(derivationInput(drv, 'base')).toBeUndefined()
      }
    }
    const status = session.admission.status()
    expect(status.closedThroughMs).toBe(350n)
    expect(status.includedOpIds.size).toBe(20)
    expect(status.latestCheckpoint).toEqual(checkpoints.at(-1))
    const held = session.factIds('public')
    for (const ev of checkpoints) expect(held.has(await evidenceDigest(ev))).toBe(true)
    expect(session.topic('counter')).toBe(20)
    // An older record a peer still offers is not taken back.
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [checkpoints[0]!] })
    expect((await session.exportFacts()).evidence).toEqual([checkpoints.at(-1)])
    await session.close()

    const reopened = await open()
    await expect.poll(() => reopened.admission.status().closedThroughMs).toBe(350n)
    expect(reopened.admission.status().includedOpIds.size).toBe(20)
    expect((await reopened.exportFacts()).evidence).toEqual([checkpoints.at(-1)])
    for (const ev of checkpoints) expect(reopened.factIds('public').has(await evidenceDigest(ev))).toBe(true)
    expect(reopened.topic('counter')).toBe(20)
  }, 120_000)
})
