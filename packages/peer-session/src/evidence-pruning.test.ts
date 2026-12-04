/**
 * Superseded admission evidence is pruned: a signer's later checkpoint contains its earlier ones,
 * so replicas keep only the latest body (the older digests stay held ids for sync), a reopen
 * re-evaluates one record, and every frontier retains independently replayable original history.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { decodeDerivationNode, derivationInput, MemoryBytesStore, parseCasRef, type BytesStore } from '@chronolog/records'
import { readReplayHistoryHeaders } from '../../materializer/src/history.js'
import { evidenceDigest, type AdmissionCheckpointPayload, type AdmissionEvidence } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import { createHttpSyncHandler, type BlindSyncStore } from './http-sync.js'
import { connectHttpSync, httpSyncFactId } from './http-sync-link.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

describe('superseded admission evidence', () => {
  it('keeps only the latest checkpoint body, survives a reopen, and closes each frontier with independently replayable original history', async () => {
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
      // A checkpoint selects history; neither its signer nor a raw state input proves
      // computation. Each derivation keeps the complete original history available.
      expect(derivationInput(drv, 'state')).toBeUndefined()
      const history = derivationInput(drv, 'history')
      expect(history).toMatch(/^cas:sha256-/u)
      const originals = await readReplayHistoryHeaders(session.cas, history!, 'public')
      expect(originals).toHaveLength((round + 1) * 5)
      expect(new Set(originals.map(op => op.opId)).size).toBe(originals.length)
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

    // A host that keeps only the newest checkpoint (as Tendriller's does) never holds the older
    // digests, and this replica can no longer produce their bodies: the control scope still
    // converges (chaos open seed 2: a visitor that saw an earlier close stayed "Syncing…").
    const control = new Map<string, Uint8Array>(), hostCas = new Map<string, Uint8Array>()
    const host: BlindSyncStore = {
      listIds: scope => Promise.resolve(scope === 'control' ? [...control.keys()] : []),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => control.has(id) ? [{ id, bytes: control.get(id)! }] : [])),
      async putFacts(scope, items, casPush) {
        let accepted = 0
        for (const item of items) if (scope === 'control' && await httpSyncFactId(scope, item.bytes) === item.id && !control.has(item.id)) { control.set(item.id, item.bytes); accepted++ }
        for (const node of casPush) hostCas.set(node.hash, node.bytes)
        return { accepted }
      },
      getCasNodes: (_scope, hashes) => Promise.resolve(hashes.flatMap(hash => hostCas.has(hash) ? [{ hash, bytes: hostCas.get(hash)! }] : [])),
    }
    const handler = createHttpSyncHandler({ store: host })
    const link = connectHttpSync(reopened, { baseUrl: 'https://host.example', intervalMs: 0, fetch: (input, init) => handler(new Request(input, init)) })
    try {
      expect((await link.synchronize()).control.converged).toBe(true)
      expect(control.has(await evidenceDigest(checkpoints.at(-1)!))).toBe(true)
      for (const ev of checkpoints.slice(0, -1)) expect(control.has(await evidenceDigest(ev))).toBe(false)
      expect((await link.synchronize()).control).toMatchObject({ converged: true, pushed: 0, pulled: 0 })
    } finally { link.close() }
  }, 120_000)
})
