import { afterEach, expect, it, vi } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateXWingKeyPair } from '@chronolog/crypto'
import type { AdmissionEvidence } from '@chronolog/authority'
import { generateSigningKeyPair, genesisLogId, signOperationCore, verifySignedOperation, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createObservationCertificate, putObservationCertificate } from '../../materializer/src/observations.js'
import { observationContextKey, VerifiedObservationContext } from '../../materializer/src/observation-context.js'
import { observationVerificationBudget } from '../../materializer/src/observation-limits.js'
import { SessionObservations } from '../../peer-session/src/observations.js'

afterEach(() => vi.restoreAllMocks())

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const administrator = await generateSigningKeyPair()
  const publicKey = bytesToHex(administrator.publicKeyBytes)
  const wrapKey = bytesToHex(generateXWingKeyPair(new Uint8Array(32).fill(84)).publicKey)
  const genesis = await createDeviceRegistryGenesis({ cas, administrator: publicKey, salt: new Uint8Array(16).fill(85) })
  const logId = bytesToHex(genesisLogId(genesis))
  const projection = { kind: 'device-authorized' as const, target: '12'.repeat(32), publicKey, wrapKey }
  const other = { ...projection, target: '34'.repeat(32) }
  const signed = await Promise.all(['add', 'remove'].map((action, index) => {
    const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: administrator.publicKeyBytes,
      authorTimestampMs: BigInt(index + 1), operationId: action, nonce: new Uint8Array(16), visibility: 'public',
      updates: [{ topic: 'devices', input: { action, target: projection.target, publicKey, ...(action === 'add' ? { wrapKey } : {}) } }] }
    return signOperationCore(core, administrator.privateKey)
  }))
  const inputs = await Promise.all(signed.map(verifySignedOperation))
  const history = new Map(inputs.map((input, index) => [bytesToHex(input.opId), signed[index]!]))
  const oldReplay = await createReplayCheckpoint({ genesis, cas, inputs: inputs.slice(0, 1), signedOperation: async id => history.get(id) ?? null })
  const old = await createObservationCertificate(oldReplay.derivation, projection, { cas })
  const oldOther = await createObservationCertificate(oldReplay.derivation, other, { cas })
  const evidence: AdmissionEvidence[] = []
  const keep = async (certificate: Parameters<typeof putObservationCertificate>[1]) => {
    const ref = await putObservationCertificate(cas, certificate)
    evidence.push({ kind: 'observation', payload: { logId, certificate: ref }, data: null })
    return ref
  }
  const unused = async (): Promise<never> => { throw new Error('Unexpected authoring during evidence reconciliation') }
  const service = new SessionObservations({ logId, genesis, cas, evidence: () => evidence,
    sandboxOptions: () => ({}), publicOperations: async () => [], requiredCoverage: () => [], flush: async () => {},
    session: { submit: unused, updateReducers: unused, query: unused, topic: () => null,
      recordKeyExposures: unused, admitMember: unused, rotateEpoch: unused,
      mergeFacts: async facts => { evidence.push(...facts.evidence) } },
  })
  return { cas, genesis, logId, projection, other, inputs, history, old, oldOther, evidence, keep, service }
}

it('strictly verifies settled evidence once per reconciliation without replaying it for each projection', async () => {
  const f = await fixture()
  const refs = [await f.keep(f.old), await f.keep(f.oldOther)]
  // A false assertion with identical coverage must still be rejected before the
  // cheap sufficiency decision; it cannot become a competing verified result.
  const forged = await f.keep({ ...f.old, result: { present: true, value: false } })
  const get = vi.spyOn(f.cas, 'get')
  for (let repeat = 0; repeat < 2; repeat++) {
    get.mockClear()
    expect(await f.service.reconcile()).toEqual({ reconciled: 0, pending: 0 })
    for (const ref of [...refs, forged]) {
      const reads = get.mock.calls.filter(([hash]) => hash === parseCasRef(ref)).length
      expect(reads).toBeGreaterThan(0)
      expect(reads).toBeLessThanOrEqual(2)
    }
    expect(f.evidence).toHaveLength(3)
  }
})

it('reconciles an older projection when another verified projection learns a real removal', async () => {
  const f = await fixture()
  await f.keep(f.old)
  const replay = await createReplayCheckpoint({ genesis: f.genesis, cas: f.cas, inputs: f.inputs, signedOperation: async id => f.history.get(id) ?? null })
  const newer = await createObservationCertificate(replay.derivation, f.other, { cas: f.cas })
  expect(newer.result).toEqual({ present: true, value: false })
  await f.keep(newer)
  const refs = () => f.evidence.map(item => (item.payload as { certificate: string }).certificate)
  const options = { cas: f.cas, fuelBudget: observationVerificationBudget(f.genesis.limits.maxFuel), maxMemoryBytes: 16 * 1024 * 1024 }
  const key = observationContextKey(f.logId, f.projection)
  expect((await VerifiedObservationContext.verify(refs(), options)).values[key]).toMatchObject({ status: 'reconciling', result: null })
  expect(await f.service.reconcile()).toEqual({ reconciled: 1, pending: 0 })
  const settled = await VerifiedObservationContext.verify(refs(), options)
  expect(settled.values[key]).toMatchObject({ status: 'verified', result: { present: true, value: false } })
  expect(await f.service.reconcile()).toEqual({ reconciled: 0, pending: 0 })
  expect(f.evidence).toHaveLength(3)
})
