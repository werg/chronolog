import { expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { generateXWingKeyPair } from '@chronolog/crypto'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, genesisLogId, signOperationCore, verifySignedOperation, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createObservationCertificate, putObservationCertificate, verifyObservationCertificate } from '../../materializer/src/observations.js'
import { VerifiedObservationContext, observationContextKey } from '../../materializer/src/observation-context.js'
import { TopicKernel } from '../../materializer/src/kernel.js'
import { verifyProofObservation } from '../../materializer/src/observation-proof-verifier.js'
import { unsupportedDeviceProofFixture } from './unsupported-device-proof-fixture.js'

it('feeds a real ML-DSA/X-Wing registry through strict replay and deterministic ctx.observe', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const administrator = await generateSigningKeyPair(), author = await generateSigningKeyPair()
  const wrap = generateXWingKeyPair(new Uint8Array(32).fill(91))
  const genesis = await createDeviceRegistryGenesis({ cas, administrator: bytesToHex(administrator.publicKeyBytes), salt: new Uint8Array(16).fill(90) })
  const projection = { kind: 'device-authorized' as const, target: '12'.repeat(32), publicKey: bytesToHex(author.publicKeyBytes), wrapKey: bytesToHex(wrap.publicKey) }
  const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: administrator.publicKeyBytes,
    authorTimestampMs: 1n, operationId: 'allow-device', nonce: new Uint8Array(16), visibility: 'public',
    updates: [{ topic: 'devices', input: { action: 'add', target: projection.target, publicKey: projection.publicKey, wrapKey: projection.wrapKey } }] }
  const signed = await signOperationCore(core, administrator.privateKey)
  const verified = await verifySignedOperation(signed)
  const replay = await createReplayCheckpoint({ genesis, cas, inputs: [verified], signedOperation: async id => id === bytesToHex(verified.opId) ? signed : null })
  const certificate = await createObservationCertificate(replay.derivation, projection, { cas })
  expect((await verifyObservationCertificate(certificate, { cas })).assurance).toBe('replayed-from-genesis')
  const ref = await putObservationCertificate(cas, certificate)
  const verify = { cas, fuelBudget: 8000000, maxMemoryBytes: 64 * 1024 * 1024 }
  const context = await VerifiedObservationContext.verify([ref], verify)
  const source = bytesToHex(genesisLogId(genesis))
  expect(context.values[observationContextKey(source, projection)]).toMatchObject({
    status: 'verified', disclosures: [{ target: projection.target, exportName: 'device-registry', permitted: true }],
  })
  const substituted = await putObservationCertificate(cas, { ...certificate, projection: { ...projection, target: '00'.repeat(32) } })
  await expect(VerifiedObservationContext.verify([substituted], verify)).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
  const coldContext = await VerifiedObservationContext.verify([ref], verify)
  expect(coldContext.digest).toBe(context.digest)
  const module = await cas.put(utf8(`export default { reduce(state,tx,ctx) {
    const o=ctx.observe(${JSON.stringify(source)},${JSON.stringify(projection)});
    if(o.status!=='verified'||o.result?.value!==true) return {ok:false,code:'device_fact_unavailable'};
    return {ok:true,state:tx.payload};
  } };`), [], 'public')
  const targetGenesis: LogGenesis = { version: 1, privateLog: false, salt: new Uint8Array(16).fill(91),
    limits: { maxFuel: 500000, maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 65536, maxUpdatesPerOp: 1 },
    initialTopics: { $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { app: casRef(module) }, topics: { app: { module: 'app' } } }, app: null } }
  const targetCore: OperationCore = { version: 1, logId: genesisLogId(targetGenesis), author: author.publicKeyBytes, authorTimestampMs: 1n,
    operationId: 'observe-replay', nonce: new Uint8Array(16), visibility: 'public', updates: [{ topic: 'app', input: 'strictly replayed device fact' }] }
  const input = await verifySignedOperation(await signOperationCore(targetCore, author.privateKey))
  const warm = new TopicKernel({ genesis: targetGenesis, cas, observationContext: context })
  const cold = new TopicKernel({ genesis: targetGenesis, cas, observationContext: coldContext })
  const absent = new TopicKernel({ genesis: targetGenesis, cas })
  try {
    expect((await warm.materialize([input])).outcomes[0]?.outcome).toBe('accepted')
    expect((await absent.materialize([input])).outcomes[0]?.rejectionCode).toBe('device_fact_unavailable')
    await cold.materialize([input])
    expect(cold.revision()).toEqual(warm.revision())
    expect(cold.topic('app')).toBe('strictly replayed device fact')
  } finally { warm.dispose(); cold.dispose(); absent.dispose() }
}, 30000)

it('rejects unsupported proof evidence at public, direct and cold observation boundaries', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const fixture = await unsupportedDeviceProofFixture(cas)
  const options = { cas, fuelBudget: 8000000, maxMemoryBytes: 64 * 1024 * 1024 }
  await expect(putObservationCertificate(cas, fixture.certificate)).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
  await expect(verifyObservationCertificate(fixture.certificate, { cas })).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
  await expect(verifyProofObservation(fixture.certificate, options)).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
  await expect(VerifiedObservationContext.verify([fixture.ref], options)).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
  const rewritten = { ...fixture.certificate, projection: { ...fixture.certificate.projection, publicKey: 'ab'.repeat(1952), wrapKey: 'cd'.repeat(1216) } }
  await expect(verifyObservationCertificate(rewritten, { cas })).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
})
