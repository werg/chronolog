import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, generateEd25519KeyPair, genesisLogId, signOperationCore, verifySignedOperation, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import { DEVICE_REGISTRY_METERED_VERIFIER_SHA256, DEVICE_REGISTRY_VERIFIER_CAS_REF } from '../../materializer/src/device-registry-proof-artifact.js'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'
import { putObservationCertificate, type ProofObservationCertificate } from '../../materializer/src/observations.js'
import { VerifiedObservationContext, observationContextKey } from '../../materializer/src/observation-context.js'
import { TopicKernel } from '../../materializer/src/kernel.js'

it('feeds a genuine private-witness proof through the common certificate and deterministic ctx.observe', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const base = new URL('../../../proofs/device-registry/fixtures/', import.meta.url)
  const receipt = new Uint8Array(await readFile(new URL('receipt.bin', base)))
  const journal = new Uint8Array(await readFile(new URL('journal.json', base)))
  const statement = JSON.parse(new TextDecoder().decode(journal)) as DeviceRegistryProjection
  const wasm = await readFile(new URL('../../materializer/assets/device-registry-verifier.wasm', import.meta.url))
  expect(casRef(await cas.put(wasm, [], 'public'))).toBe(DEVICE_REGISTRY_VERIFIER_CAS_REF)
  const refs = await putDeviceRegistryProjectionProof(cas, { receipt, journal })
  const projection = { kind: 'device-authorized' as const, target: statement.target, publicKey: statement.publicKey, wrapKey: statement.wrapKey }
  const certificate: ProofObservationCertificate = {
    format: 'chronolog-observation/v1', source: statement.source, projection, coverage: statement.coverage,
    result: { present: true, value: true },
    proof: { profile: 'risc0-device-registry/v1', ...refs, verifierRef: DEVICE_REGISTRY_VERIFIER_CAS_REF },
  }
  const ref = await putObservationCertificate(cas, certificate)
  const modules = { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: await WebAssembly.compile(await readFile(new URL('../../materializer/assets/device-registry-verifier-metered.wasm', import.meta.url))) }
  const verify = { cas, fuelBudget: 8000000, maxMemoryBytes: 64 * 1024 * 1024, sandboxOptions: { observationProofModules: modules } }
  const context = await VerifiedObservationContext.verify([ref], verify)
  expect(context.values[observationContextKey(statement.source, projection)]).toMatchObject({
    status: 'verified', disclosures: [{ target: statement.target, exportName: 'device-registry', permitted: true }],
  })
  const substituted = await putObservationCertificate(cas, { ...certificate, projection: { ...projection, target: '00'.repeat(32) } })
  await expect(VerifiedObservationContext.verify([substituted], verify)).rejects.toThrow('DEVICE_PROOF_QUERY_MISMATCH')
  const coldContext = await VerifiedObservationContext.verify([ref], verify)
  expect(coldContext.digest).toBe(context.digest)
  // This imports the proved fact about its named target; it does not grant local membership.
  const module = await cas.put(utf8(`export default { reduce(state,tx,ctx) {
    const o=ctx.observe(${JSON.stringify(statement.source)},${JSON.stringify(projection)});
    if(o.status!=='verified'||o.result?.value!==true) return {ok:false,code:'device_fact_unavailable'};
    return {ok:true,state:tx.payload};
  } };`), [], 'public')
  const genesis: LogGenesis = { version: 1, privateLog: false, salt: new Uint8Array(16).fill(91),
    limits: { maxFuel: 500000, maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 65536, maxUpdatesPerOp: 1 },
    initialTopics: { $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { app: casRef(module) }, topics: { app: { module: 'app' } } }, app: null } }
  const author = await generateEd25519KeyPair()
  const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: author.publicKeyBytes, authorTimestampMs: 1n,
    operationId: 'observe-proof', nonce: new Uint8Array(16), visibility: 'public', updates: [{ topic: 'app', input: 'proved device fact' }] }
  const input = await verifySignedOperation(await signOperationCore(core, author.privateKey))
  const warm = new TopicKernel({ genesis, cas, observationContext: context })
  const cold = new TopicKernel({ genesis, cas, observationContext: coldContext })
  const absent = new TopicKernel({ genesis, cas })
  try {
    expect((await warm.materialize([input])).outcomes[0]?.outcome).toBe('accepted')
    expect((await absent.materialize([input])).outcomes[0]?.rejectionCode).toBe('device_fact_unavailable')
    await cold.materialize([input])
    expect(cold.revision()).toEqual(warm.revision())
    expect(cold.topic('app')).toBe('proved device fact')
  } finally { warm.dispose(); cold.dispose(); absent.dispose() }
}, 30000)
