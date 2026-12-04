import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, type LogGenesis, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createReplayCheckpoint } from './replay-derivation.js'
import { createObservationCertificate, ObservationEvidence, projectObservation, verifyObservationCertificate, type ObservationProjection } from './observations.js'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { VerifiedObservationContext } from './observation-context.js'
import { putObservationCertificate } from './observations.js'
import { decodeMaterializedCache, encodeMaterializedCache } from './materialized-cache.js'

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const source = await cas.put(utf8('export default { reduce(state, tx) { return {ok:true,state:tx.payload}; } };'), [], 'public')
  const genesis: LogGenesis = {
    version: 1, privateLog: false, salt: new Uint8Array(16).fill(7),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500000, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32 },
    initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { registry: casRef(source) }, topics: { registry: { module: 'registry' } } },
      registry: { active: true, unrelated: 'not the projection' },
    },
  }
  const key = await generateSigningKeyPair()
  const signed = new Map<string, SignedOperation>()
  const projection: ObservationProjection = { kind: 'json-path', topic: 'registry', path: ['active'] }
  async function op(time: number, active: boolean): Promise<KernelOperationInput> {
    const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: key.publicKeyBytes, operationId: `set-${time}`, authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time), visibility: 'public', updates: [{ topic: 'registry', input: { active } }] }
    const opId = operationIdDigest(core)
    signed.set(bytesToHex(opId), await signOperationCore(core, key.privateKey))
    return { core, opId }
  }
  async function certificate(inputs: readonly KernelOperationInput[]) {
    const checkpoint = await createReplayCheckpoint({ genesis, cas, inputs, signedOperation: async id => signed.get(id) ?? null })
    return createObservationCertificate(checkpoint.derivation, projection, { cas })
  }
  return { cas, op, certificate, projection, source: bytesToHex(genesisLogId(genesis)) }
}

describe('independently verified observations', () => {
  it('verifies a narrow projection without trusting a publisher and rejects altered statements', async () => {
    const f = await fixture(), c = await f.certificate([await f.op(1, true)])
    expect((await verifyObservationCertificate(c, { cas: f.cas })).certificate.result).toEqual({ present: true, value: true })
    await expect(verifyObservationCertificate({ ...c, result: { present: true, value: false } }, { cas: f.cas })).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    await expect(verifyObservationCertificate({ ...c, source: 'a'.repeat(64) }, { cas: f.cas })).rejects.toThrow('OBSERVATION_SOURCE_MISMATCH')
    await expect(verifyObservationCertificate({ ...c, coverage: {...c.coverage,count:0} }, { cas: f.cas })).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    await expect(verifyObservationCertificate({ ...c, verified: true }, { cas: f.cas })).rejects.toThrow('OBSERVATION_INVALID')
  })

  it('keeps incomparable histories pending until a verified union arrives, independent of delivery order', async () => {
    const f = await fixture(), a = await f.op(1, true), b = await f.op(2, false)
    const ca = await f.certificate([a]), cb = await f.certificate([b]), union = await f.certificate([b, a])
    const x = new ObservationEvidence({ cas: f.cas }), y = new ObservationEvidence({ cas: f.cas })
    await x.ingest(ca); await x.ingest(cb)
    await y.ingest(cb); await y.ingest(ca)
    expect(x.digest()).toBe(y.digest())
    expect(x.resolve(f.source, f.projection).status).toBe('reconciling')
    await x.ingest(union); await y.ingest(union)
    expect(x.resolve(f.source, f.projection).sufficient[0]!.result.value).toBe(false)
    expect(x.resolve(f.source, f.projection)).toEqual(y.resolve(f.source, f.projection))
    // Losing the exported capability does not delete the source evidence which caused the loss.
    expect(x.manifest()).toHaveLength(3)
    const cold = new ObservationEvidence({ cas: f.cas })
    for (const certificate of x.manifest()) await cold.ingest(certificate)
    expect(cold.digest()).toBe(x.digest())
    expect(cold.resolve(f.source, f.projection)).toEqual(x.resolve(f.source, f.projection))
  })

  it('distinguishes absence, null, inherited properties and array indices', () => {
    const topics = { t: { n: null, a: ['yes'] } }
    const at = (path: readonly (string | number)[]) => projectObservation(topics, { kind: 'json-path', topic: 't', path })
    expect(at(['n'])).toEqual({ present: true, value: null })
    expect(at(['missing'])).toEqual({ present: false, value: null })
    expect(at(['constructor'])).toEqual({ present: false, value: null })
    expect(at(['a', 0])).toEqual({ present: true, value: 'yes' })
    expect(at(['a', '0'])).toEqual({ present: false, value: null })
    expect(at(['a', 1])).toEqual({ present: false, value: null })
  })
})


describe('maintained observation context', () => {
  it('retracts a dependent write under expanded evidence and refuses caches from the old context', async () => {
    const f = await fixture(), a = await f.op(1, true), b = await f.op(2, false)
    const old = await f.certificate([a]), next = await f.certificate([a, b])
    const first = await putObservationCertificate(f.cas, old), second = await putObservationCertificate(f.cas, next)
    const options = { cas: f.cas, fuelBudget: 500000 * 4096, maxMemoryBytes: 16 * 1024 * 1024 }
    const before = await VerifiedObservationContext.verify([first], options)
    const after = await VerifiedObservationContext.verify([second, first], options)
    const module = await f.cas.put(utf8(`export default { reduce(state, tx, ctx) {
      const o = ctx.observe(${JSON.stringify(f.source)}, ${JSON.stringify(f.projection)});
      if (o.status !== 'verified' || o.result.value !== true) return {ok:false,code:'source_condition_failed'};
      return {ok:true,state:tx.payload};
    } };`), [], 'public')
    const genesis: LogGenesis = {
      version: 1, privateLog: false, salt: new Uint8Array(16).fill(8),
      limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500000, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32 },
      initialTopics: { $reducers: { runtime: {...DEFAULT_RUNTIME_MANIFEST}, imports: {app:casRef(module)}, topics: {app:{module:'app'}} }, app: null },
    }
    const key = await generateSigningKeyPair()
    const core: OperationCore = {version:1,logId:genesisLogId(genesis),author:key.publicKeyBytes,operationId:'dependent',authorTimestampMs:3n,nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'app',input:'retained only while condition holds'}]}
    const input = {core,opId:operationIdDigest(core)}
    const initial = new TopicKernel({...options,genesis,observationContext:before})
    const revised = new TopicKernel({...options,genesis,observationContext:after})
    const cold = new TopicKernel({...options,genesis,observationContext:after})
    try {
      expect((await initial.materialize([input])).outcomes[0]).toMatchObject({outcome:'accepted',rejectionCode:null})
      await initial.commitExecutionState()
      const cache = decodeMaterializedCache(encodeMaterializedCache(initial.exportMaterializedCache()))!
      expect(await revised.restoreMaterializedCache(cache,[input])).toBe(false)
      expect((await revised.materialize([input])).outcomes[0]?.rejectionCode).toBe('source_condition_failed')
      expect(revised.topic('app')).toBe(null)
      await cold.materialize([input])
      expect(cold.revision()).toEqual(revised.revision())
      expect(after.refs).toEqual([first,second].sort())
    } finally {initial.dispose();revised.dispose();cold.dispose()}
  })
})
