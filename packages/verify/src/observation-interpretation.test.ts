import { describe, expect, it, vi } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { bytesToHex, genesisLogId, hexToBytes, signOperationCore, verifySignedOperation, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createLogGenesis, openApplicationDevice, createApplicationSession, ObservationInputsRequiredError } from '@chronolog/peer-session'
import { TopicKernel, ObservationContextTracker, createSequenceObservation, putOperationSequence, putObservationCertificate, verifyPublicObservation,
  type ReplayObservationCertificate } from '@chronolog/materializer'

const limits = { fuelBudget: 500_000_000, maxMemoryBytes: 32 * 1024 * 1024 }
async function fixture(program: string) {
  const signer = await createSigningIdentity()
  const created = await createLogGenesis({ creator: { publicKey: signer.publicKey }, privateLog: false,
    interpretation: { module: 'interpret', export: 'default' },
    limits: { maxFuel: 2_000_000, maxMemoryBytes: limits.maxMemoryBytes },
    imports: { interpret: program, values: `export default {
      reduce(state, tx) { return { ok:true, state:[...(state||[]),tx.payload.value] }; },
      query(state, _input, ctx) { return {state, count:ctx.views.count??null}; }
    }` }, topics: { values: { module: 'values', initialState: [] } } })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await cas.putManyVerified(created.casNodes)
  const sign = (time: number, value: number, requirement?: string) => signOperationCore({ version: 1,
    logId: genesisLogId(created.genesis), author: hexToBytes(signer.publicKey), operationId: 'request-' + time,
    authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time % 256), visibility: 'public',
    updates: [{ topic: 'values', input: { value, ...(requirement === undefined ? {} : { requirement }) } }] }, signer.privateKey)
  return { ...created, cas, sign, projection: { kind: 'query' as const, topic: 'values', input: null } }
}

describe('Complete-cut observation interpretation', () => {
  it('batches actual reversed/omitted selections in one kernel while committing every original fact', async () => {
    const f = await fixture(`export default { derive(input) {
      return {commands:input.facts.filter(f=>f.updates[0].input.value%3!==0)
        .sort((a,b)=>Number(b.authorTimestampMs)-Number(a.authorTimestampMs)).map(f=>f.id),context:{count:input.facts.length}};
    } }`)
    const operations: SignedOperation[] = []
    for (let index = 1; index <= 150; index++) operations.push(await f.sign(index, index))
    const materialize = vi.spyOn(TopicKernel.prototype, 'materialize')
    try {
      const certificate = await createSequenceObservation({ ...f, operations, ...limits })
      expect(certificate.coverage.count).toBe(150)
      expect(certificate.result.value).toEqual({ state: Array.from({ length: 150 }, (_, i) => 150 - i).filter(value => value % 3 !== 0), count: 150 })
      expect(materialize.mock.calls.length).toBeLessThan(30)
      const verified = await verifyPublicObservation({ cas: f.cas, ref: await putObservationCertificate(f.cas, certificate), ...limits })
      expect(verified).toMatchObject({ status: 'observation-verified' })
    } finally { materialize.mockRestore() }
  }, 60000)

  it('reports the nested source and required original facts instead of requesting unrelated CAS or spinning', async () => {
    const f = await fixture(`export default { derive(input) {
      const requested=input.facts.flatMap(f=>f.updates.map(u=>u.input.requirement)).filter(Boolean);
      const missing=requested.filter(id=>!input.facts.some(f=>f.id===id));
      return {commands:missing.length?[]:input.facts.slice().sort((a,b)=>Number(a.authorTimestampMs)-Number(b.authorTimestampMs)).map(f=>f.id),context:{count:input.facts.length},requirements:missing};
    } }`)
    const needed = await f.sign(2, 22), factId = bytesToHex((await verifySignedOperation(needed)).opId)
    const first = await f.sign(1, 11, factId)
    const sequence = await putOperationSequence(f.cas, f.genesis, [first])
    const inner: ReplayObservationCertificate = { format: 'chronolog-observation/v1', source: f.logId,
      replay: { profile: 'operation-sequence/v1', genesisRef: sequence.genesisRef,
        historyRef: sequence.historyRef, partition: 'log', observationRefs: [] }, projection: f.projection,
      coverage: { sequence: sequence.historyRef, count: sequence.count }, result: { present: true, value: null } }
    const innerRef = await putObservationCertificate(f.cas, inner)
    const outer = await fixture('export default {derive(input){return {commands:input.facts.map(f=>f.id),context:{}}}}')
    await f.cas.putManyVerified(outer.casNodes)
    const outerSequence = await putOperationSequence(f.cas, outer.genesis, [])
    const certificate: ReplayObservationCertificate = { format: 'chronolog-observation/v1', source: outer.logId,
      replay: { profile: 'operation-sequence/v1', genesisRef: outerSequence.genesisRef, historyRef: outerSequence.historyRef,
        partition: 'log', observationRefs: [innerRef] }, projection: outer.projection,
      coverage: { sequence: outerSequence.historyRef, count: 0 }, result: { present: true, value: { state: [], count: null } } }
    const ref = await putObservationCertificate(f.cas, certificate)
    const tracker = new ObservationContextTracker()
    const trackerOptions = { cas: f.cas, ...limits }
    for (let attempt = 0; attempt < 2; attempt++) {
      const context = await tracker.update([ref], trackerOptions)
      expect([...tracker.missing]).toEqual([])
      expect(tracker.inputRequirements).toEqual([{ certificate: ref, source: f.logId, factIds: [factId] }])
      expect(context.refs).toEqual([])
      expect(context.resolve(f.logId, f.projection).status).toBe('pending')
    }
    await expect(tracker.update([ref], trackerOptions, false)).rejects.toMatchObject({ kind: 'op', source: f.logId, hash: factId })
    const casNodes = await f.cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public', maxNodes: 10000, maxBytes: 64 * 1024 * 1024 })
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const targetGenesis = await createLogGenesis({ creator: { publicKey: device.identity.publicKey }, privateLog: false })
    const target = await createApplicationSession({ device, genesis: targetGenesis.genesisBytes, casNodes: targetGenesis.casNodes })
    target.observations.stopMaintenance()
    try {
      let verification: string | undefined, complete = false
      for (let turn = 0; turn < 16; turn++) {
        const step = await target.observations.receiveStep({ certificate, casNodes }, { verification })
        if (step.status === 'requires-inputs') {
          expect(step).toEqual({ status: 'requires-inputs', source: f.logId, factIds: [factId] })
          if (verification !== undefined) expect(await target.observations.cancelVerification(verification)).toBe(false)
          complete = true
          break
        }
        expect(step.status).toBe('pending')
        verification = step.verification
        if (step.status === 'pending') expect(step.missing).toEqual([])
      }
      expect(complete).toBe(true)
      expect((await target.exportFacts()).evidence.filter(e => e.kind === 'observation')).toHaveLength(0)
      await expect(target.observations.verify({ certificate, casNodes })).rejects.toMatchObject({
        code: 'OBSERVATION_INPUTS_REQUIRED', source: f.logId, factIds: [factId] })
      const error = new ObservationInputsRequiredError({ source: f.logId, factIds: [factId] })
      expect(Object.isFrozen(error.factIds)).toBe(true)
      const expanded = await createSequenceObservation({ ...f, operations: [first, needed], ...limits })
      expect(expanded.result.value).toEqual({ state: [11, 22], count: 2 })
      expect(expanded.coverage.count).toBe(2)
      const expandedRef = await putObservationCertificate(f.cas, expanded)
      const completeContext = await tracker.update([expandedRef], trackerOptions)
      expect(tracker.inputRequirements).toEqual([])
      expect([...tracker.missing]).toEqual([])
      expect(completeContext.resolve(f.logId, f.projection)).toMatchObject({ status: 'sufficient', sufficient: [expanded] })
    } finally { await target.close() }
  }, 60000)
})
