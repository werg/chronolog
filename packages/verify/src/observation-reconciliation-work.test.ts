import { afterEach, expect, it, vi } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import type { AdmissionEvidence } from '@chronolog/authority'
import { generateSigningKeyPair, genesisLogId, authorityCommandId, type AuthorityCommand, type JsonValue, signOperationCore, verifySignedOperation, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { createAuthorityObservation } from '../../materializer/src/observation-authority-verifier.js'
import { putObservationCertificate } from '../../materializer/src/observations.js'
import { observationContextKey, VerifiedObservationContext } from '../../materializer/src/observation-context.js'
import { observationVerificationBudget } from '../../materializer/src/observation-limits.js'
import { SessionObservations } from '../../peer-session/src/observations.js'
import { verifyPublicObservation } from '../../materializer/src/observation-verifier.js'
import type { SessionFacts } from '../../peer-session/src/session-model.js'

afterEach(() => vi.restoreAllMocks())

function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>(r => { resolve = r })
  return { promise, resolve }
}

async function fixture(options: { readonly flush?: () => Promise<void>; readonly materialize?: () => Promise<void> } = {}) {
  const store=new MemoryBytesStore(),cas = new ContentAddressedStore({ store })
  const administrator = await generateSigningKeyPair()
  const publicKey = bytesToHex(administrator.publicKeyBytes)
  const wrapKey = bytesToHex(generateMlKemKeyPair(new Uint8Array(64).fill(84)).publicKey)
  const {genesis,casNodes}=await createLogGenesis({creator:{publicKey},privateLog:false,authority:{format:'chronolog-authority/v1',controllers:[publicKey],threshold:1},limits:{maxMemoryBytes:16*1024*1024,maxFuel:200000}})
  await cas.putManyVerified(casNodes)
  const logId=bytesToHex(genesisLogId(genesis)),target='12'.repeat(32)
  const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey,wrapKey,capabilities:['member'],audiences:[target],outbox:[]}}
  const generation=authorityCommandId(logId,issue)
  const projection={kind:'authority' as const,query:{kind:'authorized' as const,generation,target,publicKey,wrapKey,capability:'member'}}
  const other={...projection,query:{...projection.query,target:'34'.repeat(32)}}
  const commands:AuthorityCommand[]=[issue,{action:'revoke',epoch:'root',generation}]
  const signed=await Promise.all(commands.map((command,index)=>signOperationCore({version:1,logId:genesisLogId(genesis),author:administrator.publicKeyBytes,authorTimestampMs:BigInt(index+1),operationId:String(index),nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'$authority',input:{command:'endorse',arguments:{command}} as unknown as JsonValue}]} satisfies OperationCore,administrator.privateKey)))
  const inputs=await Promise.all(signed.map(verifySignedOperation))
  const history=new Map(inputs.map((input,index)=>[bytesToHex(input.opId),signed[index]!]))
  const old=await createAuthorityObservation({cas,genesis,operations:signed.slice(0,1),query:projection.query,fuelBudget:8_000_000})
  const oldOther=await createAuthorityObservation({cas,genesis,operations:signed.slice(0,1),query:other.query,fuelBudget:8_000_000})
  const evidence: AdmissionEvidence[] = []
  const keep = async (certificate: Parameters<typeof putObservationCertificate>[1]) => {
    const ref = await putObservationCertificate(cas, certificate)
    evidence.push({ kind: 'observation', payload: { logId, certificate: ref }, data: null })
    return ref
  }
  const unused = async (): Promise<never> => { throw new Error('Unexpected authoring during evidence reconciliation') }
  const mergeFacts = async (facts: SessionFacts) => {
    evidence.push(...facts.evidence)
    await options.materialize?.()
  }
  const service = new SessionObservations({ store,logId, genesis, cas, evidence: () => evidence,
    sandboxOptions: async () => ({}), publicOperations: async () => [], requiredCoverage: () => [], flush: options.flush ?? (async () => {}),
    session: { submit: unused, updateReducers: unused, query: unused, topic: () => null,
      recordKeyExposures: unused, admitMember: unused, rotateEpoch: unused, mergeFacts },
  })
  return { cas, genesis, logId, projection, other, inputs, history, old, oldOther, evidence, keep, service, mergeFacts }
}

it('reuses verified content across reconciliation while rejecting a forged statement with identical coverage', async () => {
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
      // Successful immutable verdicts may already be memoized; failed statements never are.
      if (ref === forged) expect(reads).toBeGreaterThan(0)
      expect(reads).toBeLessThanOrEqual(2)
    }
    expect(f.evidence).toHaveLength(3)
    await expect(verifyPublicObservation({cas:f.cas,ref:forged,
      fuelBudget:observationVerificationBudget(f.genesis.limits.maxFuel),maxMemoryBytes:f.genesis.limits.maxMemoryBytes})).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
  }
})

it('waits for concurrently persisted sufficient evidence to finish materializing before it returns', async () => {
  const releaseMaterialization = deferred(), waitingForMaterialization = deferred()
  let pendingMaterialization: Promise<void> | null = null
  let materialized = false, reconciled = false
  const f = await fixture({
    flush: async () => {
      const pending = pendingMaterialization
      if (pending !== null) {
        waitingForMaterialization.resolve()
        await pending
      }
    },
    materialize: () => {
      pendingMaterialization = releaseMaterialization.promise.then(() => { materialized = true })
      return pendingMaterialization
    },
  })
  await f.keep(f.old)
  const ref = await putObservationCertificate(f.cas, f.oldOther)
  // The initial flush sees no pending work. Another merge persists a genuine,
  // already sufficient certificate before reconciliation takes its evidence
  // snapshot, while the target's materialization of that evidence is paused.
  const reconciliation = f.service.reconcile().then(result => { reconciled = true; return result })
  const merge = f.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [],
    evidence: [{ kind: 'observation', payload: { logId: f.logId, certificate: ref }, data: null }] })
  try {
    expect(await Promise.race([
      waitingForMaterialization.promise.then(() => 'waiting'),
      reconciliation.then(() => 'returned'),
    ])).toBe('waiting')
    expect(materialized).toBe(false)
    expect(reconciled).toBe(false)
    releaseMaterialization.resolve()
    await merge
    expect(await reconciliation).toEqual({ reconciled: 0, pending: 0 })
    expect(materialized).toBe(true)
    expect(f.evidence).toHaveLength(2)
  } finally {
    releaseMaterialization.resolve()
    await Promise.allSettled([merge, reconciliation])
  }
})

it('reconciles an older projection when another verified projection learns a real removal', async () => {
  const f = await fixture()
  await f.keep(f.old)
  const newer=await createAuthorityObservation({cas:f.cas,genesis:f.genesis,operations:[...f.history.values()],query:f.other.query,fuelBudget:8_000_000})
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
