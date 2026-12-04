import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeLogGenesis, encodeSignedOperation, genesisLogId, signOperationCore, verifySignedOperation, utf8,
  nativeOutboxOperationIds, outboxLeafNode, authorityCommandId, type AuthorityCommand, type OperationCore, type JsonValue } from '@chronolog/protocol'
import { createSigningIdentity, evaluateAdmission } from '@chronolog/authority'
import { createWrapKeyPair, createLogGenesis } from '@chronolog/peer-session'
import { sealOutboxBatch } from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag } from '@chronolog/records'
import { TopicKernel, createReplayCheckpoint, createObservationCertificate, putObservationCertificate, createOutboxObservation,
  VerifiedObservationContext, observationContextKey, verifyPublicObservation, createAuthorityObservation, type NativeObservationCertificate } from '@chronolog/materializer'
import { reconcileReplayObservations } from '@chronolog/materializer'

const limits = { fuelBudget: 500_000_000, maxMemoryBytes: 64 * 1024 * 1024 }
async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const admin = await createSigningIdentity(), sender = await createSigningIdentity(), wrap = await createWrapKeyPair(), recipient = await createWrapKeyPair()
  const authority = await createLogGenesis({ creator: { publicKey: admin.publicKey }, privateLog: false, limits: { maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 200000 },
    authority:{format:'chronolog-authority/v1',controllers:[admin.publicKey],threshold:1} })
  await cas.putManyVerified(authority.casNodes)
  const authorityId = bytesToHex(genesisLogId(authority.genesis))
  const created = await createLogGenesis({ creator: { publicKey: admin.publicKey }, privateLog: false, limits: { maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 200000 } })
  await cas.putManyVerified(created.casNodes)
  const genesis = { ...created.genesis, initialTopics: { ...created.genesis.initialTopics,
    $outbox: { format: 'chronolog-outbox/v1', authority: authorityId, channels: ['invitations', 'messages'] } } }
  const source = bytesToHex(genesisLogId(genesis))
  const command:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'12'.repeat(16),publicKey:sender.publicKey,wrapKey:wrap.publicKey,
    capabilities:['member'],audiences:[source],outbox:[{channel:'messages',sources:[source],destinations:'any'}]}}
  const generation=authorityCommandId(authorityId,command)
  const sign = async (logId: Uint8Array, signer: typeof admin, timestamp: bigint, updates: OperationCore['updates'], extra: Partial<OperationCore> = {}) => {
    const signed = await signOperationCore({ version: 1, logId, author: Uint8Array.from(Buffer.from(signer.publicKey, 'hex')), operationId: 'retry-name',
      authorTimestampMs: timestamp, nonce: new Uint8Array(16).fill(Number(timestamp)), visibility: 'public', updates, ...extra }, signer.privateKey)
    return { signed, ...await verifySignedOperation(signed) }
  }
  const grant = await sign(genesisLogId(authority.genesis), admin, 1n, [{ topic: '$authority', input: { action: 'endorse',command} as unknown as JsonValue }])
  const removal = await sign(genesisLogId(authority.genesis), admin, 2n, [{ topic: '$authority', input: { action: 'endorse',command:{action:'revoke',epoch:'root',generation} } }], { operationId: 'revoke' })
  const authorityReceipt = async (remove: boolean) => {
    const inputs = remove ? [grant, removal] : [grant]
    return putObservationCertificate(cas, await createAuthorityObservation({genesis:authority.genesis,cas,operations:inputs.map(i=>i.signed),query:{kind:'grant',generation},fuelBudget:limits.fuelBudget}))
  }
  const authorityRef = await authorityReceipt(false)
  const sealed = await sealOutboxBatch({ source, author: sender.publicKey, target: 'ab'.repeat(32), channel: 'messages', generation,
    wrapKey: wrap.publicKey, recipientPublicKey: Uint8Array.from(Buffer.from(recipient.publicKey, 'hex')), recipientEpoch: 0, messages: [utf8('hello')] })
  const message = await sign(genesisLogId(genesis), sender, 3n, [{ topic: '$outbox', input: sealed.batch as unknown as JsonValue }])
  const operationRef = casRef((await putBlobDag(cas, encodeSignedOperation(message.signed), 'public')).hash)
  const genesisRef = casRef((await putBlobDag(cas, encodeLogGenesis(genesis), 'public')).hash)
  const leafNode = outboxLeafNode(sealed.leaves[0]!, 0)
  const leafRef = casRef(await cas.put(leafNode.bytes, leafNode.links, 'public'))
  const draft = { source, projection: { kind: 'outbox-message' as const, operation: bytesToHex(message.opId), index: 0 },
    native: { profile: 'outbox/v1' as const, authorityRef, operationRef, genesisRef, leafRef, siblings: sealed.paths[0]!.siblings } }
  const certificate = await createOutboxObservation(draft, { cas, ...limits })
  return { cas, admin, sender, wrap, source, genesis, sign, message, draft, certificate, authorityRef, authorityReceipt }
}

describe('Native outbox source/recipient agreement', () => {
  it('contributes valid native inputs to execution knowledge without letting false outsider claims poison it', async () => {
    const f=await fixture(),projection={kind:'json-path' as const,topic:'$outbox',path:[]}
    const empty=await createReplayCheckpoint({genesis:f.genesis,cas:f.cas,inputs:[],signedOperation:async()=>null})
    const certificate=await createObservationCertificate(empty.derivation,projection,{cas:f.cas})
    const ref=await putObservationCertificate(f.cas,certificate),nativeRef=await putObservationCertificate(f.cas,f.certificate)
    const learned=await VerifiedObservationContext.verify([ref,nativeRef],{cas:f.cas,...limits})
    expect(learned.resolve(f.source,projection)).toMatchObject({status:'reconciling',required:[bytesToHex(f.message.opId)]})
    const reconciled=await reconcileReplayObservations([certificate],{cas:f.cas,...limits,support:[f.certificate],observationRefs:[f.authorityRef]})
    expect(reconciled?.coverage.count).toBe(1)
    await expect(verifyPublicObservation({cas:f.cas,...limits,ref:await putObservationCertificate(f.cas,reconciled!)})).resolves.toMatchObject({status:'observation-verified'})
    const removed=await f.authorityReceipt(true)
    const falseClaim=await createOutboxObservation({...f.draft,native:{...f.draft.native,authorityRef:removed}},{cas:f.cas,...limits})
    const withoutHistory=await VerifiedObservationContext.verify([ref,await putObservationCertificate(f.cas,falseClaim)],{cas:f.cas,...limits})
    expect(withoutHistory.resolve(f.source,projection)).toMatchObject({status:'sufficient',required:[]})
  })

  it('retains a native-only author by exact historical operation without admitting unrelated application inputs', async () => {
    const f=await fixture()
    const projection={kind:'json-path' as const,topic:'$outbox',path:[]}
    const certify=async(inputs:typeof f.message[],authorityRef:string,eligibilityRefs:readonly string[]=[])=>{
      const byId=new Map(inputs.map(i=>[bytesToHex(i.opId),i.signed]))
      const replay=await createReplayCheckpoint({genesis:f.genesis,cas:f.cas,inputs,signedOperation:async id=>byId.get(id)??null,
        evidence:[{kind:'observation',payload:{logId:f.source,certificate:authorityRef},data:null}]})
      const certificate=await createObservationCertificate(replay.derivation,projection,{cas:f.cas,eligibilityRefs})
      return putObservationCertificate(f.cas,certificate)
    }
    const initial=await certify([f.message],f.authorityRef)
    await expect(verifyPublicObservation({ref:initial,cas:f.cas,...limits})).resolves.toMatchObject({status:'observation-verified'})
    const removed=await f.authorityReceipt(true)
    const revoked=await certify([f.message],removed,[initial])
    await expect(verifyPublicObservation({ref:revoked,cas:f.cas,...limits})).resolves.toMatchObject({status:'observation-verified'})
    await expect(certify([f.message],removed)).rejects.toThrow('OBSERVATION_CONTRIBUTOR_NOT_ADMITTED')
    const ordinary=await f.sign(genesisLogId(f.genesis),f.sender,4n,[{topic:'$admission',input:{action:'unsupported'}}])
    await expect(certify([f.message,ordinary],removed,[initial])).rejects.toThrow('OBSERVATION_CONTRIBUTOR_NOT_ADMITTED')
    await expect(certify([],removed,[initial])).rejects.toThrow('OBSERVATION_ELIGIBILITY_SCOPE_MISMATCH')
    await expect(certify([f.message],removed,[f.authorityRef])).rejects.toThrow('OBSERVATION_ELIGIBILITY_SCOPE_MISMATCH')
  })

  it('accepts a source-authorized device independently of ordinary membership and retry collisions', async () => {
    const f = await fixture(), context = await VerifiedObservationContext.verify([f.authorityRef], { cas: f.cas, ...limits })
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: context })
    try {
      const ordinary = await f.sign(genesisLogId(f.genesis), f.sender, 2n, [{ topic: '$admission', input: { action: 'unsupported' } }])
      const result = await kernel.materialize([ordinary, f.message])
      expect(result.outcomes.map(o => o.outcome)).toEqual(['rejected', 'accepted'])
      expect(f.certificate.result.present).toBe(true)
      const ref = await putObservationCertificate(f.cas, f.certificate)
      const recipient = await VerifiedObservationContext.verify([ref], { cas: f.cas, ...limits })
      expect(recipient.values[observationContextKey(f.source, f.draft.projection)]).toMatchObject({ status: 'verified', result: { present: true } })
      const exposed=recipient.values[observationContextKey(f.source,f.draft.projection)] as {result:{present:boolean}}
      expect(()=>{exposed.result.present=false}).toThrow(TypeError)
      const copy=recipient.resolve(f.source,f.draft.projection).sufficient[0]!
      expect(Reflect.set(copy.result,'present',false)).toBe(true)
      expect(recipient.resolve(f.source,f.draft.projection).sufficient[0]?.result.present).toBe(true)
      const decision = await evaluateAdmission({ logId: f.source, ops: [{ opId: bytesToHex(f.message.opId), author: f.sender.publicKey,
        authorTimestampMs: 3n, visibility: 'public' }], evidence: [], evaluator: async () => ({ closedThroughMs: 99, excludedOpIds: [bytesToHex(f.message.opId)] }),
        unfilteredOpIds: nativeOutboxOperationIds(f.genesis, [f.message]) })
      expect(decision.excludedOpIds.size).toBe(0)
    } finally { kernel.dispose() }
  })

  it('joins authority knowledge carried only by a message, then invalidates it on independent revocation', async () => {
    const f = await fixture(), ref = await putObservationCertificate(f.cas, f.certificate)
    const initial = await VerifiedObservationContext.verify([ref], { cas: f.cas, ...limits })
    const removed = await f.authorityReceipt(true)
    const learned = await VerifiedObservationContext.verify([removed], { cas: f.cas, ...limits })
    const joined = VerifiedObservationContext.join([initial, learned])
    expect(joined.values[observationContextKey(f.source, f.draft.projection)]).toMatchObject({ status: 'reconciling', result: null })
    const reissued = await createOutboxObservation({ ...f.draft, native: { ...f.draft.native, authorityRef: removed } }, { cas: f.cas, ...limits })
    expect(reissued.result).toEqual({ present: false, value: null })
    const next = await VerifiedObservationContext.verify([ref, removed, await putObservationCertificate(f.cas, reissued)], { cas: f.cas, ...limits })
    expect(next.values[observationContextKey(f.source, f.draft.projection)]).toMatchObject({ status: 'verified', result: { present: false, value: null } })
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: joined })
    try { expect((await kernel.materialize([f.message])).outcomes[0]?.outcome).toBe('rejected') } finally { kernel.dispose() }
    expect(VerifiedObservationContext.join([learned, initial]).digest).toBe(joined.digest)
  })

  it('rejects mixed writes, assumptions, payload substitution and wrong authority evidence', async () => {
    const f = await fixture(), context = await VerifiedObservationContext.verify([f.authorityRef], { cas: f.cas, ...limits })
    for (const extra of [{ updates: [...f.message.core.updates, { topic: '$admission', input: null }] },
      { assumptions: { checks: [{ kind: 'op_present' as const, opId: 'aa'.repeat(32) }], onFailed: 'reject' as const } }]) {
      const altered = await f.sign(genesisLogId(f.genesis), f.sender, 4n, f.message.core.updates, extra)
      const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: context })
      try { expect((await kernel.materialize([altered])).outcomes[0]?.rejectionCode).toBe('outbox:invalid') } finally { kernel.dispose() }
    }
    const unauthorizedChannel = await f.sign(genesisLogId(f.genesis), f.sender, 5n, [{ topic: '$outbox',
      input: { ...(f.message.core.updates[0]!.input as Record<string, JsonValue>), channel: 'invitations' } }])
    const channelKernel = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: context })
    try { expect((await channelKernel.materialize([unauthorizedChannel])).outcomes[0]?.rejectionCode).toBe('outbox:authority_unavailable') }
    finally { channelKernel.dispose() }
    const forged: NativeObservationCertificate = { ...f.certificate, result: { present: false, value: null } }
    await expect(verifyPublicObservation({ ref: await putObservationCertificate(f.cas, forged), cas: f.cas, ...limits })).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    await expect(createOutboxObservation({ ...f.draft, source: 'ff'.repeat(32) }, { cas: f.cas, ...limits })).rejects.toThrow('OBSERVATION_SOURCE_MISMATCH')
  })
})
