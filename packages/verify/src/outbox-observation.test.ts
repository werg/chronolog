import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, encodeSignedOperation, genesisLogId, signOperationCore, verifySignedOperation, utf8,
  authorityCommandId, commandRequestKey, operationRequestIdentity, applicationEffectId, type AuthorityCommand, type OperationCore, type JsonValue } from '@chronolog/protocol'
import { createSigningIdentity, evaluateAdmission } from '@chronolog/authority'
import { createWrapKeyPair, createLogGenesis } from '@chronolog/peer-session'
import { sealOutboxBatch } from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag } from '@chronolog/records'
import { TopicKernel, createSequenceObservation, putObservationCertificate, createOutboxObservation, observationId,
  VerifiedObservationContext, observationContextKey, verifyPublicObservation, createAuthorityObservation,
  reconcileReplayObservations, type OutboxObservationCertificate } from '@chronolog/materializer'

import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'
let sqliteDriver: Awaited<ReturnType<typeof createSqliteCasDriver>>
beforeAll(async () => { sqliteDriver = await createSqliteCasDriver() })
const limits = { fuelBudget: 500_000_000, maxMemoryBytes: 64 * 1024 * 1024 }
async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const admin = await createSigningIdentity(), sender = await createSigningIdentity(), wrap = await createWrapKeyPair(), recipient = await createWrapKeyPair()
  const authority = await createLogGenesis({ creator: { publicKey: admin.publicKey }, privateLog: false, limits: { maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 200000 },
    authority: { format: 'chronolog-authority/v1', controllers: [admin.publicKey], threshold: 1 } })
  await cas.putManyVerified(authority.casNodes)
  const authorityId = authority.logId
  const created = await createLogGenesis({ creator: { publicKey: admin.publicKey }, privateLog: false, limits: { maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 200000 },
    outbox: { format: 'chronolog-outbox/v1', authority: authorityId, channels: ['invitations', 'messages'] } })
  await cas.putManyVerified(created.casNodes)
  const genesis = created.genesis, source = created.logId
  const command: AuthorityCommand = { action: 'issue', epoch: 'root', grant: { nonce: '12'.repeat(16), publicKey: sender.publicKey, wrapKey: wrap.publicKey,
    capabilities: ['member'], audiences: [source], outbox: [{ channel: 'messages', sources: [source], destinations: 'any' }] } }
  const generation = authorityCommandId(authorityId, command)
  const sign = async (logId: Uint8Array, signer: typeof admin, timestamp: bigint, updates: OperationCore['updates'], extra: Partial<OperationCore> = {}) => {
    const signed = await signOperationCore({ version: 1, logId, author: Uint8Array.from(Buffer.from(signer.publicKey, 'hex')), operationId: 'message',
      authorTimestampMs: timestamp, nonce: new Uint8Array(16).fill(Number(timestamp)), visibility: 'public', updates, ...extra }, signer.privateKey)
    return { signed, ...await verifySignedOperation(signed) }
  }
  const grant = await sign(genesisLogId(authority.genesis), admin, 1n, [{ topic: '$authority', input: { command: 'endorse', arguments: { command } } as unknown as JsonValue }], { operationId: 'issue' })
  const removal = await sign(genesisLogId(authority.genesis), admin, 2n, [{ topic: '$authority', input: { command: 'endorse', arguments: { command: { action: 'revoke', epoch: 'root', generation } } } }], { operationId: 'revoke' })
  const authorityReceipt = async (remove: boolean) => putObservationCertificate(cas, await createAuthorityObservation({ genesis: authority.genesis, cas,
    operations: (remove ? [grant, removal] : [grant]).map(i => i.signed), query: { kind: 'grant', generation }, ...limits, sandboxOptions: { sqliteDriver } }))
  const authorityRef = await authorityReceipt(false)
  const sealed = await sealOutboxBatch({ source, author: sender.publicKey, target: 'ab'.repeat(32), channel: 'messages', generation,
    wrapKey: wrap.publicKey, recipientPublicKey: Uint8Array.from(Buffer.from(recipient.publicKey, 'hex')), recipientEpoch: 0, messages: [utf8('"hello"')] })
  for (const node of sealed.nodes) expect(casRef(await cas.put(node.bytes, node.links, 'public'))).toBe(node.ref)
  const message = await sign(genesisLogId(genesis), sender, 3n, [{ topic: '$outbox', input: { command: 'send', arguments: sealed.batch as unknown as JsonValue } }])
  const request = operationRequestIdentity(message.core), requestKey = commandRequestKey(request)
  const projection = { kind: 'query' as const, topic: '$outbox', input: { query: 'message', arguments: { requestKey, index: 0 } } }
  const certify = async (inputs = [message], authority = authorityRef) => {
    const execution = await createSequenceObservation({ genesis, cas, operations: inputs.map(i => i.signed), projection, observationRefs: [authority], ...limits, sandboxOptions: { sqliteDriver } })
    const executionRef = await putObservationCertificate(cas, execution)
    const record = execution.result.value as { operation?: string } | null
    const original = record?.operation ? inputs.find(i => bytesToHex(i.opId) === record.operation)! : message
    const operationRef = casRef((await putBlobDag(cas, encodeSignedOperation(original.signed), 'public')).hash)
    const leafRef = sealed.nodes.find(node => node.ref === sealed.batch.root)!.ref
    const draft = { source, projection: { kind: 'outbox-message' as const, requestKey, index: 0 },
      outbox: { profile: 'outbox-opening/v2' as const, executionRef, operationRef, leafRef, siblings: sealed.paths[0]!.siblings } }
    const certificate = await createOutboxObservation(draft, { cas, ...limits, sandboxOptions: { sqliteDriver } })
    return { certificate, draft, execution, executionRef }
  }
  const initial = await certify()
  return { cas, admin, sender, wrap, source, genesis, sign, message, request, requestKey, projection, sealed, ...initial, authorityRef, authorityReceipt, certify }
}

describe('Pinned outbox execution and content opening', () => {
  it('certifies the actual accepted named request for a grant-authorized sender without writer membership', async () => {
    const f = await fixture(), context = await VerifiedObservationContext.verify([f.authorityRef], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: context, sqliteDriver })
    try {
      await kernel.materialize([f.message])
      expect(kernel.outcomeOf(bytesToHex(f.message.opId))).toMatchObject({ outcome: 'accepted' })
      expect(await kernel.query('$admission', { kind: 'can', capability: 'writer', actor: f.sender.publicKey })).toBe(false)
      expect(f.certificate.result).toMatchObject({ present: true, value: { requestKey: f.requestKey, effectId: applicationEffectId(f.request, 'outbox/0') } })
      const verified = await verifyPublicObservation({ cas: f.cas, ...limits, sandboxOptions: { sqliteDriver }, ref: await putObservationCertificate(f.cas, f.certificate) })
      expect(verified).toMatchObject({ status: 'observation-verified', coverage: [bytesToHex(f.message.opId)] })
      const decision = await evaluateAdmission({ logId: f.source, ops: [{ opId: bytesToHex(f.message.opId), author: f.sender.publicKey,
        authorTimestampMs: 3n, visibility: 'public' }], evidence: [], evaluator: async () => ({ closedThroughMs: 99, excludedOpIds: [bytesToHex(f.message.opId)] }) })
      expect(decision.excludedOpIds.has(bytesToHex(f.message.opId))).toBe(true)
    } finally { kernel.dispose() }
  })

  it('binds duplicate signed nonce attempts to one canonical request outcome and one effect identity', async () => {
    const f = await fixture()
    const retry = await f.sign(genesisLogId(f.genesis), f.sender, 3n, f.message.core.updates, { nonce: new Uint8Array(16).fill(91) })
    expect(bytesToHex(retry.opId)).not.toBe(bytesToHex(f.message.opId))
    const context = await VerifiedObservationContext.verify([f.authorityRef], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: context, sqliteDriver })
    try {
      await kernel.materialize([f.message, retry])
      expect(kernel.outcomes.every(outcome => outcome.outcome === 'accepted')).toBe(true)
      expect(kernel.outcomes.flatMap(outcome => outcome.events)).toHaveLength(1)
      const result = await f.certify([f.message, retry])
      expect(result.certificate.result).toMatchObject({ present: true, value: { effectId: applicationEffectId(f.request, 'outbox/0') } })
      expect(result.certificate.coverage.count).toBe(2)
      const canonical = [bytesToHex(f.message.opId), bytesToHex(retry.opId)].sort()[0]
      expect(result.certificate.projection).toEqual(f.certificate.projection)
      expect(result.certificate.result.value).toMatchObject({operation:canonical})
      const refreshed = await createOutboxObservation({ ...f.draft, outbox: { ...f.draft.outbox, executionRef: result.executionRef } }, { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
      expect(refreshed.result).toEqual(result.certificate.result)
    } finally { kernel.dispose() }
  })

  it('does not certify a later send when an earlier ordinary command bound the same request ID', async () => {
    const f = await fixture()
    const earlier = await f.sign(genesisLogId(f.genesis), f.sender, 2n, [{ topic: '$admission', input: { action: 'unsupported' } }])
    const context = await VerifiedObservationContext.verify([f.authorityRef], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
    const kernel = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: context, sqliteDriver })
    try {
      await kernel.materialize([earlier, f.message])
      expect(kernel.outcomeOf(bytesToHex(f.message.opId))).toMatchObject({ outcome: 'rejected', rejectionCode: 'operation_conflict' })
      const next = await f.certify([earlier, f.message], f.authorityRef)
      expect(next.certificate.result).toEqual({ present: false, value: null })
      expect(next.certificate.coverage.count).toBe(2)
      const changed = await f.sign(genesisLogId(f.genesis), f.sender, 4n, [{ topic: '$outbox', input: { command: 'send', arguments: { ...f.sealed.batch, target: 'fe'.repeat(32) } } }])
      const conflict = new TopicKernel({ genesis: f.genesis, cas: f.cas, observationContext: context, sqliteDriver })
      try { await conflict.materialize([f.message, changed]); expect(conflict.outcomeOf(bytesToHex(changed.opId))).toMatchObject({ outcome: 'rejected', rejectionCode: 'operation_conflict' }) }
      finally { conflict.dispose() }
    } finally { kernel.dispose() }
  })

  it('uses the full execution cut for knowledge and reconciles the original witness without native acceptance rules', async () => {
    const f = await fixture(), projection = { kind: 'json-path' as const, topic: '$outbox', path: [] }
    const empty = await createSequenceObservation({ genesis: f.genesis, cas: f.cas, operations: [], projection, ...limits, sandboxOptions: { sqliteDriver } })
    const ref = await putObservationCertificate(f.cas, empty), messageRef = await putObservationCertificate(f.cas, f.certificate)
    const learned = await VerifiedObservationContext.verify([ref, messageRef], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
    expect(learned.resolve(f.source, projection)).toMatchObject({ status: 'reconciling', required: [bytesToHex(f.message.opId)] })
    const merged = await reconcileReplayObservations([empty], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver }, support: [f.certificate], observationRefs: [f.authorityRef] })
    expect(merged?.coverage.count).toBe(1)
    await expect(verifyPublicObservation({ cas: f.cas, ...limits, sandboxOptions: { sqliteDriver }, ref: await putObservationCertificate(f.cas, merged!) })).resolves.toMatchObject({ status: 'observation-verified' })
  })

  it('withdraws the certified source result when independently learned authority revokes the grant', async () => {
    const f = await fixture(), ref = await putObservationCertificate(f.cas, f.certificate)
    const initial = await VerifiedObservationContext.verify([ref], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
    const removed = await f.authorityReceipt(true), learned = await VerifiedObservationContext.verify([removed], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
    const joined = VerifiedObservationContext.join([initial, learned])
    expect(joined.values[observationContextKey(f.source, f.draft.projection)]).toMatchObject({ status: 'reconciling', result: null })
    const next = await f.certify([f.message], removed)
    expect(next.certificate.result).toEqual({ present: false, value: null })
    const maintained = await VerifiedObservationContext.verify([ref, removed, await putObservationCertificate(f.cas, next.certificate)], { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })
    expect(maintained.resolve(f.source, f.draft.projection).sufficient[0]?.result).toEqual({ present: false, value: null })
    expect(VerifiedObservationContext.join([learned, initial]).digest).toBe(joined.digest)
  })

  it('rejects source, result, execution query and ciphertext opening substitution', async () => {
    const f = await fixture()
    const forged: OutboxObservationCertificate = { ...f.certificate, result: { present: false, value: null } }
    await expect(verifyPublicObservation({ ref: await putObservationCertificate(f.cas, forged), cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    await expect(createOutboxObservation({ ...f.draft, source: 'ff'.repeat(32) }, { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })).rejects.toThrow('OUTBOX_EXECUTION_REQUIRED')
    const wrongQuery = await createSequenceObservation({ genesis: f.genesis, cas: f.cas, operations: [f.message.signed], projection: { kind: 'json-path', topic: '$outbox', path: [] }, observationRefs: [f.authorityRef], ...limits, sandboxOptions: { sqliteDriver } })
    await expect(createOutboxObservation({ ...f.draft, outbox: { ...f.draft.outbox, executionRef: await putObservationCertificate(f.cas, wrongQuery) } }, { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })).rejects.toThrow('OUTBOX_EXECUTION_MISMATCH')
    const foreign = { ...f.certificate, outbox: { ...f.certificate.outbox, operationRef: observationId(f.certificate) } }
    await expect(verifyPublicObservation({ ref: await putObservationCertificate(f.cas, foreign), cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })).rejects.toThrow()
    const wrongLeaf = await f.cas.put(utf8('{"format":"chronolog-outbox-leaf/v1","index":0,"leaf":{"commitment":"' + '00'.repeat(32) + '","ciphertext":"' + '00'.repeat(16) + '"}}'), [], 'public')
    await expect(createOutboxObservation({ ...f.draft, outbox: { ...f.draft.outbox, leafRef: casRef(wrongLeaf) } }, { cas: f.cas, ...limits, sandboxOptions: { sqliteDriver } })).rejects.toThrow('OUTBOX_PATH_MISMATCH')
  })
})
