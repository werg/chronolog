import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, signMLDSA65, type JsonValue } from '@chronolog/protocol'
import { decodeRecord, encodeRecord, evidenceDigest, type AdmissionEvidence, type SigningIdentity } from '@chronolog/authority'
import { SETTLEMENT_CANONICAL_LIMITS, settlementStatementId, type SettlementStatement } from '@chronolog/authority/settlement'
import type { AtomicDomainRevision, AtomicStoreDomain, BytesStore } from '@chronolog/records'
import type { ApplicationSession } from './session.js'
import { QUORUM_SETTLEMENT_MODULE } from './settlement.js'
import type { SettledReadView } from './settled-view.js'

export interface ApplicationTransactionRequest {
  readonly request: string
  readonly owners: readonly string[]
  readonly throughMs: number | bigint
}
export interface ApplicationTransactionReceipt {
  readonly format: 'chronolog-application-transaction/v1'
  readonly domain: string
  readonly request: string
  readonly owners: readonly string[]
  readonly throughMs: number
  readonly statements: readonly SettlementStatement[]
}
export type ApplicationTransactionResult = { readonly kind: 'committed'; readonly receipt: ApplicationTransactionReceipt }
  | { readonly kind: 'pending' | 'unsupported' | 'stale'; readonly reason: string }
export interface ApplicationSpaceRead {
  readonly revision: AtomicDomainRevision
  readonly owners: ReadonlyMap<string, SettledReadView>
  release(): void | Promise<void>
}
export type ApplicationSpaceReadResult = { readonly kind: 'settled'; readonly capture: ApplicationSpaceRead }
  | { readonly kind: 'pending'; readonly reason: string }
interface TransactionHost {
  readonly domain: AtomicStoreDomain
  readonly signer: SigningIdentity
  readonly owners: readonly ApplicationSession[]
}
const canonical = (value: unknown) => canonicalJson(value as JsonValue, SETTLEMENT_CANONICAL_LIMITS)
const receiptKey = (domain: string, request: string) => `chronolog-space:${domain}:request:${bytesToHex(sha256Sync(utf8(request)))}`
const ownerKey = (domain: string, owner: string) => `chronolog-space:${domain}:owner:${owner}`
const validOwnerList = (owners: readonly string[]) => owners.length >= 2 && owners.length <= 32 &&
  owners.every((owner, index) => /^[0-9a-f]{64}$/u.test(owner) && (index === 0 || owner > owners[index - 1]!))
function sameRequest(receipt: ApplicationTransactionReceipt, request: ApplicationTransactionRequest, domain: string): void {
  if (receipt.format !== 'chronolog-application-transaction/v1' || receipt.domain !== domain || receipt.request !== request.request ||
      receipt.throughMs !== Number(request.throughMs) || canonical(receipt.owners) !== canonical([...request.owners].sort())) throw new Error('APPLICATION_TRANSACTION_REQUEST_CONFLICT')
}
async function existing(store: BytesStore, host: TransactionHost, request: ApplicationTransactionRequest): Promise<ApplicationTransactionReceipt | null> {
  const bytes = await store.get(receiptKey(host.domain.id, request.request))
  if (bytes === null) return null
  const receipt = decodeRecord<ApplicationTransactionReceipt>(bytes)
  sameRequest(receipt, request, host.domain.id)
  return receipt
}
function supported(session: ApplicationSession, host: TransactionHost): boolean {
  const contract = session.admission.consensus()?.contract
  if (contract?.verifier.module !== QUORUM_SETTLEMENT_MODULE || contract.verifier.export !== 'default' || contract.config === null ||
      typeof contract.config !== 'object' || Array.isArray(contract.config)) return false
  const config = contract.config as Readonly<Record<string, JsonValue>>
  return config.transactionDomain === host.domain.id && config.driver === undefined && config.threshold === 1 &&
    Array.isArray(config.members) && config.members.length === 1 && config.members[0] === host.signer.publicKey
}
/** The only publication is ordinary session evidence, all participants under one strict store fence. */
export async function commitApplicationSettlement(host: TransactionHost, request: ApplicationTransactionRequest): Promise<ApplicationTransactionResult> {
  const owners = [...request.owners].sort(), throughMs = Number(request.throughMs)
  if (typeof request.request !== 'string' || request.request.length < 1 || request.request.length > 512 || !validOwnerList(owners) ||
      !Number.isSafeInteger(throughMs) || throughMs < 0 || canonical(owners) !== canonical(host.owners.map(owner => owner.logId).sort())) throw new Error('APPLICATION_TRANSACTION_INVALID')
  if (host.owners.some(session => !supported(session, host))) return { kind: 'unsupported', reason: 'APPLICATION_TRANSACTION_SHARED_AUTHORITY_REQUIRED' }
  const context = { transaction: { domain: host.domain.id, request: request.request, owners } }
  const staged = await host.domain.transact(async store => {
    const prior = await existing(store, host, request)
    if (prior !== null) return { kind: 'committed' as const, receipt: prior }
    const statements: SettlementStatement[] = []
    for (const owner of [...host.owners].sort((a, b) => a.logId < b.logId ? -1 : a.logId > b.logId ? 1 : 0)) {
      await owner.syncFromStore()
      const head = await store.get(ownerKey(host.domain.id, owner.logId))
      const expected = head === null ? null : new TextDecoder('utf-8', { fatal: true }).decode(head)
      if ((owner.admission.consensus()?.frontier?.id ?? null) !== expected) return { kind: 'pending' as const, reason: 'APPLICATION_TRANSACTION_OWNER_BEHIND' }
      const prepared = await owner.admission.prepareSettlement({ throughMs, context })
      if (prepared.kind !== 'prepared') return prepared
      statements.push(prepared.statement)
    }
    // The signer output stays inside the overlay until the shared fence commits. Failed
    // conditional publication exposes neither this signature nor any participant evidence.
    const message = canonical(['chronolog/input-transaction-signature/v1', host.domain.id, request.request, statements])
    const signature = { signer: host.signer.publicKey, signature: bytesToHex(await signMLDSA65(host.signer.privateKey, utf8(message))) }
    const proof = { domain: host.domain.id, request: request.request, statements, signatures: [signature] }
    for (const statement of statements) {
      const evidence: AdmissionEvidence = { kind: 'settlement', payload: statement as unknown as JsonValue,
        data: { commit: proof as unknown as JsonValue, readiness: null } }
      const key = await evidenceDigest(evidence)
      await store.put(`v2/${statement.logId}/evidence/${key}`, encodeRecord(evidence))
      await store.put(ownerKey(host.domain.id, statement.logId), utf8(settlementStatementId(statement)))
    }
    const receipt: ApplicationTransactionReceipt = { format: 'chronolog-application-transaction/v1', domain: host.domain.id,
      request: request.request, owners, throughMs, statements }
    await store.put(receiptKey(host.domain.id, request.request), encodeRecord(receipt))
    return { kind: 'committed' as const, receipt }
  })
  if (staged.kind === 'stale') return { kind: 'stale', reason: 'APPLICATION_TRANSACTION_CONTENDED' }
  if (staged.value.kind !== 'committed') return staged.value
  await Promise.all(host.owners.map(owner => owner.syncFromStore()))
  return staged.value
}
/** Capture all committed owner views under the same publication fence; missing owners stay pending. */
export async function readApplicationSettlement(host: TransactionHost): Promise<ApplicationSpaceReadResult> {
  const discard = (result: { readonly captures: Map<string, SettledReadView> }) => { for (const view of result.captures.values()) view.release() }
  const captured = await host.domain.read(async store => {
    const captures = new Map<string, SettledReadView>()
    try {
      for (const owner of host.owners) {
        const bytes = await store.get(ownerKey(host.domain.id, owner.logId))
        if (bytes === null) return { captures, complete: false }
        await owner.syncFromStore()
        const view = await owner.settledReadView()
        if (view.kind !== 'settled') return { captures, complete: false }
        captures.set(owner.logId, view.capture)
        if (view.capture.settlement.id !== new TextDecoder('utf-8', { fatal: true }).decode(bytes)) return { captures, complete: false }
      }
      return { captures, complete: true }
    } catch (error) { discard({ captures }); throw error }
  }, 16, discard)
  if (!captured.value.complete) { discard(captured.value); return { kind: 'pending', reason: 'APPLICATION_TRANSACTION_INPUTS_UNAVAILABLE' } }
  let released = false
  return { kind: 'settled', capture: Object.freeze({ revision: captured.revision, owners: captured.value.captures,
    release: () => { if (!released) { released = true; discard(captured.value) } } }) }
}
