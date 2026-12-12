import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { computeFactId, encodeKernelCbor, verifySignedFact, verifyEnvelopeOuter } from '@chronolog/kernel'
import { AuthorityRegisters, AUTHORITY_DOMAIN, applyAuthorityFact, evaluateAuthority } from './datalog-authority.js'
import { authorityGenesisOf, targetMatchesLog } from './log-session-genesis.js'
import type { DomainLogGenesis, DomainSpec, StoredLogEntry } from './log-session-types.js'

export * from './log-notary-signatures.js'
import {verifyNotaryReceipt,type NotaryReceipt} from './log-notary-signatures.js'
export function compareReceipt(a: NotaryReceipt, b: NotaryReceipt): number {
  return a.receivedAtMs - b.receivedAtMs || (a.factId < b.factId ? -1 : a.factId > b.factId ? 1 : 0)
}
export function evaluateNotaryAuthority(genesis: DomainLogGenesis, receiptedEntries: readonly StoredLogEntry[], atTimeMs?: number) {
  const rules = authorityGenesisOf(genesis)
  let registers = AuthorityRegisters.initial(rules)
  let latestTimeMs = 0
  const snapshots = new Map<number, AuthorityRegisters>()
  const seen = new Set<string>()
  for (const e of [...receiptedEntries].sort((a, b) => compareReceipt(a.receipt, b.receipt))) {
    const { receipt, publicFact } = e
    if (atTimeMs !== undefined && receipt.receivedAtMs > atTimeMs) break
    if (e.domain !== AUTHORITY_DOMAIN || receipt.domain !== e.domain || e.label !== 'public' || publicFact === undefined || receipt.logId !== genesis.logId || receipt.factId !== e.factId || computeFactId(publicFact) !== e.factId || !verifyNotaryReceipt(receipt, genesis.notaryPublicKeyHex)) throw new Error('NOTARY_AUTHORITY_RECEIPT_INVALID')
    if (seen.has(e.factId)) continue
    seen.add(e.factId)
    latestTimeMs = receipt.receivedAtMs
    const result = applyAuthorityFact(rules, registers, evaluateAuthority(rules, registers, latestTimeMs), publicFact, latestTimeMs)
    if (result.ok) registers = result.registers
    snapshots.set(latestTimeMs, registers)
  }
  return { registers, evaluation: evaluateAuthority(rules, registers, atTimeMs ?? latestTimeMs), latestTimeMs, snapshots }
}
export function entryFactId(e: Pick<StoredLogEntry, 'publicFact' | 'encryptedEnvelope'>): string | null {
  if (e.publicFact !== undefined) return computeFactId(e.publicFact)
  const env = e.encryptedEnvelope
  if (env === undefined) return null
  return env.outerNoticeHeader !== undefined ? env.outerNoticeHeader.factHash : bytesToHex(sha256Sync(encodeKernelCbor(env)))
}

export function validReceiptedEntry(genesis: DomainLogGenesis, spec: DomainSpec, e: StoredLogEntry): boolean {
  const r = e.receipt
  if (!r || r.logId !== genesis.logId || r.domain !== spec.domain || e.domain !== spec.domain || e.factId !== r.factId || e.label !== spec.label || !verifyNotaryReceipt(r, genesis.notaryPublicKeyHex)) return false
  const body = e.publicFact ?? e.encryptedEnvelope
  if (!body) return spec.domain !== AUTHORITY_DOMAIN
  if ((e.publicFact !== undefined) !== (spec.label === 'public') || (!!e.publicFact === !!e.encryptedEnvelope) || !targetMatchesLog(body.target, genesis) || body.label !== spec.label || e.authorTime !== (body.authorTime ?? 0) || entryFactId(e) !== e.factId) return false
  return e.publicFact ? verifySignedFact(e.publicFact) : verifyEnvelopeOuter(e.encryptedEnvelope!, () => true).ok
}
