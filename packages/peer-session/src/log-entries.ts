import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { computeFactId, encodeKernelCbor, verifySignedFact, verifyEnvelopeOuter, type SignedFact } from '@chronolog/kernel'
import { AuthorityRegisters, AUTHORITY_DOMAIN, applyAuthorityFact, evaluateAuthority } from './datalog-authority.js'
import { authorityGenesisOf, targetMatchesLog } from './log-session-genesis.js'
import type { DomainLogGenesis, DomainSpec, StoredLogEntry } from './log-session-types.js'

export * from './log-signatures.js'

/** Authored order: author time, then fact id. */
export function compareAuthored(a: { readonly t: number; readonly id: string }, b: { readonly t: number; readonly id: string }): number {
  return a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
}

/**
 * Fold authority facts in authored order (`(authorTime, factId)`), each checked against the state
 * before it at its author time; rejected facts change nothing. Snapshots are keyed by author time
 * (the state after every fact at that millisecond).
 */
export function evaluateLogAuthority(genesis: DomainLogGenesis, facts: readonly SignedFact[], atTimeMs?: number) {
  const rules = authorityGenesisOf(genesis)
  let registers = AuthorityRegisters.initial(rules)
  let latestTimeMs = 0
  const snapshots = new Map<number, AuthorityRegisters>()
  const seen = new Set<string>()
  const rows = facts.map(fact => ({ fact, id: computeFactId(fact), t: fact.authorTime ?? 0 })).sort(compareAuthored)
  for (const { fact, id, t } of rows) {
    if (atTimeMs !== undefined && t > atTimeMs) break
    if (seen.has(id)) continue
    seen.add(id)
    latestTimeMs = Math.max(latestTimeMs, t)
    const result = applyAuthorityFact(rules, registers, evaluateAuthority(rules, registers, t), fact, t)
    if (result.ok) registers = result.registers
    snapshots.set(t, registers)
  }
  return { registers, evaluation: evaluateAuthority(rules, registers, atTimeMs ?? latestTimeMs), latestTimeMs, snapshots }
}

export function entryFactId(e: Pick<StoredLogEntry, 'publicFact' | 'encryptedEnvelope'>): string | null {
  if (e.publicFact !== undefined) return computeFactId(e.publicFact)
  const env = e.encryptedEnvelope
  if (env === undefined) return null
  return env.outerNoticeHeader !== undefined ? env.outerNoticeHeader.factHash : bytesToHex(sha256Sync(encodeKernelCbor(env)))
}

/**
 * Whether a stored entry is well formed for `spec` on this log, whoever sent it: its body hashes to
 * its id, it targets this log under the domain's label, its author time is the body's, and the
 * author's (or the envelope's outer) signature holds. A body withdrawn by the log may be absent.
 */
export function validLogEntry(genesis: DomainLogGenesis, spec: DomainSpec, e: StoredLogEntry): boolean {
  if (e.domain !== spec.domain || e.label !== spec.label) return false
  const body = e.publicFact ?? e.encryptedEnvelope
  // Withdrawn or pruned: the caller checks which (the withdrawn register, a checkpoint)
  if (!body) return spec.domain !== AUTHORITY_DOMAIN
  if ((e.publicFact !== undefined) !== (spec.label === 'public') || (!!e.publicFact === !!e.encryptedEnvelope) || !targetMatchesLog(body.target, genesis) || body.label !== spec.label || e.authorTime !== (body.authorTime ?? 0) || entryFactId(e) !== e.factId) return false
  return e.publicFact ? verifySignedFact(e.publicFact) : verifyEnvelopeOuter(e.encryptedEnvelope!, () => true).ok
}
