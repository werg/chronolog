import { domainLabel } from './domain-records.js'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { computeFactId, encodeKernelCbor, verifySignedFact, verifyEnvelopeOuter, type SignedFact } from '@chronolog/kernel'
import { AuthorityFoldSession, AuthorityRegisters, AUTHORITY_DOMAIN, applyAuthorityFact } from './datalog-authority.js'
import type { ReferenceResult } from '@chronolog/datalog'
import { admitsFact, authorityGenesisOf, targetMatchesLog } from './log-session-genesis.js'
import type { DomainLogGenesis, DomainRecord, StoredLogEntry, PullAfterResponse } from './log-session-types.js'

export * from './log-signatures.js'

// Pages of entries, statements and votes share one more flag. Each cursor can advance
// alone, including when a checkpoint filters every statement in the page.
export function checkPullProgress(page: PullAfterResponse, cursor: string, anchorsAfter: string, votesAfter = ''): void {
  if (typeof page.next !== 'string' || typeof page.nextAnchors !== 'string' || typeof page.nextVotes !== 'string') throw new Error('LOG_PULL_INVALID')
  if (page.more && page.next === cursor && page.nextAnchors === anchorsAfter && page.nextVotes === votesAfter) throw new Error('LOG_PAGE_STALLED')
}

/** Authored order: author time, then fact id. */
export function compareAuthored(a: { readonly t: number; readonly id: string }, b: { readonly t: number; readonly id: string }): number {
  return a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
}

/**
 * Fold authority facts in authored order (`(authorTime, factId)`), each checked against the state
 * before it at its author time; rejected facts change nothing. Snapshots are keyed by author time
 * (the state after every fact at that millisecond). `signaturesChecked`: every fact's signature was
 * verified when it was taken (a replica's own authority view), so the fold does not check them again.
 */
/** Internal helper returning the live `AuthorityFoldSession` so `LogAuthorityView.#extend` reuses it. */
export function foldLogAuthority(
  genesis: DomainLogGenesis,
  facts: readonly SignedFact[],
  atTimeMs?: number,
  signaturesChecked = false,
  base?: { readonly throughMs: number; readonly registers: AuthorityRegisters },
) {
  const rules = authorityGenesisOf(genesis)
  let registers = base ? base.registers.clone() : AuthorityRegisters.initial(rules)
  // Per-fold incremental engine: O(delta) base updates and O(1) live indexed lookups, snapshot once at the end.
  const fold = new AuthorityFoldSession(rules, registers)
  const placeholder = undefined as unknown as ReferenceResult
  let latestTimeMs = base ? base.throughMs : 0
  const snapshots = new Map<number, AuthorityRegisters>()
  if (base) snapshots.set(base.throughMs, registers)
  const seen = new Set<string>()
  const rows = facts.map(fact => ({ fact, id: computeFactId(fact), t: fact.authorTime ?? 0 })).sort(compareAuthored)
  for (const { fact, id, t } of rows) {
    if (base && t <= base.throughMs) continue
    if (atTimeMs !== undefined && t > atTimeMs) break
    if (seen.has(id)) continue
    seen.add(id)
    latestTimeMs = Math.max(latestTimeMs, t)
    const result = applyAuthorityFact(rules, registers, placeholder, fact, t, signaturesChecked, fold, id)
    if (result.ok) registers = result.registers
    snapshots.set(t, registers)
  }
  return { registers, evaluation: fold.snapshot(), latestTimeMs, snapshots, fold }
}

export function evaluateLogAuthority(genesis: DomainLogGenesis, facts: readonly SignedFact[], atTimeMs?: number, signaturesChecked = false) {
  const { registers, evaluation, latestTimeMs, snapshots } = foldLogAuthority(genesis, facts, atTimeMs, signaturesChecked)
  return { registers, evaluation, latestTimeMs, snapshots }
}

export function entryFactId(e: Pick<StoredLogEntry, 'publicFact' | 'encryptedEnvelope'>): string | null {
  if (e.publicFact !== undefined) return computeFactId(e.publicFact)
  const env = e.encryptedEnvelope
  if (env === undefined) return null
  return bytesToHex(sha256Sync(encodeKernelCbor(env)))
}

/**
 * Whether a stored entry is well formed for `spec` on this log, whoever sent it: its body hashes to
 * its id, it targets this log under the domain's label, its author time is the body's, and the
 * author's (or the envelope's outer) signature holds. A body withdrawn by the log may be absent.
 */
export function validLogEntry(genesis: DomainLogGenesis, spec: DomainRecord, e: StoredLogEntry): boolean {
  return wellFormedLogEntry(genesis, spec, e) && logEntrySignatureHolds(e)
}

/**
 * `validLogEntry` without the signature: the entry's shape, target, label and time, and its body
 * hashing to its id. A public entry's id is the SHA-256 of its fact with the signature, so an entry
 * whose id a device already holds as verified is that verified fact, byte for byte.
 */
export function wellFormedLogEntry(genesis: DomainLogGenesis, spec: DomainRecord, e: StoredLogEntry): boolean {
  if (e.domain !== spec.domain || e.label !== domainLabel(spec)) return false
  const body = e.publicFact ?? e.encryptedEnvelope
  // Withdrawn or pruned: the caller checks which (the withdrawn register, a checkpoint)
  if (!body) return spec.domain !== AUTHORITY_DOMAIN
  return (e.publicFact !== undefined) === (domainLabel(spec) === 'public') && !!e.publicFact !== !!e.encryptedEnvelope && (e.publicFact !== undefined ? admitsFact(e.publicFact, genesis) : targetMatchesLog(body.target, genesis)) &&
    body.label === domainLabel(spec) && e.authorTime === (body.authorTime ?? 0) && entryFactId(e) === e.factId
}

/** The author's signature of a public entry, or the outer signature of an envelope (a withdrawn body has none to check). */
export function logEntrySignatureHolds(e: StoredLogEntry): boolean {
  if (e.publicFact !== undefined) return verifySignedFact(e.publicFact)
  if (e.encryptedEnvelope !== undefined) return verifyEnvelopeOuter(e.encryptedEnvelope, () => true).ok
  return true
}
