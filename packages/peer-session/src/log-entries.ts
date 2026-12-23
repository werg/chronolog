import { throwHostFault } from '@chronolog/canonical'
import { readEntry, type LogEntry } from '@chronolog/kernel'
import { entryHolds, entryRow, type OuterEntry } from './entry-log.js'
import type { WholeKey } from './log-keys.js'
import { AuthorityFoldSession, AuthorityRegisters, applyAuthorityEntry } from './datalog-authority.js'
import type { ReferenceResult } from '@chronolog/datalog'
import { authorityGenesisOf, familyAdmission } from './log-session-genesis.js'
import type { DomainLogGenesis, DomainRecord, StoredLogEntry, PullAfterResponse } from './log-session-types.js'

export * from './log-signatures.js'

// Pages of entries, statements and votes share one more flag. Each cursor can advance
// alone, including when a checkpoint filters every statement in the page.
export function checkPullProgress(page: PullAfterResponse, cursor: string, anchorsAfter: string, votesAfter = ''): void {
  if (typeof page.next !== 'string' || typeof page.nextAnchors !== 'string' || typeof page.nextVotes !== 'string') throw new Error('LOG_PULL_INVALID')
  if (page.more && page.next === cursor && page.nextAnchors === anchorsAfter && page.nextVotes === votesAfter) throw new Error('LOG_PAGE_STALLED')
}

/** Authored order: author time, then id. */
export function compareAuthored(a: { readonly t: number; readonly id: string }, b: { readonly t: number; readonly id: string }): number {
  return a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
}

/**
 * Fold the authority's entries in authored order (`(time, id)`), each checked against the state
 * before it at its time; rejected ones change nothing. Snapshots are keyed by time
 * (the state after every entry at that millisecond). Their signatures were checked when they were taken.
 */
/** Internal helper returning the live `AuthorityFoldSession` so `LogAuthorityView.#extend` reuses it. */
export function foldLogAuthority(
  genesis: DomainLogGenesis,
  entries: readonly LogEntry[],
  atTimeMs?: number,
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
  const rows = entries.map(entry => ({ entry, id: entry.id, t: entry.head.at! })).sort(compareAuthored)
  for (const { entry, id, t } of rows) {
    if (base && t <= base.throughMs) continue
    if (atTimeMs !== undefined && t > atTimeMs) break
    if (seen.has(id)) continue
    seen.add(id)
    latestTimeMs = Math.max(latestTimeMs, t)
    const result = applyAuthorityEntry(rules, registers, placeholder, entry, t, fold)
    if (result.ok) registers = result.registers
    snapshots.set(t, registers)
  }
  return { registers, evaluation: fold.snapshot(), latestTimeMs, snapshots, fold }
}

export function evaluateLogAuthority(genesis: DomainLogGenesis, entries: readonly LogEntry[], atTimeMs?: number) {
  const { registers, evaluation, latestTimeMs, snapshots } = foldLogAuthority(genesis, entries, atTimeMs)
  return { registers, evaluation, latestTimeMs, snapshots }
}

/** An entry with whose keys it is signed, once it was found to belong where it is and its signatures hold. */
export interface CheckedEntry { readonly row: StoredLogEntry; readonly outer: OuterEntry; /** What it says, where it is in clear. */ readonly entry: LogEntry | null }

/** `bytes` as an entry of `spec`'s domain on this log, whoever sent them; null where they are none, or not signed by those they name. */
export function checkedEntry(genesis: DomainLogGenesis, spec: DomainRecord, bytes: Uint8Array, keys: readonly WholeKey[]): CheckedEntry | null {
  try {
    const { row, outer } = entryRow(genesis.logId, spec, bytes), entry = 'sealing' in outer.entry ? null : readEntry(outer.entry, outer)
    return (entry !== null && familyAdmission(entry, genesis) !== null) || !entryHolds(outer, keys) ? null : { row, outer, entry }
  } catch (err) { throwHostFault(err); return null }
}
