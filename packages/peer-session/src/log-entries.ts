import { throwHostFault } from '@chronolog/canonical'
import { readEntry, type LogEntry } from '@chronolog/kernel'
import { entryHolds, entryRow, type OuterEntry } from './entry-log.js'
import type { KeyOf } from './log-keys.js'
import { AuthorityFoldSession, AuthorityRegisters, applyAuthorityEntry } from './datalog-authority.js'
import type { AuthorityCheck } from './authority-sources.js'
import type { ReferenceResult } from '@chronolog/datalog'
import { authorityGenesisOf, familyAdmission } from './log-session-genesis.js'
import type { DomainLogGenesis, DomainRecord, StoredLogEntry, PullAfterResponse } from './log-session-types.js'


/** Fixed-width millisecond coordinates sort lexicographically in both storage backends. */
export function logTimeKey(ms: number): string {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms >= 1e15) throw new Error('LOG_TIME_INVALID')
  return String(ms).padStart(15, '0')
}

// Pages of entries and votes share one more flag. Each cursor can advance alone.
export function checkPullProgress(page: PullAfterResponse, cursor: string, votesAfter: string): void {
  if (typeof page.next !== 'string' || typeof page.nextVotes !== 'string') throw new Error('LOG_PULL_INVALID')
  if (page.more && page.next === cursor && page.nextVotes === votesAfter) throw new Error('LOG_PAGE_STALLED')
}

/** Authored order: author time, then id. */
export function compareAuthored(a: { readonly t: number; readonly id: string }, b: { readonly t: number; readonly id: string }): number {
  return a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
}

/** A change of the rules, and from when on it counts. */
export interface PlacedChange { readonly entry: LogEntry; readonly t: number }
/**
 * Where changes count that come in this order after all that stands up to `closedMs`: each from its own date, but never before
 * the rules are open again, and never before one that stands ahead of it (docs/ONE_TREE.md, "Who orders the rules").
 */
export function placedAfter(closedMs: number, entries: readonly LogEntry[]): PlacedChange[] {
  let t = closedMs + 1
  return entries.map(entry => ({ entry, t: t = Math.max(t, entry.head.at!) }))
}
export const inAuthoredOrder = (entries: Iterable<LogEntry>): LogEntry[] => [...entries].sort((a, b) => compareAuthored({ t: a.head.at!, id: a.id }, { t: b.head.at!, id: b.id }))

/**
 * Fold changes of the rules in their order, each checked against the state
 * before it at its time; rejected ones change nothing. Snapshots are keyed by time
 * (the state after every entry at that millisecond). Their signatures were checked when they were taken.
 */
/** Internal helper returning the live `AuthorityFoldSession` so `LogAuthorityView.#extend` reuses it. */
export function foldLogAuthority(
  genesis: DomainLogGenesis,
  rows: readonly PlacedChange[],
  base?: { readonly throughMs: number; readonly registers: AuthorityRegisters },
  check?: AuthorityCheck,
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
  for (const { entry, t } of rows) {
    if (base && t <= base.throughMs) continue
    if (seen.has(entry.id)) continue
    seen.add(entry.id)
    latestTimeMs = Math.max(latestTimeMs, t)
    const result = applyAuthorityEntry(rules, registers, placeholder, entry, t, fold, check)
    if (result.ok) registers = result.registers
    snapshots.set(t, registers)
  }
  return { registers, evaluation: fold.snapshot(), latestTimeMs, snapshots, fold }
}

export function evaluateLogAuthority(genesis: DomainLogGenesis, entries: readonly LogEntry[], check?: AuthorityCheck) {
  const { registers, evaluation, latestTimeMs, snapshots } = foldLogAuthority(genesis, placedAfter(Number.NEGATIVE_INFINITY, inAuthoredOrder(entries)), undefined, check)
  return { registers, evaluation, latestTimeMs, snapshots }
}

/** An entry with whose keys it is signed, once it was found to belong where it is and its signatures hold. */
export interface CheckedEntry { readonly row: StoredLogEntry; readonly outer: OuterEntry; /** What it says, where it is in clear. */ readonly entry: LogEntry | null }

/** `bytes` as an entry of `spec`'s domain on this log, whoever sent them; null where they are none, or not signed by those they name. */
export function checkedEntry(genesis: DomainLogGenesis, spec: DomainRecord, bytes: Uint8Array, keyOf: KeyOf): CheckedEntry | null {
  try {
    const { row, outer } = entryRow(genesis.logId, spec, bytes), entry = 'sealing' in outer.entry ? null : readEntry(outer.entry, outer)
    return (entry !== null && familyAdmission(entry, genesis) !== null) || !entryHolds(outer, keyOf) ? null : { row, outer, entry }
  } catch (err) { throwHostFault(err); return null }
}
