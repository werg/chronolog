/**
 * The authority's history before the signed state that a session started from: read, checked against that state, and kept. Loaded with the first need for it: a page that starts
 * from such a state needs none of it.
 */
import { perfCount, throwHostFault } from '@chronolog/canonical'
import type { LogEntry, SignatureCheck } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { checksOf, entryRow, signerKeys, votesDomain, votesRecord, votesStanding, type EntryLogs, type IncomingEntry, type TakeOptions } from './entry-log.js'
import type { DomainDecisions } from './log-anchors.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { checkedEntry } from './log-entries.js'
import { type KeyOf, keysBeside, type LogKeys, type WholeKey } from './log-keys.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogCheckpointBase } from './log-session-checkpoint-format.js'
import type { LogSessionStore } from './log-session-store.js'
import type { DomainLogGenesis, DomainRecord, StoredLogEntry } from './log-session-types.js'

/** How long after the signers' statements did not decide the authority's history they are read again. */
const AUTHORITY_UNDECIDED_RETRY_MS = 5_000
/** The most pages the authority's history before a checkpoint is read in. */
const AUTHORITY_HISTORY_PAGES = 4_096

/** A second session on the same log that starts from no state and keeps nothing, for its authority alone. */
export interface AloneSession {
  take(entries: readonly IncomingEntry[], options: TakeOptions): Promise<unknown>
  takeVotes(entries: readonly IncomingEntry[], options: TakeOptions): Promise<unknown>
  pull(): Promise<unknown>
  /** What the votes make of the authority. */
  decided(): DomainDecisions | null
  /** The authority as it stands in it. */
  view(): LogAuthorityView
  close(): Promise<void>
}

export interface AuthorityHistoryAccess {
  readonly logId: string
  readonly host: LogServiceApi | null
  readonly keyOf: KeyOf
  /** The keys of this log's people, by their ids. */
  readonly keys: Pick<LogKeys, 'add'>
  /** The whole keys of whoever signed these entries. */
  signersKeys(entries: readonly Uint8Array[]): readonly WholeKey[]
  /** When the votes last did not decide the authority (wall clock): they are not read again at once. */
  readonly seen: { undecidedAtMs: number }
  readonly bases: ReadonlyMap<string, LogCheckpointBase>
  readonly domains: ReadonlyMap<string, DomainRecord>
  readonly entries: EntryLogs
  readonly store: LogSessionStore | null
  view(): LogAuthorityView | null
  readonly genesis: DomainLogGenesis
  /** The authority's own record. */
  rights(): DomainRecord
  online(): boolean
  closing(): boolean
  pull(from: { readonly entries: string; readonly votes: string }): ReturnType<LogServiceApi['pullAfter']>
  prewarm(checks: readonly SignatureCheck[], priority: 'ingest'): Promise<void>
  readyFor(entries: readonly LogEntry[]): Promise<void>
  lacksHistory(domain: string): 'fold' | 'finality' | null
  interrupted(domain: string): boolean
  /** The history is here. What waited for it in `lacked` goes on. */
  historyRead(lacked: readonly string[]): void
  alone(): AloneSession
}

interface AuthorityPast {
  readonly entries: readonly { readonly row: StoredLogEntry; readonly entry: LogEntry }[]
  readonly votes: readonly StoredLogEntry[]
}

/** Reads the history and stores it. Whether it shows that the base is wrong. */
export async function loadHistory(own: AuthorityHistoryAccess): Promise<boolean> {
  const base = own.bases.get(AUTHORITY_DOMAIN), view = own.view()
  if (base === undefined || view === null) return false
  let lacked: string[] = []
  const lacking = () => [...own.domains.keys()].filter(d => { const lacks = own.lacksHistory(d); return lacks === 'finality' || (lacks === 'fold' && own.interrupted(d)) })
  // Their batches say where the changes stand, so all of them are read
  if (view.base?.registers.order != null) {
    const came = await decided(own, base, read => { lacked = lacking(); return view.completeFrom(read) })
    if (came === null) throw new Error('AUTHORITY_UNDECIDED: the batches the service gives do not reach the checkpoint of the rules')
    if (came === 'complete') own.historyRead(lacked)
    return came === 'wrong'
  }
  const complete = async (entries: readonly LogEntry[]): Promise<ReturnType<LogAuthorityView['completeHistory']>> => {
    await own.readyFor(entries)
    const lacks = lacking(), came = view.completeHistory(entries)
    if (came === 'complete') lacked = lacks
    return came
  }
  // Kept on this device since an earlier session, or read now
  if (view.pastEntries().length === 0 || await complete(view.pastEntries()) !== 'complete') {
    const { entries: held, votes } = await readHistory(own, base).catch((error: unknown): AuthorityPast => {
      // No host gives it: what came over links may be all of it. The votes are stored already
      const here = own.entries.of(AUTHORITY_DOMAIN).flatMap(entry => entry.head.at! > base.throughMs ? [] : [{ row: own.entries.row(AUTHORITY_DOMAIN, entry.copy)!, entry }])
      if (here.length === 0) throw error
      return { entries: here, votes: [] }
    })
    // Replaced or dropped meanwhile: the new base is checked on its own
    const over = (): boolean => own.bases.get(AUTHORITY_DOMAIN) !== base || own.view() !== view || own.closing()
    if (over()) return false
    let taken = held
    const came = await complete(held.map(e => e.entry))
    if (came !== 'complete') {
      // One is missing, or the service holds one the log refused as late (its effect may be hidden
      // by a later one): the signers' statements say which counted
      const accepted = await decided(own, base, (_, said) => new Set([...said.decisions].filter(([, d]) => d === 'accepted').map(([id]) => id)))
      if (over()) return false
      taken = held.filter(e => accepted?.has(e.entry.id))
      // Wrong only where that is shown: a service that lost an entry, or the end of the log, gives
      // another history too, and the base is all this device has of what was lost
      if (accepted === null ? came === 'wrong' : await complete(taken.map(e => e.entry)) !== 'complete') return true
      if (accepted === null) throw new Error('AUTHORITY_UNDECIDED: the statements the service gives do not decide the authority through its checkpoint')
    }
    // A reopened device answers for the past at once, and reads none of it again
    for (const { row, entry } of taken) { own.entries.hold(AUTHORITY_DOMAIN, row, entry); own.store?.putEntry(row, entry) }
    for (const vote of votes) own.store?.putVote(AUTHORITY_DOMAIN, vote)
  }
  own.historyRead(lacked)
  return false
}

/**
 * The authority entries at or before `base`'s cut that the service holds, checked; those the log refused included. The votes on them come in the same answers: they
 * decide it for whoever starts from the genesis, and so go to a host that lost the log along with the entries. Here it is judged without them.
 */
async function readHistory(own: AuthorityHistoryAccess, base: LogCheckpointBase): Promise<AuthorityPast> {
  if (own.host === null || !own.online()) throw new Error('SESSION_NO_HOST')
  const genesis = own.genesis, spec = own.rights(), records = votesRecord(spec), out: { row: StoredLogEntry; entry: LogEntry }[] = [], votes: StoredLogEntry[] = []
  let cursor = '', votesAfter = ''
  for (let pages = 0; ; pages++) {
    if (own.closing()) throw new Error('SESSION_CLOSED')
    const page = await own.pull({ entries: cursor, votes: votesAfter })
    const given = page.entries.flatMap(({ entry, at }) => entry !== undefined && at <= base.throughMs ? [entry] : [])
    const keyOf = keysBeside(page.keys, own.keyOf)
    await own.prewarm(checksOf(own.logId, spec, given, page.keys), 'ingest')
    for (const bytes of given) {
      const checked = checkedEntry(genesis, spec, bytes, keyOf)
      if (checked?.entry == null) continue
      for (const [, key] of signerKeys([bytes], keyOf)) own.keys.add(key)
      out.push({ row: checked.row, entry: checked.entry })
    }
    // Those from after the base too: one of them may be what stands for those before it
    const cast = page.votes.flatMap(({ entry }) => {
      if (entry === undefined) return []
      try { return [entryRow(own.logId, records, entry)] } catch (err) { throwHostFault(err); return [] }
    })
    await own.prewarm(checksOf(own.logId, records, cast.map(({ row }) => row.entry!), page.keys), 'ingest')
    const standing = votesStanding(cast.map(({ outer }) => outer), keyOf)
    for (const { row, outer } of cast) if (row.at <= base.throughMs && standing.has(outer)) {
      for (const [, key] of signerKeys([row.entry!], keyOf)) own.keys.add(key)
      votes.push(row)
    }
    if (!page.more) return { entries: out, votes }
    // Never folded in part: that would look like a forged checkpoint
    if ((page.next === cursor && page.nextVotes === votesAfter) || pages + 1 >= AUTHORITY_HISTORY_PAGES) throw new Error(`AUTHORITY_HISTORY_INCOMPLETE: the service did not come to the end of the authority's history in ${pages + 1} pages`)
    cursor = page.next
    votesAfter = page.nextVotes
  }
}

/**
 * What `reads` finds in the authority as it was at `base`'s cut, decided from the genesis
 * on by votes, in a session of its own that starts from no checkpoint and keeps
 * nothing: this one goes on as it is meanwhile. Null while the votes the service gives do not
 * reach the cut, or one names an entry it does not give.
 */
async function decided<T>(own: AuthorityHistoryAccess, base: LogCheckpointBase, reads: (view: LogAuthorityView, said: DomainDecisions) => T): Promise<T | null> {
  const { seen } = own
  if (Date.now() - seen.undecidedAtMs < AUTHORITY_UNDECIDED_RETRY_MS) return null
  perfCount('session.checkpoint.authority.decided')
  const alone = own.alone()
  try {
    // What is here, of votes too, and what the host has beyond that
    for (const domain of [AUTHORITY_DOMAIN, votesDomain(AUTHORITY_DOMAIN)]) {
      const entries = own.entries.items(domain).flatMap(({ id }) => { const entry = own.entries.row(domain, id)?.entry; return entry === undefined ? [] : [{ entry }] }), options = { keys: own.signersKeys(entries.map(e => e.entry)) }
      if (domain === AUTHORITY_DOMAIN) await alone.take(entries, options)
      else await alone.takeVotes(entries, options)
    }
    if (own.host !== null && own.online()) await alone.pull().catch((error: unknown) => { throwHostFault(error) })
    const said = alone.decided()
    if (said === null || (said.finalThroughMs ?? Number.NEGATIVE_INFINITY) < base.throughMs) {
      seen.undecidedAtMs = Date.now()
      return null
    }
    return reads(alone.view(), said)
  } finally {
    await alone.close()
  }
}
