import { DEFAULT_DOMAIN_PRIVACY, settingsProblem } from './domain-records.js'
import { checkedEntry, type CheckedEntry } from './log-entries.js'
import { entryRow, openEntry, votedOn, votesRecord, votesStanding } from './entry-log.js'
import { keysBeside, type WholeKey } from './log-keys.js'
import { bytesToHex, isTopicName, ROOT_TOPIC, type PrincipalId } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { decodeAnyEntry, type LogEntry } from '@chronolog/kernel'
import { familyAdmission, domainRecordOf } from './log-session-genesis.js'
import type { DomainLogGenesis, DomainPrivacy, DomainRecord, StoredLogEntry } from './log-session-types.js'
import { isGenesisOf } from './genesis-parts.js'

export const LOG_HISTORY_FORMAT = 'chronolog-log-history/v3' as const

/** Maximum entries in a domain-range export. */
export const LOG_HISTORY_MAX_ENTRIES = 256

/** Most entries one export names. */
export const LOG_HISTORY_MAX_FACTS = 64

/** What `LogSession.exportHistory` exports: a domain's entries by author time, or some by id. */
export type LogHistoryRequest =
  | { readonly domain: string; readonly fromMs?: number; readonly throughMs?: number }
  | { readonly factIds: readonly string[] }

/** The entries presented for one domain. */
export interface LogHistoryRun {
  readonly domain: string
  readonly entries: readonly StoredLogEntry[]
}

/**
 * An entry a `factIds` export names, for anyone to read: in clear, or as it was sealed and with what was sealed
 * (`contents`). What its author sealed under a hidden name is shown as the entry inside, without the one around it.
 */
export interface LogHistoryFact {
  readonly domain: string
  readonly entry: Uint8Array
  readonly contents?: Uint8Array
}

/** A log's history as a device verified and kept it, for anyone to check again (`verifyLogHistory`). */
export interface LogHistoryExport {
  readonly format: typeof LOG_HISTORY_FORMAT
  readonly genesis: DomainLogGenesis
  /** One run per domain (the authority's under `authority`). */
  readonly runs: readonly LogHistoryRun[]
  readonly facts: readonly LogHistoryFact[]
  /** Who reads each domain in it that began after the genesis, as its maker says: what is sealed there shows its group by itself. */
  readonly readers?: Readonly<Record<string, DomainPrivacy['content']>>
  /** The whole keys of those who signed what is in it and voted, each once. */
  readonly keys: readonly WholeKey[]
  /** The votes the device holds on the exported domains, so a reader can decide finality itself. */
  readonly votes?: readonly Uint8Array[]
}

/** An entry that belongs where it is and whose signatures hold. */
export interface VerifiedLogEntry {
  readonly domain: string
  /** Its id for everybody, and that of the copy presented. */
  readonly entryId: string
  readonly copy: string
  readonly body: 'public' | 'encrypted'
  /** Who wrote it, by id (`null`: a hidden author, not opened). */
  readonly author: PrincipalId | null
  readonly authorTimeMs: number | null
  /** What it says: in clear, or opened with a key the verifier holds. */
  readonly entry: LogEntry | null
  /** The id its readers know it by: a hidden author's is inside. */
  readonly factId: string | null
}

/** An entry an export names, verified, with the one of its runs that carries it. */
export interface VerifiedLogFact {
  readonly factId: string
  readonly domain: string
  readonly entry: LogEntry
  readonly author: PrincipalId
  readonly authorTimeMs: number | null
  /** The request it carries, as programs see it (`tx.operationId`). */
  readonly operationId: string
  /** The entry of the export's runs that is this one (`null`: the export holds none, or only one with a hidden author that the verifier has no key to open). */
  readonly settlement: VerifiedLogEntry | null
}

/** What `verifyLogHistory` established. */
export interface VerifiedLogHistory {
  readonly logId: string
  readonly genesis: DomainLogGenesis
  readonly entries: readonly VerifiedLogEntry[]
  readonly facts: readonly VerifiedLogFact[]
  /** The export's votes whose signatures hold, for this log. Whether somebody may vote is for who counts them. */
  readonly votes: readonly StoredLogEntry[]
}

/** The codes `exportHistory` and `verifyLogHistory` fail with (`error.code`). */
const LOG_HISTORY_FAILURES = {
  format: { code: 'LOG_HISTORY_FORMAT' },
  genesis: { code: 'LOG_HISTORY_GENESIS' },
  unsigned: { code: 'LOG_HISTORY_UNSIGNED' },
  chain: { code: 'LOG_HISTORY_CHAIN' },
  entries: { code: 'LOG_HISTORY_ENTRIES' },
  fact: { code: 'LOG_HISTORY_FACT' },
  authority: { code: 'LOG_HISTORY_AUTHORITY' },
  notHeld: { code: 'LOG_HISTORY_NOT_HELD' },
  request: { code: 'LOG_HISTORY_REQUEST_INVALID' },
} as const

export function historyFailure(kind: keyof typeof LOG_HISTORY_FAILURES, detail: string): Error {
  const { code } = LOG_HISTORY_FAILURES[kind]
  return Object.assign(new Error(`${code}: ${detail}`), { code })
}

export const HISTORY_FACT_ID = /^[0-9a-f]{64}$/u

/** An array, keeping its element type (`Array.isArray` widens a readonly one to `any[]`). */
function isList<T>(value: readonly T[] | undefined): value is readonly T[] {
  return Array.isArray(value)
}

/** Authenticate the presented entries and the named ones, without claiming history completeness. */
export async function verifyLogHistory(
  history: LogHistoryExport,
  options: {
    /** The log the caller expects: the id of the genesis it pinned. */
    readonly logId: string
    /** The epoch key of a key group the caller reads (`null`: not held). */
    readonly groupKey?: (group: string, epoch: string) => Uint8Array | null | undefined
  },
): Promise<VerifiedLogHistory> {
  const h = history as Partial<LogHistoryExport> | null
  if (h === null || typeof h !== 'object' || h.format !== LOG_HISTORY_FORMAT || !isList(h.runs) || !isList(h.facts) || !isList(h.keys) || h.genesis === null || typeof h.genesis !== 'object') {
    throw historyFailure('format', `not a ${LOG_HISTORY_FORMAT} export`)
  }
  const genesis = h.genesis
  const { logId } = options
  if (!isGenesisOf(genesis, logId)) throw historyFailure('genesis', `the genesis is not that of log ${logId}`)
  const runs = new Set<string>(), readers: unknown = h.readers ?? {}
  if (typeof readers !== 'object' || readers === null) throw historyFailure('format', 'who reads its domains is no record')
  const later = (domain: string): DomainRecord | undefined => {
    const content = Object.hasOwn(readers, domain) && isTopicName(domain) ? (readers as NonNullable<LogHistoryExport['readers']>)[domain] : undefined
    return content !== undefined && settingsProblem({ readers: content }) === null ? { ...domainRecordOf(genesis, ROOT_TOPIC)!, domain, privacy: { ...DEFAULT_DOMAIN_PRIVACY, content } } : undefined
  }
  const recordOf = (domain: string): DomainRecord | undefined => {
    const on = votedOn(domain), record = domainRecordOf(genesis, on ?? domain) ?? later(on ?? domain)
    return on === null || record === undefined ? record : votesRecord(record)
  }
  const { keys } = h, keyOf = keysBeside(keys)
  const verified: VerifiedLogEntry[] = [], seen = new Set<string>()
  /** Whom to find a named entry with: by the id its readers know it by, and by the one everybody does. */
  const byId = new Map<string, VerifiedLogEntry>()
  const read = async ({ row, outer, entry }: CheckedEntry, at: string, contents?: Uint8Array): Promise<LogEntry | null> => {
    if (entry !== null) return entry
    const opened = await openEntry(outer, async epoch => options.groupKey?.(row.label, epoch) ?? null, keyOf, contents ?? null)
    if (opened === 'locked') return null
    if (typeof opened === 'string' || familyAdmission(opened.entry, genesis) !== null) throw historyFailure('entries', `${at}: the sealed entry does not open to one of its author's`)
    return opened.entry
  }
  for (const { domain, entries } of h.runs) {
    const spec = recordOf(domain)
    if (!spec || runs.has(domain) || !isList(entries)) throw historyFailure('format','invalid domain run')
    runs.add(domain)
    for (const e of entries) {
      const at = `${domain}@${e.copy}`
      if (e.entry === undefined) throw historyFailure('entries', `${at}: the entry has no body`)
      const checked = checkedEntry(genesis, spec, e.entry, keyOf)
      // What the export says beside the entry's bytes is what they say
      if (seen.has(at) || checked === null || (['copy', 'id', 'domain', 'label', 'at'] as const).some(name => checked.row[name] !== e[name])) throw historyFailure('entries', at)
      seen.add(at)
      const entry = await read(checked, at), { row, outer: { entry: { head } } } = checked
      const out: VerifiedLogEntry = {
        domain, entryId: row.id, copy: row.copy, body: checked.entry === null ? 'encrypted' : 'public',
        author: entry?.by ?? (head.at === null ? null : bytesToHex(head.by) as PrincipalId), authorTimeMs: entry?.head.at ?? head.at, entry, factId: entry?.id ?? null,
      }
      verified.push(out)
      for (const id of [out.entryId, out.factId]) if (id !== null && !byId.has(`${domain}@${id}`)) byId.set(`${domain}@${id}`, out)
    }
  }

  // Those it names, each with the entry of the runs that is the same
  const facts: VerifiedLogFact[] = []
  for (const item of h.facts) {
    const f = item as Partial<LogHistoryFact> | null
    if (f === null || typeof f !== 'object' || typeof f.domain !== 'string' || !(f.entry instanceof Uint8Array)) throw historyFailure('format', 'a named entry is not a domain and an entry')
    const { domain } = f, record = votedOn(domain) === null ? recordOf(domain) : undefined
    // One shown in clear out of a private domain stood inside another: its author hid
    const checked = record === undefined ? null : checkedEntry(genesis, record, f.entry, keyOf) ?? checkedEntry(genesis, { ...record, privacy: { ...record.privacy, content: 'public' } }, f.entry, keyOf)
    const entry = checked === null ? null : await read(checked, domain, f.contents).catch(() => null)
    if (entry === null) throw historyFailure('fact', `a named entry of ${domain} is not one its author signed for this log`)
    facts.push({ factId: entry.id, domain, entry, author: entry.by, authorTimeMs: entry.head.at, operationId: entry.request!.id, settlement: byId.get(`${domain}@${entry.id}`) ?? null })
  }

  const given = (isList(h.votes) ? h.votes : []).flatMap(vote => givenVote(genesis.logId, recordOf, vote) ?? []), standing = votesStanding(given.map(({ outer }) => outer), keyOf)
  const votes = given.flatMap(({ row, outer }) => (standing.has(outer) ? [row] : []))
  return {
    logId,
    genesis,
    entries: verified,
    facts,
    votes,
  }
}

/** A vote of this log, or null for anything else. Its signature is not looked at. */
function givenVote(logId: string, recordOf: (domain: string) => DomainRecord | undefined, entry: Uint8Array): ReturnType<typeof entryRow> | null {
  try {
    const { domain } = decodeAnyEntry(entry).head, record = votedOn(domain) === null ? undefined : recordOf(domain)
    return record === undefined ? null : entryRow(logId, record, entry)
  } catch (err) {
    throwHostFault(err)
    return null
  }
}
