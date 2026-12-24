/** Giving a host what this copy of a log has, a page at a time. What gathers it from a session is in `log-session-recovery.ts`, which a page loads when it needs it. */
import { AUTHORITY_DOMAIN, signHostRequest, type SignedHostRequest } from './datalog-authority.js'
import { outerEntry, signerKeys } from './entry-log.js'
import { keysBeside, type KeyOf, type WholeKey } from './log-keys.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'
import { COPY_PAGE_ENTRIES } from './log-session-wire-limits.js'
import type { CopiesCompared, CopyMessages, CopyStep, DomainLogGenesis, StoredLogEntry } from './log-session-types.js'

export interface LogHistorySource { readonly genesis: DomainLogGenesis; readonly entries: readonly StoredLogEntry[]; /** The votes on each domain, the earliest first. */ readonly votes?: ReadonlyMap<string, readonly Uint8Array[]>; /** The whole keys of who signed these, each once. */ readonly keys: readonly WholeKey[] }

export interface CopyRows {
  /** Where the host doesn't have the log. */
  readonly genesis?: DomainLogGenesis
  readonly entries?: readonly StoredLogEntry[]
  readonly votes?: readonly Uint8Array[]
  /** `CopyStep.since`: these entries are the last that the host lacked. */
  readonly since?: number
}
export type CopyRequest = (step: CopyStep) => SignedHostRequest<CopyStep>

/** Give entries of a domain and votes on it (`LogService.giveCopy`), each page with the whole keys of who signed it. Those of the authority count with the last page of them, so there is one even where no entry is left to give. */
export async function sendCopy(service: Pick<LogServiceApi, 'giveCopy'>, logId: string, domain: string, rows: CopyRows, keyOf: KeyOf, sign: CopyRequest): Promise<void> {
  const { genesis, entries = [], votes = [], since } = rows
  const pages = Math.max(Math.ceil(entries.length / COPY_PAGE_ENTRIES), since !== undefined || (domain === AUTHORITY_DOMAIN && rows.entries !== undefined) ? 1 : 0)
  for (let i = 0; i < pages; i++) {
    const page = entries.slice(i * COPY_PAGE_ENTRIES, (i + 1) * COPY_PAGE_ENTRIES)
    await service.giveCopy(logId, { ...(genesis === undefined ? {} : { genesis }), domain, entries: page, keys: signerKeys(page.flatMap(e => e.entry ?? []), keyOf) }, sign(i < pages - 1 ? { domain, end: 'page' } : { domain, end: 'domain', ...(since === undefined ? {} : { since }) }))
  }
  // The newest first: one without its signature needs the one after it there
  const newest = votes.map(vote => ({ vote, at: outerEntry(vote).entry.head.at! })).sort((a, b) => b.at - a.at).map(({ vote }) => vote)
  for (let i = 0; i < newest.length; i += COPY_PAGE_ENTRIES) {
    const page = newest.slice(i, i + COPY_PAGE_ENTRIES)
    await service.giveCopy(logId, { domain, votes: page, keys: signerKeys(page, keyOf) }, sign({ domain, end: 'page' }))
  }
}

/** All of the log is given: where it wasn't there, it opens now. */
export const endCopy = (service: Pick<LogServiceApi, 'giveCopy'>, logId: string, sign: CopyRequest): Promise<void> =>
  service.giveCopy(logId, { domain: AUTHORITY_DOMAIN, keys: [] }, sign({ domain: AUTHORITY_DOMAIN, end: 'log' }))

/** Give a whole log to a host that doesn't have it. */
export async function restoreLog(params: { readonly service: LogServiceApi; readonly history: LogHistorySource; readonly signer: LogSession['identity']; readonly now?: () => number }): Promise<{ readonly entries: number }> {
  const { service, history, signer } = params, { genesis } = history, { logId } = genesis, keyOf = keysBeside(history.keys)
  const ahead = params.now === undefined ? (await service.info()).nowMs - Date.now() : 0, now = params.now ?? (() => Date.now() + ahead)
  const sign: CopyRequest = body => signHostRequest({ logId, to: service.address, action: 'give_copy', body, signer, issuedAtMs: now() })
  const of = (domain: string) => history.entries.filter(e => e.domain === domain)
  await sendCopy(service, logId, AUTHORITY_DOMAIN, { genesis, entries: of(AUTHORITY_DOMAIN) }, keyOf, sign)
  for (const domain of new Set(history.entries.map(e => e.domain))) if (domain !== AUTHORITY_DOMAIN) await sendCopy(service, logId, domain, { entries: of(domain) }, keyOf, sign)
  for (const [domain, votes] of history.votes ?? []) await sendCopy(service, logId, domain, { votes }, keyOf, sign)
  await endCopy(service, logId, sign)
  return { entries: history.entries.length }
}

/** Rounds one comparison runs at most. */
const MAX_ROUNDS = 64

/** How two copies of a log differ (`compareCopies`). */
export interface CopiesDiffer {
  /** By domain, what is here and not there. */
  readonly lacked: ReadonlyMap<string, ReadonlySet<string>>
  /** By domain, what is there and not here. */
  readonly missing: ReadonlyMap<string, ReadonlySet<string>>
  /** Where the store there ended before they were compared: with what is `missing`, whoever reads on from it has all of it. */
  readonly next: string
  /** Content that isn't there though the log names it (`CopiesCompared.lacks`). */
  readonly lacks: readonly string[]
  /** `CopiesCompared.since`, of the copy there. */
  readonly since: Readonly<Record<string, number>>
}

/** What a host lacks of what is here, by domain, and from when on it has each (`CopiesDiffer`). */
export type HostLacks = Pick<CopiesDiffer, 'lacked' | 'since'>

/**
 * Compare two copies of a log by date and name, all domains at once (`LogService.compareCopies`): `first` is what the one here says of itself.
 * Where both are equal, `there` is asked once and `here` never.
 */
export async function compareCopies(here: (messages: CopyMessages) => Promise<CopiesCompared> | CopiesCompared, there: (messages: CopyMessages) => Promise<CopiesCompared>, first: CopyMessages): Promise<CopiesDiffer> {
  const sets = () => new Map(Object.keys(first).map(domain => [domain, new Set<string>()])), lacked = sets(), missing = sets()
  /** What one of them answers, whose own copies are `had`, and what it asks of the other. */
  const heard = ({ domains }: CopiesCompared, had: ReadonlyMap<string, Set<string>>, lacks: ReadonlyMap<string, Set<string>>): CopyMessages => {
    const asks: Record<string, CopyMessages[string]> = {}
    for (const [domain, { haveIds, needIds, nextMessage }] of Object.entries(domains)) {
      for (const id of haveIds) had.get(domain)!.add(id)
      for (const id of needIds) lacks.get(domain)!.add(id)
      if (nextMessage !== null) asks[domain] = nextMessage
    }
    return asks
  }
  let messages = first, next: string | null = null, lacks: readonly string[] = [], since: CopiesDiffer['since'] = {}
  for (let round = 0; Object.keys(messages).length > 0; round++) {
    if (round === MAX_ROUNDS) throw new Error(`COMPARE_UNFINISHED: ${Object.keys(messages).join(', ')} in more places than ${MAX_ROUNDS} rounds find`)
    const answer = await there(messages)
    next ??= answer.next
    lacks = answer.lacks
    since = answer.since ?? {}
    messages = heard(answer, missing, lacked)
    if (Object.keys(messages).length > 0) messages = heard(await here(messages), lacked, missing)
  }
  return { lacked, missing, next: next ?? '', lacks, since }
}
