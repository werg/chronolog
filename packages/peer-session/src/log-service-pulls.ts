import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { votesTogether } from './entry-log.js'
import { isLogHost } from './log-hosts.js'
import type { WholeKey } from './log-keys.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { CertificateTip } from './log-service-certificates.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLockboxes } from './log-service-lockboxes.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceOffers } from './log-service-offers.js'
import type { LogReader } from './log-service-options.js'
import { hasPrograms, type HostLogState, laneSegmentsOf, readTogether, readUpTo, sinceOf } from './log-service-state.js'
import { domainRecordOf, isOpen } from './log-session-genesis.js'
import { encodeRecord } from './log-session-storage.js'
import type { CopiesCompared, CopyCompared, CopyMessages, DomainLogGenesis, DomainReached, PullAfterResponse, StoredLogEntry } from './log-session-types.js'
import { LOG_BATCH_BYTES, PULL_HAVE_MAX, PULL_PAGE_ENTRIES } from './log-session-wire-limits.js'

/** Most domains, and votes on them, that `compareCopies` looks at in one call. */
const MAX_COMPARED = 8192

const withoutBytes = ({ entry: _, ...row }: StoredLogEntry): StoredLogEntry => row

/** The copies a pull says its asker has (`pullAfter`'s `have`). */
function haveOf(have: unknown): ReadonlySet<string> {
  if (have === undefined) return NONE_HELD
  if (!Array.isArray(have) || have.length > PULL_HAVE_MAX || !have.every(copy => typeof copy === 'string' && /^[0-9a-f]{64}$/u.test(copy))) throw new Error('PULL_HAVE_INVALID')
  return new Set(have as string[])
}

const NONE_HELD: ReadonlySet<string> = new Set()

/** What `ServicePulls` works with. */
export interface ServicePullsParts {
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'checkDomainRead_' | 'checkRequest_'>
  readonly entries: Pick<ServiceEntries, 'entryPage_' | 'negentropy_' | 'stored_' | 'votePage_'>
  readonly keys: Pick<ServiceKeys, 'keysBesides_'>
  readonly lockboxes: Pick<ServiceLockboxes, 'boxPage_'>
  readonly logs: Pick<ServiceLogs, 'getLog_' | 'loaded_'>
  readonly names: Pick<ServiceContentNames, 'lacking_'>
  readonly offers: Pick<ServiceOffers, 'wanted_'>
}

/** What a reader asks of a log's entries after it opened it. */
export class ServicePulls {
  readonly #parts: ServicePullsParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServicePullsParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * A page of a domain's entries after `cursor` ('' from the start; `next` of the last page or of
   * `boot`), with the votes held after `votesAfter`. Cursors are the service's own:
   * they page, they order nothing.
   */
  async #pullAfterPage(
    log: HostLogState,
    domain: string,
    cursor: string,
    options: {
      readonly votesAfter?: string
      readonly boxesAfter?: string
      readonly have?: readonly string[]
      readonly limit?: number
    } | undefined,
    committedOnly: boolean,
  ): Promise<PullAfterResponse> {
    if (typeof cursor !== 'string' || !['undefined', 'string'].includes(typeof options?.votesAfter)) throw new Error('PULL_CURSOR_INVALID')
    const limit = Math.max(1, Math.min(PULL_PAGE_ENTRIES, Math.floor(options?.limit ?? PULL_PAGE_ENTRIES)))
    const [page, votes] = await readTogether(
      this.#parts.entries.entryPage_(log, domain, cursor, limit, committedOnly),
      this.#parts.entries.votePage_(log, domain, options?.votesAfter, limit, committedOnly),
    )
    const have = haveOf(options?.have), rest = (rows: readonly StoredLogEntry[]) => have.size === 0 ? rows : rows.map(row => have.has(row.copy) ? withoutBytes(row) : row)
    const entries = rest(page.entries), { rows: votesLeft, signed } = votesTogether(rest(votes.entries))
    const keys = await this.#parts.keys.keysBesides_(log, [{ after: cursor, rows: entries }, { after: options?.votesAfter, rows: signed }])
    // Where batches settle, the answer about certificates says it (`certificatesAfter`)
    const { wants } = hasPrograms(log, domain) && laneSegmentsOf(log, domain) === null ? await this.#parts.offers.wanted_(log.genesis.logId, domain) : { wants: [] }, lacks = wants.length > 0 ? { wants } : {}
    const boxes = options?.boxesAfter === undefined ? null : await this.#parts.lockboxes.boxPage_(log, options.boxesAfter)
    if (boxes !== null) return { entries, votes: votesLeft, keys, lockboxes: boxes.lockboxes, nextBoxes: boxes.next, more: page.more || votes.more || boxes.more, next: page.next, nextVotes: votes.next, ...lacks, ...(log.restored ? { restored: log.store } : {}), ...sinceOf(log, domain) }
    return { entries, votes: votesLeft, keys, more: page.more || votes.more, next: page.next, nextVotes: votes.next, ...lacks, ...(log.restored ? { restored: log.store } : {}), ...(readUpTo(log, cursor) === '' ? sinceOf(log, domain) : {}) }
  }

  pullAfter(
    logId: string,
    domain: string,
    cursor: string,
    options?: LogReader & {
      /** The cursor of the votes on the domain (`nextVotes` of the last page), '' from the first; absent: none are given. */
      readonly votesAfter?: string
      /** For another host of the log: the cursor of its lockboxes (`nextBoxes` of the last page), '' from the first; absent: none are given. */
      readonly boxesAfter?: string
      /** Copies the asker handed in itself, at most `PULL_HAVE_MAX`: of these the page has the row, without `entry`. */
      readonly have?: readonly string[]
      readonly limit?: number
    },
  ): Promise<PullAfterResponse> {
    if (options?.reader === undefined) {
      return (async () => {
        await this.#calls.awaitCommitted_()
        let log = this.#parts.logs.loaded_.get(logId)
        if (log === undefined || log.state !== 'open') log = await this.#calls.run_(() => this.#parts.logs.getLog_(logId))
        await this.#parts.callers.checkDomainRead_(log, domain, undefined)
        return this.#pullAfterPage(log, domain, cursor, options, true)
      })()
    }
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      await this.#parts.callers.checkDomainRead_(log, domain, options?.reader)
      if (options?.boxesAfter !== undefined) {
        const asked = await this.#parts.callers.checkRequest_(log, options.reader!, 'read', null)
        if (!asked.ok || !isLogHost(log.authority.hosts, asked.signerHex)) throw new Error('PULL_UNAUTHORIZED')
      }
      return this.#pullAfterPage(log, domain, cursor, options, false)
    })
  }

  /**
   * Of the domains in `reached`, those where a pull would bring something, or where it can't be said: one request, where asking each domain
   * takes one for each.
   */
  newsSince(logId: string, reached: Readonly<Record<string, DomainReached>>, options?: LogReader): Promise<readonly string[]> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId), domains = Object.entries(reached)
      if (domains.length > PULL_PAGE_ENTRIES) throw new Error(`NEWS_DOMAINS_INVALID: at most ${PULL_PAGE_ENTRIES} domains`)
      if (domains.some(([, at]: [string, Partial<DomainReached> | null]) => typeof at?.entries !== 'string' || typeof at.votes !== 'string')) throw new Error('PULL_CURSOR_INVALID')
      // Whoever pulls learns that too
      if (log.restored) return domains.map(([domain]) => domain)
      const checked = options?.reader === undefined ? null : await this.#parts.callers.checkRequest_(log, options.reader, 'read', 'read'), reads = checked?.ok === true
      // Whose clock is wrong hears the time, as from a pull
      if (checked?.ok === false && checked.reason.startsWith('REQUEST_STALE:')) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      const news = await Promise.all(domains.map(async ([domain, { entries, votes, head }]) => {
        if (domainRecordOf(log.authority.began, domain) === undefined || (!reads && !isOpen(log.authority.began, domain))) return true
        if ((await this.#parts.entries.entryPage_(log, domain, entries, 1)).entries.length > 0 || (await this.#parts.entries.votePage_(log, domain, votes, 1, false)).entries.length > 0) return true
        if (laneSegmentsOf(log, domain) !== null) {
          if ((await this.#calls.get_<CertificateTip>(EntryKeys.certificateTip(logId, domain)))?.head !== head) return true
          if ((await this.#calls.scan_(EntryKeys.contested(logId, domain))).length > 0) return true
        } else if (!hasPrograms(log, domain)) return false
        return (await this.#parts.offers.wanted_(logId, domain)).wants.length > 0
      }))
      return domains.flatMap(([domain], i) => news[i] ? [domain] : [])
    })
  }

  /**
   * Compare what is here of some domains, and of the votes on them (`votesDomain`), with another copy, all of them in one call. By
   * `(date, copy)` strictly (`(0, copy)` where the author is hidden), never by a position in a store. One round where both are equal.
   */
  compareCopies(logId: string, given: CopyMessages, options?: LogReader): Promise<CopiesCompared> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId), domains = Object.keys(given)
      if (domains.length > MAX_COMPARED) throw new Error('COMPARE_INVALID')
      // One that the other copy's rules began and those here don't know yet has nothing here
      for (const domain of domains) await this.#parts.callers.checkDomainRead_(log, domainRecordOf(log.authority.began, domain) === undefined ? AUTHORITY_DOMAIN : domain, options?.reader)
      const seq = await this.#calls.lastSeq_(), out: Record<string, CopyCompared> = {}
      for (const domain of domains) out[domain] = await this.#parts.entries.negentropy_(logId, domain).reconcile(given[domain]!)
      return { domains: out, next: `${log.store}.s${String(seq).padStart(15, '0')}`, lacks: await this.#parts.names.lacking_(log), ...(Object.keys(log.since).length > 0 ? { since: log.since } : {}) }
    })
  }

  /**
   * The entries of `domain` that go by these names, each a copy's or an entry's own id, and the keys to check them with: at most
   * `PULL_PAGE_ENTRIES` names, and no more bytes than a page has, but always one. Those left out are missing here or have to be asked for again. For
   * whoever may pull the domain, a domain of votes included. Whoever asks checks each by its digest, so nobody's word counts.
   */
  entriesNamed(
    logId: string,
    domain: string,
    names: readonly string[],
    options?: LogReader,
  ): Promise<{ readonly entries: readonly StoredLogEntry[]; readonly keys: readonly WholeKey[] }> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      await this.#parts.callers.checkDomainRead_(log, domain, options?.reader)
      if (!Array.isArray(names) || names.length > PULL_PAGE_ENTRIES) throw new Error(`ENTRY_NAMES_INVALID: at most ${PULL_PAGE_ENTRIES} names`)
      const out = new Map<string, StoredLogEntry>()
      let size = 0
      all: for (let i = 0; i < names.length; i += 64) for (const copies of await Promise.all(names.slice(i, i + 64).map((name: string) => this.#parts.entries.stored_(logId, domain, name)))) for (const { row } of copies) {
        if (out.has(row.copy)) continue
        size += encodeRecord(row).length
        if (out.size > 0 && size > LOG_BATCH_BYTES) break all
        out.set(row.copy, row)
      }
      const entries = [...out.values()]
      return { entries, keys: await this.#parts.keys.keysBesides_(log, [{ after: undefined, rows: entries }]) }
    })
  }

  /** A log's genesis, as part of its rights: anyone checks it against the log id with `isGenesisOf`. */
  genesisOf(logId: string, options?: LogReader): Promise<DomainLogGenesis> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      await this.#parts.callers.checkDomainRead_(log, AUTHORITY_DOMAIN, options?.reader)
      return log.genesis
    })
  }
}

/** What of it is called on a `LogService`. */
export type ServicePullsCalls = Pick<ServicePulls, 'pullAfter' | 'newsSince' | 'compareCopies' | 'entriesNamed' | 'genesisOf'>
