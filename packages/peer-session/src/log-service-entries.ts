import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import { votedOn, votesDomain } from './entry-log.js'
import { logTimeKey } from './log-entries.js'
import type { WholeKey } from './log-keys.js'
import { contentOf } from './log-programs.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { NewEntry } from './log-service-given.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNews } from './log-service-news.js'
import type { ServiceNotices } from './log-service-notices.js'
import type { ServiceStore } from './log-service-options.js'
import type { ServiceSignalListeners } from './log-service-signal-listeners.js'
import { CURSOR, type HostLogState, shownAuthorTime } from './log-service-state.js'
import { domainRecordOf } from './log-session-genesis.js'
import { contentNamer, decodeRecord, encodeRecord, LogStoreKeys } from './log-session-storage.js'
import type { StoredLogEntry } from './log-session-types.js'
import { LOG_BATCH_BYTES, NOTICE_MAX_ENTRIES, noticeTag } from './log-session-wire-limits.js'
import { NegentropyIndex } from './negentropy-index.js'
import { bytesToHex } from '@chronolog/canonical'
import { signsOf } from '@chronolog/kernel'
import type { BytesStoreEntry } from '@chronolog/records'

/** What `ServiceEntries` works with. */
export interface ServiceEntriesParts {
  readonly store: ServiceStore
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly keys: Pick<ServiceKeys, 'keepKey_'>
  readonly listeners: Pick<ServiceSignalListeners, 'somebodyListens_'>
  readonly logs: Pick<ServiceLogs, 'loaded_'>
  readonly names: Pick<ServiceContentNames, 'nameContent_'>
  readonly news: Pick<ServiceNews, 'rightsSigned_'>
  readonly notices: Pick<ServiceNotices, 'announce_' | 'newIn_'>
}

/** The entries of a log as they are stored, by their place, their names and their dates. */
export class ServiceEntries {
  readonly #parts: ServiceEntriesParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceEntriesParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** A domain's Negentropy index, read and written within the call in progress. */
  negentropy_(logId: string, domain: string): NegentropyIndex {
    return new NegentropyIndex({ get: key => this.#calls.get_(key), put: (key, value) => this.#calls.put_(key, value) }, LogStoreKeys.negentropy(logId, domain))
  }

  /** Store an entry at the next storage position, indexed by its copy, its id and its date, with the keys of those who signed it. */
  async storeEntry_(logId: string, { row: entry, said, keys }: NewEntry, maxFutureSkewMs: number): Promise<StoredLogEntry> {
    const { domain, id, copy } = entry, seq = await this.#calls.nextSeq_()
    const key = EntryKeys.entries(logId, domain) + logTimeKey(seq)
    this.#calls.put_(key, entry)
    this.#calls.put_(LogStoreKeys.fact(logId, domain, copy), key)
    // One entry can be sealed more than once: its copies are found by its id too
    if (copy !== id) this.#calls.put_(LogStoreKeys.fact(logId, domain, `${id}/${copy}`), key)
    // Whoever read the log up to here has the others
    const fresh: WholeKey[] = []
    for (const whole of keys) if (await this.#parts.keys.keepKey_(logId, whole[1], logTimeKey(seq))) fresh.push(whole)
    const content = entry.entry === undefined ? [] : contentOf(entry)
    if (content.length > 0) await this.#parts.names.nameContent_(logId, contentNamer.entry(copy), content)
    await this.negentropy_(logId, domain).insert({ timestamp: entry.at, id: copy })
    // A hidden author time is at most what this clock allows ahead: index it there, so a reader
    // starting after a checkpoint's cut still gets it
    const indexMs = shownAuthorTime(entry) ?? this.#parts.now() + maxFutureSkewMs
    this.#calls.put_(EntryKeys.byTime(logId, entry.domain) + logTimeKey(indexMs) + '-' + copy, key)
    if (domain === votesDomain(AUTHORITY_DOMAIN)) {
      await this.#parts.news.rightsSigned_(logId, entry)
      if (said !== null) for (const signed of signsOf(said)) this.#calls.put_(EntryKeys.signedBy(logId, said.head.by, bytesToHex(signed)), copy)
    }
    this.#parts.notices.newIn_(logId)
    const announced = this.#parts.notices.announce_(logId)
    announced.domains?.add(votedOn(domain) ?? domain)
    const tag = noticeTag(logId, domain, copy)
    const began = this.#parts.logs.loaded_.get(logId)?.authority.began
    const spec = began === undefined ? undefined : domainRecordOf(began, entry.domain)
    if (spec !== undefined && domainLabel(spec) === 'public') {
      // Votes go by their tags alone: what they decide is no part of a write's group.
      // A bounded, complete group only. Never include authority, ciphertext,
      // private domains, or partial groups such as a command without its claim.
      if (votedOn(domain) === null && announced.publicBatch !== null && this.#parts.listeners.somebodyListens_()) {
        const batch = announced.publicBatch ??= { domain, entries: [], said: [], bytes: 0 }
        if (said === null || domain === AUTHORITY_DOMAIN || domain !== batch.domain || batch.entries.length >= NOTICE_MAX_ENTRIES ||
          (batch.bytes += fresh.reduce((sum, [, whole]) => sum + whole.length, entry.entry!.length)) > 48 * 1024) announced.publicBatch = null
        else {
          batch.entries.push({ entry: entry.entry!, keys: fresh })
          batch.said.push(said)
        }
      }
      if (announced.entries !== null) {
        if (announced.entries.length < NOTICE_MAX_ENTRIES) announced.entries.push(tag)
        else announced.entries = null
      }
    } else if (announced.sealed !== null) {
      // Only readers of the log hear of these (`noticeForGuest`)
      if (announced.sealedCount < NOTICE_MAX_ENTRIES) {
        const tags = announced.sealed.get(entry.domain)
        if (tags === undefined) announced.sealed.set(entry.domain, [tag])
        else tags.push(tag)
        announced.sealedCount += 1
      } else announced.sealed = null
    }
    return entry
  }

  /** The copies held of an entry, by its id or by that of one copy, each with where it is stored. */
  async stored_(logId: string, domain: string, name: string): Promise<{ readonly key: string; readonly row: StoredLogEntry }[]> {
    const at = LogStoreKeys.fact(logId, domain, name), one = await this.#calls.get_<string>(at), began = this.#parts.logs.loaded_.get(logId)?.authority.began
    // In a public domain an entry has one copy, and its id is that copy's
    const keys = one !== null ? [one] : began !== undefined && domainLabel(domainRecordOf(began, domain)) === 'public' ? [] : (await this.#calls.scan_(`${at}/`)).map(row => decodeRecord<string>(row.value))
    const rows = await this.#calls.getMany_<StoredLogEntry>(keys)
    return keys.flatMap((key, i) => { const row = rows[i]; return row == null ? [] : [{ key, row }] })
  }

  async storedCopy_(logId: string, domain: string, copy: string): Promise<StoredLogEntry | null> {
    const key = await this.#calls.get_<string>(LogStoreKeys.fact(logId, domain, copy))
    return key === null ? null : this.#calls.get_<StoredLogEntry>(key)
  }

  /**
   * A page of a domain's entries after `cursor`: storage order (`s…`, or '' from the start), or, from
   * a boot after a checkpoint, author-time order past its cut (`t<seq>.<time>`) and then storage
   * order from where the service stood when that boot answered (entries repeat, never go missing).
   * A cursor of an earlier store of the log is as good as none: what a restore brought back is read from the start.
   */
  async entryPage_({ genesis: { logId }, store }: HostLogState, domain: string, cursor: string, limit: number, committedOnly = false): Promise<{ entries: StoredLogEntry[]; more: boolean; next: string }> {
    const at = CURSOR.exec(cursor)
    if (cursor !== '' && at === null) throw new Error('PULL_CURSOR_INVALID')
    const [, , seq, timeSeq, timeKey] = at?.[1] === store ? at : []
    const entries: StoredLogEntry[] = []
    let size = 0
    const full = (bytes: number) => entries.length >= limit || (entries.length > 0 && size + bytes > LOG_BATCH_BYTES)
    if (timeSeq !== undefined) {
      const prefix = EntryKeys.byTime(logId, domain)
      const after = prefix + timeKey!
      let last = timeKey!
      const rows: BytesStoreEntry[] = []
      for await (const row of this.#parts.store.iteratePrefix(prefix, { after, limit: limit + 2 })) {
        if (row.key > after) rows.push(row)
        if (rows.length > limit) break
      }
      // Entries in the order of their times lie apart in the store: read together, more and more at a time
      for (let i = 0, width = 8; i < rows.length; i += width, width = Math.min(2 * width, 128)) {
        const read = await Promise.all(rows.slice(i, i + width).map(async row => {
          const key = decodeRecord<string>(row.value)
          return [row.key, committedOnly ? await this.#calls.getCommitted_<StoredLogEntry>(key) : await this.#calls.get_<StoredLogEntry>(key)] as const
        }))
        for (const [key, entry] of read) {
          if (entry === null) continue
          const bytes = encodeRecord(entry).length
          if (full(bytes)) return { entries, more: true, next: `${store}.t${timeSeq}.${last}` }
          entries.push(entry)
          size += bytes
          last = key.slice(prefix.length)
        }
      }
    }
    const from = timeSeq ?? seq ?? ''
    const prefix = EntryKeys.entries(logId, domain)
    const after = prefix + from
    let next = from === '' ? '' : `${store}.s${from}`
    for await (const row of this.#parts.store.iteratePrefix(prefix, { after, limit: limit - entries.length + 1 })) {
      if (row.key <= after) continue // A BytesStore may ignore the range hint.
      if (full(row.value.length)) return { entries, more: true, next }
      entries.push(decodeRecord<StoredLogEntry>(row.value))
      size += row.value.length
      next = `${store}.s${row.key.slice(prefix.length)}`
    }
    return { entries, more: false, next }
  }

  /** The votes on `domain` after a cursor of their own. Nothing is read where nobody was asked for them, or nobody ever votes. */
  votePage_(log: HostLogState, domain: string, cursor: string | undefined, limit: number, committedOnly: boolean): Promise<{ entries: StoredLogEntry[]; more: boolean; next: string }> {
    if (cursor === undefined || (log.authority.domainFinality.get(domain) ?? []).length === 0) return Promise.resolve({ entries: [], more: false, next: cursor ?? '' })
    return this.entryPage_(log, votesDomain(domain), cursor, limit, committedOnly)
  }
}
