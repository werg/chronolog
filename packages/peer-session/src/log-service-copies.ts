import { mayRestore } from './authority-asked.js'
import type { SignedHostRequest } from './authority-fold.js'
import { domainFactKey } from './authority-registers.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { assertGenesisRecords, domainLabel, domainsOf, type LogDomains } from './domain-records.js'
import { entryRow, outerEntry, signerKeys, votedOn, votesNames, votesRecord, votesStanding } from './entry-log.js'
import { genesisBytes } from './genesis-parts.js'
import { type CheckedEntry, checkedEntry } from './log-entries.js'
import { isLogHost } from './log-hosts.js'
import { keysBeside, type WholeKey } from './log-keys.js'
import { contentOf } from './log-programs.js'
import type { ServiceAdmission } from './log-service-admission.js'
import type { ServiceAuthorityChanges } from './log-service-authority-changes.js'
import type { ServiceAuthority } from './log-service-authority.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import type { ServiceContentUploads } from './log-service-content-uploads.js'
import type { ServiceEntries } from './log-service-entries.js'
import type { NewEntry } from './log-service-given.js'
import type { ServiceHosts } from './log-service-hosts.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNews } from './log-service-news.js'
import type { ServiceNotices } from './log-service-notices.js'
import { asRead, type HostLogState, idOf, maxFutureSkewMs, newStoreName } from './log-service-state.js'
import type { ServiceVoter } from './log-service-voter.js'
import type { ServiceVoting } from './log-service-voting.js'
import { assertForkBaseBeforeGenesis, authorityGenesisOf } from './log-session-genesis.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { contentNamer, decodeRecord, LogStoreKeys, type StoredLogMeta } from './log-session-storage.js'
import type { CopyPage, CopyStep, DomainLogGenesis, DomainRecord, StoredLogEntry } from './log-session-types.js'
import { COPY_PAGE_ENTRIES } from './log-session-wire-limits.js'
import { bytesToHex, type PrincipalId, throwHostFault } from '@chronolog/canonical'
import { decodeEntry, readEntry } from '@chronolog/kernel'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { contentResourceHashes, parseCasRef } from '@chronolog/records'

const MAY_NOT_GIVE = 'COPY_UNAUTHORIZED: a device that governs the log gives a copy, or a host that it lists'

/** An entry of the authority that waits until its giver has given all of them (`LogStoreKeys.given`). */
interface WaitingEntry { readonly row: StoredLogEntry; readonly keys: readonly WholeKey[] }

/** What is left of an entry whose content the log took back or no longer keeps. The caller checks that it did. */
const isStub = (spec: DomainRecord, { domain, label, id, copy, at }: StoredLogEntry): boolean =>
  domain !== AUTHORITY_DOMAIN && label === domainLabel(spec) && [id, copy].every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash)) && Number.isSafeInteger(at) && at >= 0

/** What `ServiceCopies` works with. */
export interface ServiceCopiesParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly admission: Pick<ServiceAdmission, 'followed_' | 'noteGuest_'>
  readonly authority: Pick<ServiceAuthority, 'authorityAt_'>
  readonly callers: Pick<ServiceCallers, 'checkFresh_' | 'isSuspended_' | 'requestProblem_' | 'useNonce_'>
  readonly changes: Pick<ServiceAuthorityChanges, 'addAuthority_'>
  readonly entries: Pick<ServiceEntries, 'storeEntry_' | 'storedCopy_'>
  readonly hosts: Pick<ServiceHosts, 'hearHost_'>
  readonly logs: Pick<ServiceLogs, 'drop_' | 'held_' | 'load_' | 'loaded_' | 'meta_' | 'putAuthority_' | 'saveMeta_'>
  readonly names: Pick<ServiceContentNames, 'nameContent_' | 'noteLacks_'>
  readonly news: Pick<ServiceNews, 'follow_' | 'oweNews_'>
  readonly notices: Pick<ServiceNotices, 'announce_' | 'newIn_'>
  readonly uploads: Pick<ServiceContentUploads, 'absentContent_'>
  readonly voter: Pick<ServiceVoter, 'forgot_' | 'voterKey_' | 'voterOf_'>
  readonly voting: Pick<ServiceVoting, 'cameNow_'>
}

/** A log that another host, or a device that governs it, gives to this service. */
export class ServiceCopies {
  readonly #parts: ServiceCopiesParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceCopiesParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Take what another copy of the log holds, a page at a time: from a device that governs the log, or from another host that its
   * authority lists. That copy has these entries already, so nothing is decided on their arrival (`submitEntries`): each one and each
   * vote is only verified and stored, and a page given twice changes nothing.
   *
   * The entries of the authority come first and wait apart until the giver says that these were its last: only all of them together
   * say what holds, and whether it may give at all. A log that isn't here isn't found by anybody else before the giver has given all
   * of it. Then it opens, as one of which more can be elsewhere (`StoredLogMeta.restored`).
   */
  async giveCopy(logId: string, page: CopyPage, request: SignedHostRequest<CopyStep>): Promise<void> {
    const refused = await this.#calls.run_(async () => {
      const by = await this.#checkCopyRequest(logId, page, request), { end, since } = request.body
      const there = async () => { const log = await this.#parts.logs.held_(logId); return log === null || log.state === 'deleted' ? null : log }
      let held = await there()
      const genesis = held?.genesis ?? this.#givenGenesis(logId, page.genesis)
      // Before anything of the page is read: whoever may not give isn't told which domains there are
      if (held !== null && page.domain !== AUTHORITY_DOMAIN && !this.mayGive_(held, by)) throw new Error(MAY_NOT_GIVE)
      if (held !== null) this.#parts.hosts.hearHost_(held, by)
      const { entries, votes } = await this.#checkedPage(genesis, held?.authority.began ?? domainsOf(genesis), page), waits = page.domain === AUTHORITY_DOMAIN && entries.length > 0
      if (waits || held?.state !== 'open') this.#calls.put_(LogStoreKeys.givenAt(this.#parts.now(), logId, by), 1)
      // (Its votes come in pages of their own, once its entries are here)
      if (page.domain === AUTHORITY_DOMAIN && votes.length === 0) {
        for (const { row, keys } of entries) if (await this.#parts.entries.storedCopy_(logId, AUTHORITY_DOMAIN, row.copy) === null) this.#calls.put_(LogStoreKeys.given(logId, by) + row.copy, { row, keys } satisfies WaitingEntry)
        const no = end === 'page' ? null : await this.#takeAuthority(held, genesis, by)
        if (no !== null || end !== 'log') return no
        held = await there()
      } else if (waits) throw new Error('COPY_PAGE_INVALID')
      if (held === null) throw new Error('LOG_NOT_FOUND: the entries of its authority come first')
      const log = held
      if (!this.mayGive_(log, by)) throw new Error(MAY_NOT_GIVE)
      if (page.domain !== AUTHORITY_DOMAIN) {
        const { withdrawn, hidden } = log.authority
        const bare = entries.map((entry): NewEntry => {
          const { entry: body, ...stub } = entry.row, at = domainFactKey(page.domain, stub.id)
          if (withdrawn.has(at)) return { row: stub, said: null, keys: [] }
          if (body === undefined && stub.pruned !== true && !hidden.has(at)) throw new Error('COPY_ENTRY_INVALID')
          return entry
        })
        const fresh = await this.storeCopies_(log, bare)
        for (const entry of fresh) await this.#parts.admission.noteGuest_(log, entry)
        await this.#noteGiven(logId, fresh)
        // What is given twice counts once: of two givers the one whose copy goes further back says how far
        if (since !== undefined && since < (log.since[page.domain] ?? (log.state === 'open' ? -1 : Number.POSITIVE_INFINITY))) {
          const { [page.domain]: _, ...rest } = log.since
          log.since = log.state === 'open' && since < 0 ? rest : { ...rest, [page.domain]: since }
          this.#parts.logs.saveMeta_(log)
        }
      }
      const added = await this.storeCopies_(log, votes), key = this.#parts.voter.voterKey_(log)
      if (log.state === 'open') {
        await this.#parts.voting.cameNow_(log)
        if (added.some(({ entry }) => bytesToHex(outerEntry(entry!).entry.head.by) === key.id)) await this.#parts.voter.forgot_(log, await this.#parts.voter.voterOf_(log))
      } else if (end === 'log') {
        log.state = 'open'
        log.since = Object.fromEntries(Object.entries(log.since).filter(([, since]) => since >= 0))
        this.#parts.logs.saveMeta_(log)
        this.#parts.notices.newIn_(logId)
        const opened = this.#parts.notices.announce_(logId)
        opened.entries = null
        opened.sealed = null
        opened.domains = null
        // While it was filled it wasn't found, for those it goes by either
        this.#parts.news.follow_(logId, null, log.authority)
        this.#parts.news.oweNews_(logId)
        await this.#parts.voting.cameNow_(log)
      }
      return null
    })
    if (refused !== null) throw new Error(refused)
  }

  async #checkCopyRequest(logId: string, page: CopyPage, request: SignedHostRequest<CopyStep> | undefined): Promise<PrincipalId> {
    if (request === undefined) throw new Error('COPY_UNAUTHORIZED: a signed give_copy request is required')
    const problem = request.body?.domain !== page?.domain || !['page', 'domain', 'log'].includes(request.body.end)
      || (request.body.since !== undefined && (request.body.end !== 'domain' || page.domain === AUTHORITY_DOMAIN || !Number.isSafeInteger(request.body.since) || request.body.since < -1)) ? 'REQUEST_MISMATCH' : this.#parts.callers.requestProblem_(request, 'give_copy', logId)
    if (problem !== null) throw new Error(`COPY_UNAUTHORIZED: ${problem}`)
    const by = idOf(request.signer), nonceKey = `copy:${logId}:${by}:${request.nonce}`
    const refused = await this.#parts.callers.checkFresh_(request.issuedAtMs, nonceKey)
    if (refused !== null) throw new Error(`COPY_UNAUTHORIZED: ${refused}`)
    this.#parts.callers.useNonce_(nonceKey, request.issuedAtMs)
    return by
  }

  /** The genesis that came with a page of a log that isn't here. */
  #givenGenesis(logId: string, given: DomainLogGenesis | undefined): DomainLogGenesis {
    if (given === undefined) throw new Error('LOG_NOT_FOUND: its genesis comes with it')
    const genesis = asRead(given)
    if (genesis.logId !== logId) throw new Error('COPY_PAGE_INVALID')
    assertGenesisRecords(genesis)
    assertForkBaseBeforeGenesis(genesis)
    return genesis
  }

  /** Whether `by` may give this log what its own copy has: a device by `mayRestore`, or a host that the authority lists. */
  mayGive_({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, by: PrincipalId): boolean {
    return isLogHost(authority.hosts, by) || (!this.#parts.callers.isSuspended_({ genesis, authority }, by) && mayRestore(authorityGenesisOf(genesis), authority, by, this.#parts.now()))
  }

  /** All that `by` had of the authority is here: it joins what the log has, or begins the log, if together they let it. Otherwise what it gave goes, and this answers why. */
  async #takeAuthority(log: HostLogState | null, genesis: DomainLogGenesis, by: PrincipalId): Promise<string | null> {
    const { logId } = genesis, rows = await this.#calls.scan_(LogStoreKeys.given(logId, by))
    if (log !== null && rows.length === 0) return this.mayGive_(log, by) ? null : MAY_NOT_GIVE
    const given = rows.map(({ value }): NewEntry => { const { row, keys } = decodeRecord<WaitingEntry>(value); return { row, keys, said: row.entry === undefined ? null : readEntry(decodeEntry(row.entry)) } })
    const { registers } = await this.#parts.authority.authorityAt_({ genesis }, given.filter(({ said }) => said !== null))
    for (const { key } of rows) this.#calls.del_(key)
    if (!this.mayGive_({ genesis, authority: registers }, by)) return MAY_NOT_GIVE
    if (log !== null) { await this.#parts.changes.addAuthority_(log, given); await this.#noteGiven(logId, given.map(({ row }) => row)); return null }
    // Whoever deleted it here decided that. Only a person's device takes that back, no other host
    if ((await this.#parts.logs.meta_(logId))?.state === 'deleted' && isLogHost(registers.hosts, by)) return 'LOG_DELETED: this host deleted the log'
    this.#calls.put_(LogStoreKeys.meta(logId), { protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(genesis), store: newStoreName(), state: 'filling', restored: true } satisfies StoredLogMeta)
    await this.storeCopies_({ genesis, authority: registers }, given)
    await this.#parts.names.nameContent_(logId, contentNamer.genesis, contentResourceHashes([genesis]))
    this.#parts.logs.putAuthority_(logId, null, registers)
    this.#parts.logs.loaded_.delete(logId)
    await this.#parts.logs.load_(logId)
    await this.#parts.names.noteLacks_(logId, [parseCasRef(genesis.interpreter)])
    await this.#noteGiven(logId, given.map(({ row }) => row))
    return null
  }

  /** Drop what somebody began to give and didn't give to the end: what waits of the authority, and a log that never opened. */
  async dropGiven_(logId: string, by: string): Promise<void> {
    const log = await this.#parts.logs.held_(logId)
    // One that lists this host is being filled by it, however long the other hosts are away (`HostCopies`)
    if (log?.state === 'filling' && !isLogHost(log.authority.hosts, this.#parts.identity.id)) { await this.#parts.logs.drop_(log); this.#calls.del_(LogStoreKeys.meta(logId)); this.#parts.logs.loaded_.delete(logId) }
    else for (const key of await this.#calls.keysUnder_(LogStoreKeys.given(logId, by))) this.#calls.del_(key)
  }

  /** The page's entries, and the votes on them as entries of their own domain, with the keys of who signed them: every one verified. */
  async #checkedPage(genesis: DomainLogGenesis, domains: Pick<LogDomains, 'get'>, page: CopyPage): Promise<{ readonly entries: readonly NewEntry[]; readonly votes: readonly NewEntry[] }> {
    const spec = domains.get(page.domain)
    const entries = page.entries ?? [], votes = page.votes ?? []
    if (!spec || !Array.isArray(entries) || !Array.isArray(votes) || entries.length + votes.length > COPY_PAGE_ENTRIES) throw new Error('COPY_PAGE_INVALID')
    const records = votesRecord(spec), keyOf = keysBeside(page.keys)
    const whole = ({ row, entry: said }: CheckedEntry): NewEntry => ({ row, said, keys: signerKeys([row.entry!], keyOf) })
    const given = (votes as readonly Uint8Array[]).map(vote => { try { return entryRow(genesis.logId, records, vote) } catch (err) { throwHostFault(err); throw new Error('COPY_ENTRY_INVALID', { cause: err }) } })
    // What stands for the last of a page came with the page before
    const named = new Set<string>()
    for (const { outer } of given) if (outer.entry.seal === null && await this.#parts.admission.followed_(genesis.logId, outer)) for (const name of votesNames(outer)) named.add(name)
    const standing = votesStanding(given.map(({ outer }) => outer), keyOf, name => named.has(name))
    return {
      votes: given.map(({ row, outer }) => {
        if (!standing.has(outer)) throw new Error('COPY_ENTRY_INVALID')
        return whole({ row, outer, entry: 'sealing' in outer.entry ? null : readEntry(outer.entry, outer) })
      }),
      entries: (entries as readonly StoredLogEntry[]).map(entry => {
        // Of one whose content the log took back there is the place alone
        const checked = entry?.entry instanceof Uint8Array ? checkedEntry(genesis, spec, entry.entry, keyOf) : null
        if (entry?.domain !== page.domain || (entry.entry === undefined ? !isStub(spec, entry) : checked === null)) throw new Error('COPY_ENTRY_INVALID')
        if (checked !== null) return whole(checked)
        const { domain, label, id, copy, at } = entry
        return { row: { domain, label, id, copy, at, ...(entry.pruned === true ? { pruned: true as const } : {}) }, said: null, keys: [] }
      }),
    }
  }

  /** Store the checked ones that aren't here yet, each at a fresh position; answers with those. */
  async storeCopies_(log: Pick<HostLogState, 'genesis' | 'authority'>, entries: readonly NewEntry[]): Promise<StoredLogEntry[]> {
    const { logId } = log.genesis, fresh: StoredLogEntry[] = []
    for (const entry of entries) {
      const { domain, copy } = entry.row
      if (await this.#parts.entries.storedCopy_(logId, domain, copy) === null) fresh.push(await this.#parts.entries.storeEntry_(logId, entry, maxFutureSkewMs(log, votedOn(domain) ?? domain)))
    }
    return fresh
  }

  /** What another copy gave names this content, which it may not have had itself. */
  async #noteGiven(logId: string, entries: readonly StoredLogEntry[]): Promise<void> {
    for (let roots = [...new Set(entries.flatMap(row => (row.entry === undefined ? [] : contentOf(row))))]; roots.length > 0;) {
      const absent = await this.#parts.uploads.absentContent_(logId, roots)
      if (absent === null) return
      const under = new Set(absent.map(({ root }) => root))
      await this.#parts.names.noteLacks_(logId, [...under])
      roots = roots.filter(root => !under.has(root))
    }
  }
}

/** What of it is called on a `LogService`. */
export type ServiceCopiesCalls = Pick<ServiceCopies, 'giveCopy'>
