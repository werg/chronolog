import { registerRowAt, registerRowChanges, registerRowPath, registersFromRows } from './authority-index.js'
import type { SignedHostRequest } from './authority-fold.js'
import { AuthorityRegisters } from './authority-registers.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { assertGenesisRecords, domainsOf } from './domain-records.js'
import { genesisBytes } from './genesis-parts.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import type { ServiceCopies } from './log-service-copies.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceHosts } from './log-service-hosts.js'
import type { ServiceNews } from './log-service-news.js'
import type { LogAuthorityCache } from './log-service-options.js'
import type { ServiceSignalListeners } from './log-service-signal-listeners.js'
import { asRead, type AuthorityFold, type HostLogState, newStoreName, readTogether } from './log-service-state.js'
import type { ServiceSubmitting } from './log-service-submitting.js'
import type { ServiceVoting } from './log-service-voting.js'
import { assertForkBaseBeforeGenesis, authorityGenesisOf } from './log-session-genesis.js'
import { contentNamer, decodeRecord, LogStoreKeys, type OfThisBuild, ofThisBuild, type StoredAuthority, type StoredLogMeta } from './log-session-storage.js'
import type { DomainLogGenesis, OpenLogParams } from './log-session-types.js'
import { REQUEST_FRESHNESS_MS } from './log-session-wire-limits.js'
import { encodeLogWire } from './log-wire.js'
import { bytesToHex, type PrincipalId, sha256Sync, utf8 } from '@chronolog/canonical'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { contentResourceHashes, parseCasRef } from '@chronolog/records'

/** What `ServiceLogs` works with. */
export interface ServiceLogsParts {
  readonly now: () => number
  readonly authorityCache: LogAuthorityCache | null
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'checkRequest_'>
  readonly copies: Pick<ServiceCopies, 'mayGive_'>
  readonly hosts: Pick<ServiceHosts, 'noteHosts_'>
  readonly listeners: Pick<ServiceSignalListeners, 'endWatches_'>
  readonly names: Pick<ServiceContentNames, 'deleteContent_' | 'nameContent_' | 'noteLacks_'>
  readonly news: Pick<ServiceNews, 'follow_'>
  readonly submitting: Pick<ServiceSubmitting, 'takeTogether_'>
  readonly voting: Pick<ServiceVoting, 'scheduleVote_'>
}

/** The logs of a service: each loaded from the store on first use, opened, and deleted. */
export class ServiceLogs {
  readonly #parts: ServiceLogsParts
  readonly #calls: ServiceCallQueue
  /** Logs loaded from the store, by id. */
  readonly loaded_ = new Map<string, HostLogState>()
  /** Logs the current run read or changed. */
  readonly touched_ = new Set<string>()
  /** Registers each cached log's store rows hold (a log stored before this call writes only rows that changed). */
  readonly #storedRegisters = new WeakMap<HostLogState, AuthorityRegisters>()

  constructor(parts: ServiceLogsParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** What stands first of the log, or null when this service holds none; another build's is refused (`ofThisBuild`). */
  async meta_(logId: string): Promise<OfThisBuild<StoredLogMeta> | null> {
    return ofThisBuild(await this.#calls.get_<StoredLogMeta>(LogStoreKeys.meta(logId)))
  }

  saveMeta_(log: HostLogState): void {
    const meta: StoredLogMeta = { protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(log.genesis), store: log.store, state: log.state, ...(log.restored ? { restored: true } : {}), ...(log.lacks ? { lacks: true } : {}), ...(Object.keys(log.since).length > 0 ? { since: log.since } : {}) }
    this.#calls.put_(LogStoreKeys.meta(log.genesis.logId), meta)
  }

  saveAuthority_(log: HostLogState): void {
    log.authorityVersion = this.putAuthority_(log.genesis.logId, this.#storedRegisters.get(log) ?? null, log.authority, log.authorityVersion)
    this.#storedRegisters.set(log, log.authority)
  }

  /** Store the register rows that `registers` has otherwise than `stored` (null: every row). Returns the name of the new state. */
  putAuthority_(logId: string, stored: AuthorityRegisters | null, registers: AuthorityRegisters, before = ''): string {
    const changes = registerRowChanges(stored, registers)
    if (JSON.stringify(stored?.hosts ?? null) !== JSON.stringify(registers.hosts)) this.#parts.hosts.noteHosts_(logId, registers.hosts)
    for (const row of changes) {
      const key = LogStoreKeys.authorityRow(logId, registerRowPath(row))
      if (row.value === undefined) this.#calls.del_(key)
      else this.#calls.put_(key, row.value)
    }
    const version = bytesToHex(sha256Sync(utf8(encodeLogWire([before, changes.map(row => [registerRowPath(row), row.value ?? null])]))))
    this.#calls.put_(LogStoreKeys.auth(logId), { version } satisfies StoredAuthority)
    if (stored?.sources !== registers.sources || stored.groupMembers !== registers.groupMembers) this.#parts.news.follow_(logId, stored, registers)
    return version
  }

  /** The registers a log's store rows hold. */
  async #readRegisterRows(logId: string): Promise<AuthorityRegisters> {
    const prefix = LogStoreKeys.authorityRows(logId)
    return registersFromRows((await this.#calls.scan_(prefix)).map(e => registerRowAt(e.key.slice(prefix.length), decodeRecord(e.value))))
  }

  /** A log as it is here, whatever its state. */
  async held_(logId: string): Promise<HostLogState | null> {
    this.touched_.add(logId)
    return this.loaded_.get(logId) ?? await this.load_(logId)
  }

  /** The logs that the call read, as it failed: they load again from the store. Every other log stays. */
  forgetTouched_(): void { for (const logId of this.touched_) this.loaded_.delete(logId) }

  forgetTouches_(): void { this.touched_.clear() }

  /** A log, loaded from the store on first use, that anybody finds here. `by`: who may give it, and fills it while nobody else finds it. */
  async getLog_(logId: string, by?: PrincipalId): Promise<HostLogState> {
    const log = await this.findLog_(logId, by)
    if (log === null) throw new Error(`LOG_NOT_FOUND:${logId}`)
    return log
  }

  async findLog_(logId: string, by?: PrincipalId): Promise<HostLogState | null> {
    const log = await this.held_(logId)
    if (log === null || !(log.state === 'open' || (log.state === 'filling' && by !== undefined && this.#parts.copies.mayGive_(log, by)))) return null
    return log
  }

  #cacheAuthority(logId: string, version: string, registers: AuthorityRegisters): void {
    const cache = this.#parts.authorityCache
    if (cache === null || !version) return
    const key = `${logId}:${version}`
    cache.entries.delete(key)
    cache.entries.set(key, { registers })
    while (cache.entries.size > cache.maxEntries) {
      const oldest = cache.entries.keys().next().value
      if (oldest === undefined) break
      cache.entries.delete(oldest)
    }
  }

  async load_(logId: string): Promise<HostLogState | null> {
    let meta: OfThisBuild<StoredLogMeta> | null
    let auth: StoredAuthority | null
    let ingress: HostLogState['ingressEvents'] | null
    let authority: AuthorityRegisters
    let cachedFold: AuthorityFold | null = null
    if (this.#parts.authorityCache !== null) {
      const [loadedMeta, loadedAuth, loadedIngress] = await readTogether(
        this.meta_(logId),
        this.#calls.get_<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#calls.get_<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
      )
      meta = loadedMeta
      if (meta === null || meta.state === 'deleted') return null
      auth = loadedAuth
      ingress = loadedIngress
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
      const cacheKey = `${logId}:${auth.version}`
      const hit = this.#parts.authorityCache.entries.get(cacheKey)
      if (hit !== undefined) {
        this.#parts.authorityCache.entries.delete(cacheKey)
        this.#parts.authorityCache.entries.set(cacheKey, hit)
        authority = hit.registers
        if (hit.fold !== undefined) {
          cachedFold = { times: hit.fold.times, registers: hit.fold.registers, latestTimeMs: hit.fold.latestTimeMs, signers: new Map() }
        }
      } else {
        authority = await this.#readRegisterRows(logId)
        this.#cacheAuthority(logId, auth.version, authority)
      }
    } else {
      meta = await this.meta_(logId)
      // A deleted log keeps only its meta record: it is not found until restored (`giveCopy`)
      if (meta === null || meta.state === 'deleted') return null
      const [loadedAuth, loadedIngress, loadedRegisters] = await readTogether(
        this.#calls.get_<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#calls.get_<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
        this.#readRegisterRows(logId),
      )
      auth = loadedAuth
      ingress = loadedIngress
      authority = loadedRegisters
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
    }
    const genesis = meta.genesis
    const log: HostLogState = {
      genesis,
      store: meta.store,
      authority,
      fold: cachedFold,
      authorityVersion: auth.version,
      ingressEvents: ingress ?? [],
      state: meta.state,
      restored: meta.restored === true,
      lacks: meta.lacks === true,
      since: meta.since ?? {},
    }
    this.#storedRegisters.set(log, authority)
    this.touched_.add(logId)
    this.loaded_.set(logId, log)
    // A service that comes up again still owes what it owed: nobody has to write first
    this.#parts.voting.scheduleVote_(logId, 0)
    return log
  }

  /**
   * Open a log from a genesis the creator built (`createLog`): its id must hash the genesis, its
   * settlement policies must be well formed (any policy: the service need not be named in it), and
   * it must not be dated ahead of the service clock. Its first entries are checked and stored with
   * it as `submitTogether` does, or the log is not opened.
   */
  openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    return this.#calls.run_(() => this.#open(params))
  }

  async #open(params: OpenLogParams): Promise<DomainLogGenesis> {
    const genesis = asRead(params.genesis)
    // Every domain record valid (lane, finality, privacy, fuel), names distinct, a standard rule set
    assertGenesisRecords(genesis)
    assertForkBaseBeforeGenesis(genesis)
    // A genesis may be built long before it is opened (offline, or a retried upload): its age
    // grants nothing, since the creator's facts are judged at their author times.
    // Only a genesis dated ahead of this clock is refused, so the log's clock never starts there.
    if (!Number.isSafeInteger(genesis.createdAtMs) || genesis.createdAtMs < 0 || genesis.createdAtMs > this.#parts.now() + REQUEST_FRESHNESS_MS) {
      throw new Error('GENESIS_FROM_FUTURE: the genesis is dated ahead of the service clock')
    }
    if (
      this.loaded_.has(genesis.logId) ||
      (await this.#calls.getBytes_(LogStoreKeys.meta(genesis.logId))) !== null
    ) {
      throw new Error('LOG_EXISTS: a log with this genesis is already open')
    }
    const window = genesis.ingressRateLimit?.windowMs
    if (window !== undefined && (!Number.isSafeInteger(window) || window <= 0)) {
      throw new Error('INGRESS_WINDOW_INVALID: windowMs must be a positive integer')
    }
    const names = domainsOf(genesis).records.map(d => d.domain)
    if (new Set(names).size !== names.length || names.includes(AUTHORITY_DOMAIN)) {
      throw new Error('GENESIS_DOMAINS_INVALID')
    }
    const logId = genesis.logId

    const registers = AuthorityRegisters.initial(authorityGenesisOf(genesis))
    const log: HostLogState = {
      genesis, store: newStoreName(), authority: registers, fold: null,
      authorityVersion: '', ingressEvents: [], state: 'open', restored: false, lacks: false, since: {},
    }
    this.touched_.add(logId)
    this.loaded_.set(logId, log)
    this.saveMeta_(log)
    this.saveAuthority_(log)
    await this.#parts.names.nameContent_(logId, contentNamer.genesis, contentResourceHashes([genesis]))
    await this.#parts.names.noteLacks_(logId, [parseCasRef(genesis.interpreter)])
    await this.#parts.submitting.takeTogether_(logId, params)
    return genesis
  }

  /**
   * Delete a log (signed `delete_log` request by an admin), its content with it, in one step. Nodes
   * another log of the store holds stay with that log (`sharedNodes`). Its id stays taken.
   */
  deleteLog(request: SignedHostRequest<Record<string, never>>): Promise<{
    readonly deletedLogId: string
    readonly deletedNodes: number
    readonly sharedNodes: number
  }> {
    return this.#calls.run_(async () => {
      const logId = request.logId
      const log = await this.getLog_(logId)
      const checked = await this.#parts.callers.checkRequest_(log, request, 'delete_log', 'govern')
      if (!checked.ok) throw new Error(checked.reason)
      const { deleted, shared } = await this.drop_(log)
      return { deletedLogId: logId, deletedNodes: deleted, sharedNodes: shared }
    })
  }

  async drop_(log: HostLogState): Promise<{ readonly deleted: number; readonly shared: number }> {
    const { logId } = log.genesis
    for (const key of await this.#calls.keysUnder_(LogStoreKeys.log(logId))) this.#calls.del_(key)
    this.#calls.del_(EntryKeys.nextVote(logId))
    this.#parts.hosts.noteHosts_(logId, null)
    this.#parts.listeners.endWatches_(logId)
    log.state = 'deleted'
    this.saveMeta_(log)
    return this.#parts.names.deleteContent_(logId)
  }

  /** A log's current authority registers (an operator reads releases and routes from them). */
  async authorityRegisters(logId: string): Promise<AuthorityRegisters> {
    return (await this.getLog_(logId)).authority
  }

  /** Operator: a log's genesis, whoever reads the log (`genesisOf` asks who does). */
  async heldGenesis(logId: string): Promise<DomainLogGenesis> {
    return (await this.getLog_(logId)).genesis
  }
}

/** What of it is called on a `LogService`. */
export type ServiceLogsCalls = Pick<ServiceLogs, 'openLog' | 'deleteLog' | 'authorityRegisters' | 'heldGenesis'>
