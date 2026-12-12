import { bytesToHex, compareBytes, equalBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { vInt, vString, type ReferenceResult } from '@chronolog/datalog'
import {
  CheckpointLadder,
  extractClaimAssertions,
  signClaimFact,
  type LadderCheckpoint,
} from '@chronolog/derivations'
import {
  computeDerivationHash,
  computeFactId,
  computeStatementHash,
  DomainSettlementTracker,
  encodeKernelCbor,
  verifyEnvelopeOuter,
  validateDeclaredContent,
  encodeSignedFact,
  flowRulePermitsRead,
  signStatement,
  verifyOuterNoticeHeader,
  verifySignedFact,
  type CommittedDependencyLinks,
  type DerivationRecord,
  type EncryptedFactEnvelope,
  type FactLabel,
  type ForeignImportCutRef,
  type NegentropyMessage,
  type OuterNoticeHeader,
  type SettlementContract,
  type DomainSettlementStatement,
  type SettlementStatementBody,
  type SignedFact,
} from '@chronolog/kernel'
import {
  buildProllyTree,
  createEmptyProllyTree,
  diffProllyTreeHashes,
  mutateProllyTree,
  proveProllyLookup,
  rangeProllyEntries,
  type ProllyKeyMode,
  type ProllyProof,
} from '@chronolog/prolly'
import {
  BYTES_STORE_CONDITIONAL_BATCH_LIMIT,
  ContentAddressedStore,
  MemoryBytesStore,
  decodeCasNode,
  plainCasTransferBody,
  type BytesStore,
  type BytesStoreEntry,
} from '@chronolog/records'
import {
  applyAuthorityFact,
  AUTHORITY_DOMAIN,
  AuthorityRegisters,
  evaluateAuthority,
  signJoinAttestation,
  canonicalOrgGroups,
  validOrgGroups,
  MAX_ATTESTED_GROUPS,
  type JoinAttestation,
  verifyHostRequestSignature,
  domainTipsOf,
  sequencerChainOf,
  statementInChain,
  takeoverClauseOf,
  effectiveRole,
  guestStanding,
  guestContentStanding,
  guestLimitsOf,
  canDecideDerivation,
  historyRetentionOf,
  credentialOf,
  type SequencerChain,
  type SequencerTakeover,
  type HostRequestAction,
  type SignedHostRequest,
} from './datalog-authority.js'
import {
  AUTHORITY_INDEX_FUNCTION,
  RegisterRowOrder,
  canLookupKey,
  commitAuthorityIndex,
  groupEpochLookupKey,
  registerRowAt,
  registerRowChanges,
  registerRowPath,
  registersFromRows,
  type AuthorityIndexState,
} from './authority-index.js'
import { evaluateNotificationRules } from './notification-rules.js'
import { authorityAllows, authorityGenesisAtEpoch } from './log-authority-view.js'
import { declaredContent } from './log-programs.js'
import { encodeLogWire } from './log-wire.js'
import { NegentropyIndex } from './negentropy-index.js'
import type {
  AuthorityChange,
  DomainSpec,
  DomainLogGenesis,
  StoredLogEntry,
  BootRequest,
  BootCheckpoint,
  BootResponse,
  NoticeSubscription,
  DeliveredNotice,
  PublishedExportView,
  ExportedViewPage,
  ExportedViewLookupBundle,
  SubmitEntryResult,
  AdoptionStep,
  RestoreStep,
  RestoreProgress,
  RestorePage,
  LogExportPage,
  TransferredCasNode,
  PendingEntry,
  RelayedSignal,
  LogServiceInfo,
  OpenLogParams,
  AuthorityFactResult,
} from './log-session-types.js'
import {
  type LogPrincipalIdentity,
  createLogIdentity,
  verifyBootAuthProof,
  type GroupLockbox,
  pseudonymHash,
} from './log-session-identity.js'
import {
  targetMatchesLog,
  computeGenesisLogId,
  authorityGenesisOf,
  makeSequencerContract,
  AUTHORITY_SPEC,
} from './log-session-genesis.js'
import {
  MAX_LOCKBOX_PRESENCE,
  lockboxRecipientDigest,
  MAX_EXPORTED_VIEW_READ,
  EXPORTED_VIEW_PAGE_BYTES,
  RESTORE_PAGE_STATEMENTS,
  RESTORE_PAGE_ENTRIES,
  HANDOVER_FREEZE_MS,
  HANDOVER_MAX_FREEZE_MS,
  HANDOVER_PAGE_BYTES,
  DEFAULT_INGRESS_WINDOW_MS,
  MAX_FORK_RETAINED_ROOTS,
  REQUEST_FRESHNESS_MS,
  PULL_PAGE_ENTRIES,
  BOOT_DELTA_ENTRIES,
  PAGE_CHAIN_STATEMENTS,
  SUBMIT_BATCH_ENTRIES,
  LOG_BATCH_BYTES,
  acceptsDeflate,
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES,
  LOG_CHANGED_SIGNAL,
} from './log-session-wire-limits.js'
import {
  PRUNE_BATCH_ENTRIES,
  LogStoreKeys,
  type StoredAdoption,
  type StoredRestore,
  TRANSFERRED_RECORDS,
  encodeRecord,
  decodeRecord,
  type StoredDomainHead,
  type StoredAuthority,
  type StoredRegisterRecord,
  type StoredRegisters,
  type StoredLogMeta,
} from './log-session-storage.js'
import { HISTORY_CHAIN_START, checkHistoryStatement, deltaEntryOf } from './log-session-history-chain.js'
import { checkpointDerivation } from './log-session-checkpoint-format.js'

interface HostDomainRuntime {
  readonly spec: DomainSpec
  tracker: DomainSettlementTracker
  readonly ladder: CheckpointLadder
  nextPosition: number
  /** The domain's latest statement (`null` only while the log is opening). */
  tip: DomainSettlementStatement | null
  /** The last position whose body the retention policy considered (`#pruneHistory`); 0: none. */
  prunedThrough: number
}

/**
 * A log as the service keeps it in memory: the head records of its store (`LogStoreKeys`), loaded
 * when the log is first used. Entries, statements, lockboxes, views and notices stay in the store
 * and are read by key, so loading a log costs its state, never its history.
 */
interface HostLogState {
  readonly genesis: DomainLogGenesis
  takeovers: readonly SequencerTakeover[]
  chain: SequencerChain
  readonly domains: Map<string, HostDomainRuntime>
  /** Authority registers after the latest authority statement, and their evaluation. */
  authority: AuthorityRegisters
  authorityEval: ReferenceResult
  /** The can-index root and the service's claim for it, at the latest authority statement. */
  authorityRoot: string
  authorityClaim: SignedFact | null
  /** Ingress events of the current rate window only. */
  ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  readonly subscriptions: Map<string, NoticeSubscription>
  clockMs: number
  deleted: boolean
  /** Set while a handover export reads the log (`exportLog`): no writes until `until`. */
  frozen: { readonly anchorHash: string; readonly until: number; readonly since?: number } | null
}

/** A `submitEntries` call waiting in its domain's queue. */
interface SubmitWaiter {
  readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
  readonly resolve: (results: readonly SubmitEntryResult[]) => void
  readonly reject: (err: unknown) => void
}

function foreignImportLinks(log: HostLogState): Record<string, ForeignImportCutRef> {
  const out: Record<string, ForeignImportCutRef> = {}
  for (const [alias, imp] of log.authority.imports) {
    out[alias] = { height: imp.height, statementHash: imp.statementHash, root: imp.root }
  }
  return out
}

/**
 * The log service: sequences signed facts, settles them in signed statements, keeps lockboxes,
 * views and notices, and answers thin clients with proofs. It takes only public data and callers'
 * signed facts and requests, and keeps everything in its `BytesStore`: each call runs alone and
 * commits its writes at once, and a service opened over the same store (a Durable Object woken
 * from storage, a restarted process) goes on where the last one stopped, loading each log's head
 * records when the log is first used.
 */
export class LogService {
  /** Zero `blindHostMode`: the service is simply a participant holding only `'public'`! */
  readonly heldLabels: ReadonlySet<FactLabel> = new Set<FactLabel>(['public'])
  readonly capabilities = Object.freeze({
    sequence: true,
    index: true,
    store: true,
    deliver: true,
  })
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly cas: ContentAddressedStore

  /** Logs loaded from the store, by id. */
  readonly #logs = new Map<string, HostLogState>()
  /** Per log being exported: the CAS nodes a successor may be sent (its roots, and links of nodes sent). */
  readonly #exportableNodes = new Map<string, Set<string>>()
  /** Logs whose exportable set holds the whole closure of their roots. */
  readonly #exportableComplete = new Set<string>()
  /** The writes of the call in progress, committed together when it returns. */
  #tx: Map<string, Uint8Array | null> | null = null
  #queue: Promise<unknown> = Promise.resolve()
  #seq: number | null = null

  /** Wall clock that signed requests are checked against (not a log's logical clock). */
  readonly #now: () => number
  readonly #batchWindowMs: number
  /** Submits waiting to share a statement, by log and domain (`submitEntries`). */
  readonly #submitQueues = new Map<string, { waiters: SubmitWaiter[]; scheduled: boolean }>()
  /** When each log and domain last settled a statement from submits (wall clock). */
  readonly #lastBatchAt = new Map<string, number>()
  readonly #suspendedAccount: ((logId: string, accountId: string) => boolean) | null
  readonly #prefetch: ((logId: string) => readonly string[] | undefined) | null

  constructor(options?: {
    readonly identity?: LogPrincipalIdentity
    readonly store?: BytesStore
    readonly now?: () => number
    /**
     * Accounts this service no longer serves on a log (say, an agent whose grant was revoked):
     * requests signed by their devices and writes they author are refused at once
     * (`PRINCIPAL_SUSPENDED`), before an administrator removes them on the log itself.
     */
    readonly suspendedAccount?: (logId: string, accountId: string) => boolean
    /**
     * Statements per domain at most one per this many milliseconds under load (0, the default:
     * none held back). A write after a quiet spell is settled at once; writes arriving within the
     * window of the last statement wait for it to pass and share the next statement, so a busy
     * log costs the service one statement and one signature a window, not one a write.
     */
    readonly batchWindowMs?: number
    /**
     * The heavy builtins a log's page uses, as the hosting service knows it (a SQL page, a VM page):
     * sent in the boot answer (`BootResponse.prefetch`) so clients start loading them with the boot.
     */
    readonly prefetch?: (logId: string) => readonly string[] | undefined
  }) {
    this.#now = options?.now ?? Date.now
    this.#prefetch = options?.prefetch ?? null
    this.#batchWindowMs = Math.max(0, Math.min(10_000, Math.floor(options?.batchWindowMs ?? 0)))
    this.#suspendedAccount = options?.suspendedAccount ?? null
    this.identity = options?.identity ?? createLogIdentity({ accountId: 'log-service' })
    this.store = options?.store ?? new MemoryBytesStore()
    this.cas = new ContentAddressedStore({ store: this.store })
  }

  // --- Store and calls ---

  /**
   * Run one call alone and commit its writes together. A call that throws writes nothing, and the
   * logs it touched are loaded again from the store.
   */
  /** Logs the current run read or changed. */
  readonly #touched = new Set<string>()
  /** Guests' writes in the current window, by log (`#countGuestWrite`). */
  readonly #guestWindows = new Map<string, { bucket: number; windowMs: number; counts: Map<string, number> }>()

  #run<T>(fn: () => Promise<T> | T): Promise<T> {
    const next = this.#queue.then(async () => {
      this.#tx = new Map()
      try {
        const out = await fn()
        const tx = this.#tx
        this.#tx = null
        await this.#commit(tx)
        this.#noticeAppended()
        return out
      } catch (err) {
        // What this run changed in memory is not stored: drop the logs it read, so they load
        // again from the store. Every other log stays cached.
        this.#tx = null
        for (const logId of this.#touched) this.#logs.delete(logId)
        this.#seq = null
        this.#appended.clear()
        throw err
      } finally {
        this.#touched.clear()
      }
    })
    this.#queue = next.catch(() => undefined)
    return next
  }

  async #commit(tx: Map<string, Uint8Array | null>): Promise<void> {
    if (tx.size === 0) return
    const puts: BytesStoreEntry[] = []
    const dels: string[] = []
    for (const [key, value] of tx) {
      if (value === null) dels.push(key)
      else puts.push({ key, value })
    }
    if (puts.length > 0 && dels.length > 0 && this.store.conditionalBatch && tx.size <= BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      // Single-transaction atomic commit across mixed puts and deletes (e.g. deliverNotices, nonce GC)
      const sentinelKey = '__log_service_tx_sentinel__'
      const expected = await this.store.get(sentinelKey)
      const changes = [...tx.entries()].map(([key, value]) => ({ key, value }))
      const committed = await this.store.conditionalBatch({ key: sentinelKey, expected }, changes)
      if (!committed) throw new Error('LOG_SERVICE_TX_CONFLICT')
      return
    }
    // A call larger than one store batch (deleting or restoring a log) goes in batches, puts before
    // deletes: a log is marked deleted before its records go, and new records land before old ones leave
    for (let i = 0; i < puts.length; i += BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      const chunk = puts.slice(i, i + BYTES_STORE_CONDITIONAL_BATCH_LIMIT)
      if (this.store.putMany) await this.store.putMany(chunk)
      else for (const e of chunk) await this.store.put(e.key, e.value)
    }
    for (let i = 0; i < dels.length; i += BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      const chunk = dels.slice(i, i + BYTES_STORE_CONDITIONAL_BATCH_LIMIT)
      if (this.store.deleteMany) await this.store.deleteMany(chunk)
      else if (this.store.delete) for (const k of chunk) await this.store.delete(k)
    }
  }

  #tx_(): Map<string, Uint8Array | null> {
    if (this.#tx === null) throw new Error('LOG_SERVICE_NO_CALL: a write outside a service call')
    return this.#tx
  }

  #put(key: string, value: unknown): void {
    this.#tx_().set(key, encodeRecord(value))
  }

  #del(key: string): void {
    this.#tx_().set(key, null)
  }

  async #getBytes(key: string): Promise<Uint8Array | null> {
    const pending = this.#tx?.get(key)
    if (pending !== undefined) return pending
    return this.store.get(key)
  }

  async #get<T>(key: string): Promise<T | null> {
    const bytes = await this.#getBytes(key)
    return bytes === null ? null : decodeRecord<T>(bytes)
  }

  async #getMany<T>(keys: readonly string[]): Promise<(T | null)[]> {
    const fromStore = keys.filter(k => !this.#tx?.has(k))
    const stored = fromStore.length === 0
      ? []
      : this.store.getMany
        ? await this.store.getMany(fromStore)
        : await Promise.all(fromStore.map(k => this.store.get(k)))
    const byKey = new Map(fromStore.map((k, i) => [k, stored[i] ?? null]))
    return keys.map(k => {
      const bytes = this.#tx?.has(k) ? this.#tx.get(k)! : byKey.get(k)!
      return bytes === null ? null : decodeRecord<T>(bytes)
    })
  }

  /** The records under `prefix`, in key order, with the call's own writes applied. */
  async #scan(prefix: string): Promise<BytesStoreEntry[]> {
    const out = new Map<string, Uint8Array>()
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    for await (const e of this.store.iteratePrefix(prefix)) out.set(e.key, e.value)
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      if (value === null) out.delete(key)
      else out.set(key, value)
    }
    return [...out.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, value]) => ({ key, value }))
  }

  async #nextSeq(): Promise<number> {
    if (this.#seq === null) this.#seq = (await this.#get<number>(LogStoreKeys.seq)) ?? 0
    this.#seq += 1
    this.#put(LogStoreKeys.seq, this.#seq)
    return this.#seq
  }

  #saveMeta(log: HostLogState): void {
    const meta: StoredLogMeta = { genesis: log.genesis, takeovers: log.takeovers, deleted: log.deleted, frozen: log.frozen }
    this.#put(LogStoreKeys.meta(log.genesis.logId), meta)
  }

  #saveAuthority(log: HostLogState): void {
    const auth: StoredAuthority = { root: log.authorityRoot, claim: log.authorityClaim }
    this.#put(LogStoreKeys.auth(log.genesis.logId), auth)
    this.#storedRegisters.set(log, this.#putRegisterRows(log.genesis.logId, this.#storedRegisters.get(log) ?? null, log.authority))
  }

  /** Registers each cached log's store rows hold (a log stored before this call writes only rows that changed). */
  readonly #storedRegisters = new WeakMap<HostLogState, StoredRegisters>()
  /** The authority index each cached log's root was built from, to build the next root from. */
  readonly #authorityIndexes = new WeakMap<HostLogState, AuthorityIndexState>()

  /** Store the register rows `registers` changed since `stored` (null: every row). */
  #putRegisterRows(logId: string, stored: StoredRegisters | null, registers: AuthorityRegisters): StoredRegisters {
    const order = stored?.order ?? new RegisterRowOrder()
    for (const { row, ordinal } of order.place(registers, registerRowChanges(stored?.registers ?? null, registers))) {
      const key = LogStoreKeys.authorityRow(logId, registerRowPath(row))
      if (row.value === undefined) this.#del(key)
      else this.#put(key, (ordinal === undefined ? { v: row.value } : { o: ordinal, v: row.value }) satisfies StoredRegisterRecord)
    }
    return { registers, order }
  }

  /** The registers a log's store rows hold. */
  async #readRegisterRows(logId: string): Promise<StoredRegisters> {
    const prefix = LogStoreKeys.authorityRows(logId)
    const rows = (await this.#scan(prefix)).map(e => {
      const rec = decodeRecord<StoredRegisterRecord>(e.value)
      return { row: registerRowAt(e.key.slice(prefix.length), rec.v), ...(rec.o !== undefined ? { ordinal: rec.o } : {}) }
    })
    return { registers: registersFromRows(rows), order: RegisterRowOrder.of(rows) }
  }

  #saveDomain(log: HostLogState, name: string): void {
    const dom = log.domains.get(name)!
    const head: StoredDomainHead = {
      nextPosition: dom.nextPosition,
      tip: dom.tip,
      tracker: dom.tracker.snapshot(),
      ladder: dom.ladder.list(),
      ...(dom.prunedThrough > 0 ? { prunedThrough: dom.prunedThrough } : {}),
    }
    this.#put(LogStoreKeys.domain(log.genesis.logId, name), head)
  }

  /** Settle `stmt` as the domain's next statement: the tracker checks it, the store keeps it. */
  #appendStatement(log: HostLogState, name: string, stmt: DomainSettlementStatement, options?: Parameters<DomainSettlementTracker['applyStatement']>[1]): void {
    const dom = log.domains.get(name)!
    const step = dom.tracker.applyStatement(stmt, options)
    if (step.status !== 'accepted') {
      throw new Error(`STATEMENT_FAILED:${name}:${step.status}${'reason' in step ? `:${step.reason}` : ''}`)
    }
    dom.tip = stmt
    this.#put(LogStoreKeys.statement(log.genesis.logId, name, stmt.height), stmt)
    this.#saveDomain(log, name)
    this.#appended.add(log.genesis.logId)
  }

  /** Logs a statement settled in during the current run: their listeners hear of it once it commits. */
  readonly #appended = new Set<string>()

  /**
   * Tell a host's pushed listeners (`signalListener`) that these logs settled new facts (or hold
   * new key lockboxes): a `$log`
   * signal from the service, which no participant can send (their topics start with a letter or
   * digit). It is not kept in the ring, so it never displaces participants' signals; a listener
   * that misses one syncs when its stream reconnects. It carries the log's settlement mark
   * (`logSettlementMark`): the ring's cursor does not move for it, so a public pull names the mark
   * to get a page made after the notice from a cache in front of the service.
   */
  #noticeAppended(): void {
    if (this.#appended.size === 0) return
    const logs = [...this.#appended]
    this.#appended.clear()
    if (this.signalListener === null) return
    for (const logId of logs) {
      const ring = this.#ring(logId)
      const log = this.#logs.get(logId)
      const payload = log === undefined ? null : { mark: logSettlementMark(log) }
      try {
        this.signalListener(logId, { seq: ring.seq, from: this.identity.publicKeyHex, to: null, topic: LOG_CHANGED_SIGNAL, payload, sentAtMs: this.#now() })
      } catch {
        // A host's push failure is its own
      }
    }
  }

  #sign(body: SettlementStatementBody): DomainSettlementStatement {
    return { ...body, signatures: [signStatement(body, this.identity.publicKey, this.identity.signingSeed)] }
  }

  /** A log, loaded from the store on first use. */
  async #getLog(logId: string): Promise<HostLogState> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (log === null || log.deleted) throw new Error(`LOG_NOT_FOUND:${logId}`)
    return log
  }

  async #load(logId: string): Promise<HostLogState | null> {
    const meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
    // A deleted log keeps only its meta record: it is not found until restored (`beginRestore`)
    if (meta === null || meta.deleted) return null
    const [auth, clockMs, ingress] = await Promise.all([
      this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
      this.#get<number>(LogStoreKeys.clock(logId)),
      this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
    ])
    if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
    const stored = await this.#readRegisterRows(logId)
    const genesis = meta.genesis
    const domains = new Map<string, HostDomainRuntime>()
    for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
      const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(logId, spec.domain))
      if (head === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}:${spec.domain}`)
      const ladder = new CheckpointLadder()
      for (const cp of head.ladder) ladder.add(cp)
      domains.set(spec.domain, {
        spec,
        tracker: DomainSettlementTracker.restore(head.tracker),
        ladder,
        nextPosition: head.nextPosition,
        tip: head.tip,
        prunedThrough: head.prunedThrough ?? 0,
      })
    }
    const subscriptions = new Map<string, NoticeSubscription>()
    for (const e of await this.#scan(LogStoreKeys.subscriptions(logId))) {
      const sub = decodeRecord<NoticeSubscription>(e.value)
      subscriptions.set(sub.subscriptionId, sub)
    }
    const authority = stored.registers
    const authTip = domains.get(AUTHORITY_DOMAIN)!.tip
    const chain = sequencerChainOf(genesis, meta.takeovers, { nowMs: this.#now() })
    const log: HostLogState = {
      genesis,
      takeovers: meta.takeovers,
      chain,
      domains,
      authority,
      // The evaluation the latest authority statement settled, at its time
      authorityEval: evaluateAuthority(authorityGenesisOf(genesis, chain), authority, authTip?.time ?? genesis.createdAtMs),
      authorityRoot: auth.root,
      authorityClaim: auth.claim,
      ingressEvents: ingress ?? [],
      subscriptions,
      clockMs: clockMs ?? genesis.createdAtMs,
      deleted: meta.deleted,
      frozen: meta.frozen ?? null,
    }
    this.#storedRegisters.set(log, stored)
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    return log
  }

  async #statementAt(log: HostLogState, domain: string, height: number): Promise<DomainSettlementStatement | null> {
    return this.#get<DomainSettlementStatement>(LogStoreKeys.statement(log.genesis.logId, domain, height))
  }

  /**
   * The statements a reader needs to check a page's chain: each height from the statement holding
   * position `after` (height 0 when the page starts the domain) through the page's last, at most
   * `PAGE_CHAIN_STATEMENTS` of those that settle no entry (a reader fetches any others by height).
   */
  async #pageStatements(log: HostLogState, domain: string, after: number, entries: readonly StoredLogEntry[]): Promise<DomainSettlementStatement[]> {
    const last = entries.at(-1)
    if (last === undefined) return []
    const logId = log.genesis.logId
    const holder = after > 0 ? await this.#get<StoredLogEntry>(LogStoreKeys.entry(logId, domain, after)) : null
    const lo = after > 0 ? (holder?.statementHeight ?? entries[0]!.statementHeight) : 0
    const heights = new Set(entries.map(e => e.statementHeight))
    for (let h = lo, extra = 0; h <= last.statementHeight && extra < PAGE_CHAIN_STATEMENTS; h++) {
      if (!heights.has(h)) extra += 1
      heights.add(h)
    }
    const sorted = [...heights].sort((a, b) => a - b)
    return (await this.#getMany<DomainSettlementStatement>(sorted.map(h => LogStoreKeys.statement(logId, domain, h))))
      .filter((s): s is DomainSettlementStatement => s !== null)
  }

  /** Entries after `afterPosition`, up to `limit`, read by key (positions are dense). */
  async #entriesAfter(log: HostLogState, domain: string, afterPosition: number, limit?: number): Promise<StoredLogEntry[]> {
    const dom = log.domains.get(domain)!
    const first = Math.max(1, Math.floor(afterPosition) + 1)
    const last = Math.min(dom.nextPosition - 1, limit !== undefined ? first + Math.max(0, limit) - 1 : dom.nextPosition - 1)
    if (last < first) return []
    const keys: string[] = []
    for (let p = first; p <= last; p++) keys.push(LogStoreKeys.entry(log.genesis.logId, domain, p))
    const out: StoredLogEntry[] = []
    for (const e of await this.#getMany<StoredLogEntry>(keys)) if (e !== null) out.push(e)
    return out
  }

  /**
   * Entries after `afterPosition` in whole statements: from the start of the statement holding the
   * next position, up to `limit` and on to the end of the last statement reached, so a reader holds
   * every entry of each statement it gets and can recompute its delta root. Returns where they start.
   */
  async #statementEntriesAfter(
    log: HostLogState,
    domain: string,
    afterPosition: number,
    limit: number,
  ): Promise<{ readonly after: number; readonly entries: StoredLogEntry[] }> {
    const logId = log.genesis.logId
    let after = Math.max(0, Math.floor(afterPosition))
    const next = await this.#get<StoredLogEntry>(LogStoreKeys.entry(logId, domain, after + 1))
    if (next !== null) {
      const holder = await this.#statementAt(log, domain, next.statementHeight)
      if (holder !== null) after = Math.min(after, holder.from - 1)
    }
    const entries: StoredLogEntry[] = []
    let bytes = 0
    for (let from = after; entries.length < limit && bytes < LOG_BATCH_BYTES; ) {
      const chunk = await this.#entriesAfter(log, domain, from, Math.min(64, limit - entries.length))
      if (chunk.length === 0) break
      for (const e of chunk) {
        if (entries.length > 0 && bytes >= LOG_BATCH_BYTES) break
        entries.push(e)
        bytes += encodeLogWire(e).length
      }
      from = entries[entries.length - 1]!.position
    }
    const last = entries.at(-1)
    if (last !== undefined) {
      const holder = await this.#statementAt(log, domain, last.statementHeight)
      if (holder !== null && holder.to > last.position) entries.push(...(await this.#entriesAfter(log, domain, last.position, holder.to - last.position)))
    }
    return { after, entries }
  }

  async #entryByFactId(log: HostLogState, domain: string, factId: string): Promise<StoredLogEntry | null> {
    const idx = await this.#get<{ readonly position: number }>(LogStoreKeys.fact(log.genesis.logId, domain, factId))
    if (idx === null) return null
    return this.#get<StoredLogEntry>(LogStoreKeys.entry(log.genesis.logId, domain, idx.position))
  }

  /**
   * Drop the bodies of settled facts the log's retention lets go (`history_retention`, by default
   * `auto`): behind the domain's second-newest checkpoint, older than its `minAgeMs`, in a domain
   * past `minEntries`; a batch per checkpoint, never the authority's, never a family fact (what
   * following forks import), never on a Paranoid log. The entry stays, without its body, so its
   * statement still verifies; a reader behind it starts again from a checkpoint (`HISTORY_PRUNED`).
   */
  async #pruneHistory(log: HostLogState, domain: string): Promise<void> {
    if (domain === AUTHORITY_DOMAIN) return
    const retention = historyRetentionOf(log.authority)
    if (retention.keep === 'all') return
    const dom = log.domains.get(domain)!
    if (dom.nextPosition - 1 < retention.minEntries) return
    const ladder = dom.ladder.list()
    if (ladder.length < 2) return
    const cut = await this.#statementAt(log, domain, ladder[ladder.length - 2]!.height)
    if (cut === null) return
    const before = this.#now() - retention.minAgeMs
    const logId = log.genesis.logId
    const last = Math.min(cut.to, dom.prunedThrough + PRUNE_BATCH_ENTRIES)
    const times = new Map<number, number>()
    let through = dom.prunedThrough
    for (let p = dom.prunedThrough + 1; p <= last; p++) {
      const entry = await this.#get<StoredLogEntry>(LogStoreKeys.entry(logId, domain, p))
      if (entry === null) break
      let time = times.get(entry.statementHeight)
      if (time === undefined) {
        time = (await this.#statementAt(log, domain, entry.statementHeight))?.time ?? Number.MAX_SAFE_INTEGER
        times.set(entry.statementHeight, time)
      }
      if (time > before) break
      const target = entry.publicFact?.target ?? entry.encryptedEnvelope?.target
      if (target !== undefined && target.kind !== 'family') {
        const { publicFact: _f, encryptedEnvelope: _e, ...kept } = entry
        this.#put(LogStoreKeys.entry(logId, domain, p), kept)
      }
      through = p
    }
    dom.prunedThrough = through
  }

  /** Drop a withdrawn fact's body wherever the log settled it (garbage collection of `withdraw`). */
  async #dropWithdrawnBody(log: HostLogState, factId: string): Promise<void> {
    for (const domain of log.domains.keys()) {
      if (domain === AUTHORITY_DOMAIN) continue
      const entry = await this.#entryByFactId(log, domain, factId)
      if (entry === null || (entry.publicFact === undefined && entry.encryptedEnvelope === undefined)) continue
      const { publicFact: _f, encryptedEnvelope: _e, ...kept } = entry
      this.#put(LogStoreKeys.entry(log.genesis.logId, domain, entry.position), kept)
    }
  }

  async #appendEntry(logId: string, entry: StoredLogEntry): Promise<void> {
    this.#put(LogStoreKeys.entry(logId, entry.domain, entry.position), entry)
    this.#put(LogStoreKeys.fact(logId, entry.domain, entry.factId), { position: entry.position, authorTime: entry.authorTime })
    await this.#negentropy(logId, entry.domain).insert({ timestamp: entry.authorTime, id: entry.factId })
  }

  /** A domain's Negentropy index, read and written within the call in progress. */
  #negentropy(logId: string, domain: string): NegentropyIndex {
    return new NegentropyIndex({ get: key => this.#get(key), put: (key, value) => this.#put(key, value) }, LogStoreKeys.negentropy(logId, domain))
  }

  #putLockbox(log: HostLogState, lb: GroupLockbox): void {
    const logId = log.genesis.logId
    this.#put(LogStoreKeys.lockbox(logId, lb.group, lb.epoch, lb.recipientHex), lb)
    this.#put(LogStoreKeys.recipientLockbox(logId, lb.recipientHex, lb.group, lb.epoch), lb)
  }

  // --- Opening a log ---

  /** Same flow rule as every other participant — no `blindHostMode` flag anywhere. */
  canReadLabel(label: FactLabel): boolean {
    return flowRulePermitsRead('public', label) && this.heldLabels.has(label)
  }

  /** The service's sequencer key and clock: what a client needs to build a genesis (`createLog`). */
  info(): LogServiceInfo {
    return { sequencerPublicKeyHex: this.identity.publicKeyHex, nowMs: this.#now() }
  }

  /**
   * Open a log from a genesis the creator built (`createLog`): its id must hash the genesis, its
   * sequencer must be this service, and it must not be dated ahead of the service clock. The creator's signed authority facts and
   * their lockboxes settle with it, or the log is not opened. A fork may retain up to
   * `MAX_FORK_RETAINED_ROOTS` roots (its parent's state, or a clean fork's rebuilt state), so they
   * outlive the parent; naming a root that is not stored keeps nothing.
   */
  openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    return this.#run(() => this.#openLog(params))
  }

  async #openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    const { genesis } = params
    if (genesis.v !== 1 || computeGenesisLogId(genesis) !== genesis.logId) {
      throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
    }
    if (genesis.sequencerPublicKeyHex !== this.identity.publicKeyHex) {
      throw new Error('GENESIS_SEQUENCER_MISMATCH: the genesis names another sequencer')
    }
    // A genesis may be built long before it is opened (offline, or a retried upload): its age
    // grants nothing, since the creator's facts are judged at the service's time when they settle.
    // Only a genesis dated ahead of this clock is refused, so the log's clock never starts there.
    if (!Number.isSafeInteger(genesis.createdAtMs) || genesis.createdAtMs < 0 || genesis.createdAtMs > this.#now() + REQUEST_FRESHNESS_MS) {
      throw new Error('GENESIS_FROM_FUTURE: the genesis is dated ahead of the service clock')
    }
    if (
      this.#logs.has(genesis.logId) ||
      (await this.#getBytes(LogStoreKeys.meta(genesis.logId))) !== null ||
      (await this.#getBytes(LogStoreKeys.staging(genesis.logId))) !== null ||
      (await this.#getBytes(LogStoreKeys.restoring(genesis.logId))) !== null
    ) {
      throw new Error('LOG_EXISTS: a log with this genesis is already open, being adopted or being restored')
    }
    const window = genesis.ingressRateLimit?.windowMs
    if (window !== undefined && (!Number.isSafeInteger(window) || window <= 0)) {
      throw new Error('INGRESS_WINDOW_INVALID: windowMs must be a positive integer')
    }
    const names = genesis.domains.map(d => d.domain)
    if (new Set(names).size !== names.length || names.includes(AUTHORITY_DOMAIN)) {
      throw new Error('GENESIS_DOMAINS_INVALID: domain names must be distinct and not "authority"')
    }
    const clause = takeoverClauseOf(genesis)
    const retain = params.retain ?? []
    if (retain.length > 0 && genesis.origin === undefined) {
      throw new Error('RETAIN_NOT_A_FORK: only a fork retains roots when it opens')
    }
    if (retain.length > MAX_FORK_RETAINED_ROOTS || retain.some(h => !/^[0-9a-f]{64}$/u.test(h))) {
      throw new Error(`RETAIN_INVALID: at most ${MAX_FORK_RETAINED_ROOTS} root hashes`)
    }
    const logId = genesis.logId
    const createdAtMs = genesis.createdAtMs

    const domains = new Map<string, HostDomainRuntime>()
    for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
      domains.set(spec.domain, {
        spec,
        tracker: new DomainSettlementTracker(
          makeSequencerContract(logId, spec.domain, this.identity.publicKeyHex, spec.order, spec.watermarkLagMs ?? 0, 1, clause),
        ),
        ladder: new CheckpointLadder(),
        nextPosition: 1,
        prunedThrough: 0,
        tip: null,
      })
    }
    const registers = AuthorityRegisters.initial(authorityGenesisOf(genesis))
    const log: HostLogState = {
      genesis,
      takeovers: [],
      chain: sequencerChainOf(genesis, []),
      domains,
      authority: registers,
      authorityEval: evaluateAuthority(authorityGenesisOf(genesis), registers, createdAtMs),
      authorityRoot: '',
      authorityClaim: null,
      ingressEvents: [],
      subscriptions: new Map(),
      clockMs: createdAtMs,
      deleted: false,
      frozen: null,
    }
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    this.#saveMeta(log)
    this.#put(LogStoreKeys.clock(logId), createdAtMs)

    // Settle height 0 of the authority domain (with the first can root) and of every other domain
    await this.#commitAuthorityHeight(log, createdAtMs, [])
    const authStmt0 = domains.get(AUTHORITY_DOMAIN)!.tip!
    const authStmtHash0 = computeStatementHash(authStmt0)
    for (const [name, dom] of domains) {
      if (name === AUTHORITY_DOMAIN) continue
      const emptyDelta = await createEmptyProllyTree(this.cas, { keyMode: 'hash-keyed', domain: `delta:${name}` })
      await this.#retain(logId, [emptyDelta])
      this.#appendStatement(log, name, this.#sign({
        v: 1,
        log: logId,
        domain: name,
        contract: dom.tracker.contract.contractId,
        epoch: dom.tracker.contract.epoch,
        height: 0,
        predecessor: null,
        from: 0,
        to: 0,
        throughMs: createdAtMs,
        delta: emptyDelta,
        time: createdAtMs,
        links: { authorityHeight: 0, authorityStatementHash: authStmtHash0 },
        recoveryFence: 0,
      }), { linkedAuthorityTimeMs: createdAtMs })
    }

    // The creator's facts (say, starting its key groups) settle with the log, or it is not opened
    const facts = params.facts ?? []
    for (let i = 0; i < facts.length; i++) {
      const last = i === facts.length - 1
      const res = await this.#submitAuthorityFact(logId, facts[i]!, last && params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
    }
    if (facts.length === 0 && params.lockboxes !== undefined && params.lockboxes.length > 0) {
      throw new Error('LOCKBOX_EPOCH_UNKNOWN: lockboxes need the facts that start their epochs')
    }
    if (retain.length > 0) await this.#retain(logId, retain)
    return genesis
  }

  // --- Groups and lockboxes ---

  /** Epoch state of a key group, from the authority registers. */
  #groupEpochs(log: HostLogState, group: string): { readonly currentEpoch: number; readonly minWriteEpoch: number } {
    const g = log.authority.groups.get(group)
    return g ? { currentEpoch: g.currentEpoch, minWriteEpoch: g.minWriteEpoch } : { currentEpoch: 0, minWriteEpoch: 1 }
  }

  /**
   * Check lockboxes against their epochs' on-log key commitments: one that names an unknown epoch
   * or another key fails the whole batch. A slot (group, epoch, recipient) is written once: a
   * lockbox for a slot already filled, or filled earlier in the same batch, is answered as present
   * and the box already kept stays (two devices delivering the same key at once both succeed).
   * `fresh` are the lockboxes to keep; `present` the batch indexes of slots already filled.
   */
  async #checkLockboxes(
    log: HostLogState,
    registers: AuthorityRegisters,
    lockboxes: readonly GroupLockbox[],
  ): Promise<
    | { readonly ok: true; readonly fresh: readonly GroupLockbox[]; readonly present: readonly number[] }
    | { readonly ok: false; readonly reason: string }
  > {
    const fresh: GroupLockbox[] = []
    const present: number[] = []
    const slots = new Set<string>()
    for (const [i, lb] of lockboxes.entries()) {
      const commitment = registers.groups.get(lb.group)?.commitments.get(lb.epoch)
      if (commitment === undefined) return { ok: false, reason: `LOCKBOX_EPOCH_UNKNOWN:${lb.group}@${lb.epoch}` }
      if (commitment !== lb.keyCommitment) return { ok: false, reason: `LOCKBOX_COMMITMENT_MISMATCH:${lb.group}@${lb.epoch}` }
      const slot = LogStoreKeys.lockbox(log.genesis.logId, lb.group, lb.epoch, lb.recipientHex)
      if (slots.has(slot) || (await this.#get<GroupLockbox>(slot)) !== null) {
        present.push(i)
        continue
      }
      slots.add(slot)
      fresh.push(lb)
    }
    return { ok: true, fresh, present }
  }

  /**
   * Check a signed service request: signature, log, action, issued within `REQUEST_FRESHNESS_MS` of
   * the service clock, a nonce not seen before, and the signer's capability (`need === null` skips
   * the capability check). A nonce is kept until its request is stale, so no replay outlives it.
   */
  async #checkRequest(
    log: HostLogState,
    req: SignedHostRequest,
    action: HostRequestAction,
    need: string | null,
  ): Promise<{ readonly ok: true; readonly signerHex: string } | { readonly ok: false; readonly reason: string }> {
    if (req.action !== action || req.logId !== log.genesis.logId) return { ok: false, reason: 'REQUEST_MISMATCH' }
    if (!verifyHostRequestSignature(req)) return { ok: false, reason: 'REQUEST_SIGNATURE_INVALID' }
    const signerHex = bytesToHex(req.signer)
    if (this.#isSuspended(log, signerHex)) return { ok: false, reason: 'PRINCIPAL_SUSPENDED' }
    const nonceKey = `request:${log.genesis.logId}:${signerHex}:${req.nonce}`
    const fresh = await this.#checkFresh(nonceKey, req.issuedAtMs)
    if (fresh !== null) return { ok: false, reason: `REQUEST_${fresh}` }
    if (need !== null && !authorityAllows(log.authorityEval, signerHex, need, log.genesis.logId)) {
      return { ok: false, reason: `REQUEST_UNAUTHORIZED:${need}` }
    }
    this.#useNonce(nonceKey, req.issuedAtMs)
    return { ok: true, signerHex }
  }

  /** Whether the host suspended the account `principalHex` acts for on this log. */
  #isSuspended(log: HostLogState, principalHex: string): boolean {
    if (this.#suspendedAccount === null) return false
    const account = log.authority.accounts.get(principalHex) ?? log.authority.settledJoins.get(principalHex)
    return account !== undefined && this.#suspendedAccount(log.genesis.logId, account)
  }

  /** `'STALE'` or `'REPLAYED'` if a signed proof issued at `issuedAtMs` with this nonce key is not fresh. */
  async #checkFresh(nonceKey: string, issuedAtMs: number): Promise<'STALE' | 'REPLAYED' | null> {
    const now = this.#now()
    if (!Number.isFinite(issuedAtMs) || Math.abs(now - issuedAtMs) > REQUEST_FRESHNESS_MS) return 'STALE'
    // Forget nonces whose requests have gone stale (they can no longer be replayed): the expiry
    // index is in time order, so this reads only the stale ones and the first fresh one
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    for await (const e of this.store.iteratePrefix('nonce-expiry/')) {
      const staleAt = Number(e.key.slice('nonce-expiry/'.length, 'nonce-expiry/'.length + 15))
      if (staleAt >= now) break
      this.#del(e.key)
      this.#del(`nonce/${e.key.slice('nonce-expiry/'.length + 16)}`)
    }
    const staleAt = await this.#get<number>(LogStoreKeys.nonce(nonceKey))
    return staleAt !== null && staleAt >= now ? 'REPLAYED' : null
  }

  #useNonce(nonceKey: string, issuedAtMs: number): void {
    const staleAt = issuedAtMs + REQUEST_FRESHNESS_MS
    this.#put(LogStoreKeys.nonce(nonceKey), staleAt)
    this.#put(LogStoreKeys.nonceExpiry(staleAt, nonceKey), 1)
  }

  /** The sequencing time of the next settlement: the service clock, never earlier than the last one. */
  #tick(log: HostLogState): number {
    log.clockMs = Math.max(log.clockMs, this.#now())
    this.#put(LogStoreKeys.clock(log.genesis.logId), log.clockMs)
    return log.clockMs
  }

  /** This service sequences the log now: it is the sequencer of the chain's current epoch. */
  #assertSequencer(log: HostLogState): void {
    if (log.chain.sequencerHex !== this.identity.publicKeyHex) {
      throw new Error(`LOG_HANDED_OVER: epoch ${log.chain.epoch} of this log is sequenced by another service`)
    }
    if (log.frozen !== null && log.frozen.until > this.#now()) {
      throw new Error('LOG_FROZEN_FOR_HANDOVER: the log is being exported to a successor sequencer; retry later')
    }
  }

  /**
   * Store lockboxes uploaded by a reader of the log (signed `store_lockboxes` request). Each must
   * carry its epoch's on-log key commitment; pre-sealed boxes for future devices are allowed. A
   * slot is written once: `present` lists the indexes of lockboxes whose slot was already filled,
   * which keeps its first box. That is success, not a conflict: the recipient holds the epoch's key.
   */
  storeLockboxes(
    logId: string,
    request: SignedHostRequest<{ readonly lockboxes: readonly GroupLockbox[] }>,
  ): Promise<{ readonly ok: true; readonly present: readonly number[] } | { readonly ok: false; readonly reason: string }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      if (log.chain.sequencerHex !== this.identity.publicKeyHex) return { ok: false, reason: 'LOG_HANDED_OVER' }
      if (log.frozen !== null && log.frozen.until > this.#now()) return { ok: false, reason: 'LOG_FROZEN_FOR_HANDOVER' }
      const checked = await this.#checkRequest(log, request, 'store_lockboxes', 'read')
      if (!checked.ok) return checked
      const lockboxes = request.body.lockboxes
      const canDistribute =
        authorityAllows(log.authorityEval, checked.signerHex, 'admit', logId) ||
        authorityAllows(log.authorityEval, checked.signerHex, 'deliver_keys', logId) ||
        authorityAllows(log.authorityEval, checked.signerHex, 'admin', logId)
      for (const lb of lockboxes) {
        if (typeof lb?.recipientHex !== 'string' || !/^[0-9a-f]{3904}$/u.test(lb.recipientHex)) {
          return { ok: false, reason: 'LOCKBOX_RECIPIENT_INVALID' }
        }
        if (!canDistribute && lb.recipientHex !== checked.signerHex) {
          return { ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' }
        }
      }
      const boxes = await this.#checkLockboxes(log, log.authority, lockboxes)
      if (!boxes.ok) return boxes
      for (const lb of boxes.fresh) this.#putLockbox(log, lb)
      // A member waiting for its key hears of it as of a new fact (it has no timer while pushed)
      if (boxes.fresh.length > 0) this.#appended.add(logId)
      return { ok: true as const, present: boxes.present }
    })
  }

  /**
   * A recipient's sealed lockbox for a group epoch. A lockbox opens only for its recipient, but
   * whether one exists says who is in a group: a log that hides metadata (`trustAxes.metadata:
   * 'hardened'`) answers only a request signed by the recipient or by a key courier (`deliver_keys`).
   */
  fetchLockbox(
    logId: string,
    group: string,
    epoch: number,
    recipientHex: string,
    options?: { readonly reader?: SignedHostRequest<{ readonly group: string; readonly epoch: number; readonly recipientHex: string }> },
  ): Promise<GroupLockbox | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      if (log.genesis.trustAxes.metadata === 'hardened') {
        const reader = options?.reader
        if (reader === undefined) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: this log answers signed lockbox requests only')
        const body = reader.body as { group?: unknown; epoch?: unknown; recipientHex?: unknown } | null
        if (body?.group !== group || body.epoch !== epoch || body.recipientHex !== recipientHex) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: REQUEST_MISMATCH')
        const checked = await this.#checkRequest(log, reader, 'fetch_lockbox', null)
        if (!checked.ok) throw new Error(checked.reason)
        if (checked.signerHex !== recipientHex && !authorityAllows(log.authorityEval, checked.signerHex, 'deliver_keys', logId)) {
          throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
        }
      }
      return this.#get<GroupLockbox>(LogStoreKeys.lockbox(logId, group, epoch, recipientHex))
    })
  }

  /**
   * Every lockbox sealed to `recipientHex` (one request, however many groups and epochs), asked by
   * the recipient (or a device holding its private keys, as a keyring) or a key courier.
   */
  listLockboxes(logId: string, request: SignedHostRequest<{ readonly recipientHex: string }>): Promise<readonly GroupLockbox[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'list_lockboxes', null)
      if (!checked.ok) throw new Error(checked.reason)
      const recipientHex = request.body?.recipientHex
      if (typeof recipientHex !== 'string' || !/^[0-9a-f]{3904}$/u.test(recipientHex)) throw new Error('LOCKBOX_RECIPIENT_INVALID')
      if (checked.signerHex !== recipientHex && !authorityAllows(log.authorityEval, checked.signerHex, 'deliver_keys', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      return this.#lockboxesFor(log, recipientHex)
    })
  }

  /**
   * Which recipients already hold a lockbox for each group epoch asked about: what a device that
   * delivers keys (`admit`, `deliver_keys`) checks before sealing, in one request for up to
   * `MAX_LOCKBOX_PRESENCE` recipients (named by `lockboxRecipientDigest`, not by their keys).
   * Returns, for each epoch asked about, the digests that hold one.
   */
  lockboxPresence(
    logId: string,
    request: SignedHostRequest<{ readonly epochs: readonly { readonly group: string; readonly epoch: number; readonly recipients: readonly string[] }[] }>,
  ): Promise<readonly (readonly string[])[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'lockbox_presence', null)
      if (!checked.ok) throw new Error(checked.reason)
      if (!['admit', 'deliver_keys', 'admin'].some(a => authorityAllows(log.authorityEval, checked.signerHex, a, logId))) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only a device that delivers keys')
      }
      const epochs: readonly unknown[] = Array.isArray(request.body?.epochs) ? request.body.epochs : []
      const asked = epochs.map(e => {
        const { group, epoch, recipients } = (e ?? {}) as { group?: unknown; epoch?: unknown; recipients?: unknown }
        if (typeof group !== 'string' || typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || !Array.isArray(recipients)) {
          throw new Error('LOCKBOX_PRESENCE_INVALID')
        }
        return { group, epoch, recipients: recipients as readonly unknown[] }
      })
      if (asked.reduce((n, e) => n + e.recipients.length, 0) > MAX_LOCKBOX_PRESENCE) {
        throw new Error(`LOCKBOX_PRESENCE_INVALID: at most ${MAX_LOCKBOX_PRESENCE} recipients`)
      }
      const held: string[][] = []
      for (const { group, epoch, recipients } of asked) {
        // One scan of the epoch's lockboxes, whatever the number of recipients asked about
        const prefix = LogStoreKeys.lockbox(logId, group, epoch, '')
        const present = new Set((await this.#scan(prefix)).map(e => lockboxRecipientDigest(e.key.slice(prefix.length))))
        held.push(recipients.filter((r): r is string => typeof r === 'string' && present.has(r)))
      }
      return held
    })
  }

  getGroupEpochInfo(logId: string, group: string): Promise<{ readonly currentEpoch: number; readonly minWriteEpoch: number }> {
    return this.#run(async () => this.#groupEpochs(await this.#getLog(logId), group))
  }

  /**
   * Evaluate Datalog `FUEL_AND_NOTIFICATIONS_RULES` (tumbling ingress rate windows, bad_notice
   * revocation) for `subject` alone (`evaluateNotificationRules`): O(its events and reports).
   */
  #evaluateNotificationsAndRateDatalog(
    log: HostLogState,
    group: string,
    nowMs: number,
    subject: string,
    /** Rate `subject` whether or not it holds the label (a hidden sender's pseudonym, which never does). */
    rateAlone = false,
  ): ReferenceResult {
    const logId = log.genesis.logId
    return evaluateNotificationRules({
      group,
      nowMs,
      rateLimit: log.genesis.ingressRateLimit?.maxPerWindow ?? 10_000,
      windowMs: log.genesis.ingressRateLimit?.windowMs ?? DEFAULT_INGRESS_WINDOW_MS,
      badNoticeThreshold: log.genesis.badNoticeThreshold,
      isActive: p => !log.authority.revoked.has(p) && authorityAllows(log.authorityEval, p, 'read', logId),
      events: log.ingressEvents,
      badNotices: log.authority.badNotices.values(),
      badNoticeConfirms: log.authority.badNoticeConfirms.values(),
    }, subject, { rateAlone })
  }

  // --- Authority ---

  /**
   * The authority index root of `registers` and `evaluation` (`commitAuthorityIndex`): built from
   * `log`'s previous index by the entries that changed, or whole when there is none.
   */
  async #indexAuthority(log: HostLogState | null, evaluation: ReferenceResult, registers: AuthorityRegisters): Promise<string> {
    const base = log === null ? null : this.#authorityIndexes.get(log) ?? null
    const next = await commitAuthorityIndex(this.cas, base, registers, evaluation)
    if (log !== null) this.#authorityIndexes.set(log, next)
    return next.root
  }

  #authorityClaim(log: HostLogState, stmt: DomainSettlementStatement, authorityRoot: string): SignedFact {
    const drv: DerivationRecord = {
      v: 1,
      format: 'chronolog-drv/v1',
      kind: 'index',
      fnHash: bytesToHex(sha256Sync(utf8(AUTHORITY_INDEX_FUNCTION))),
      inputs: { logId: log.genesis.logId, statementHash: computeStatementHash(stmt) },
      params: { height: stmt.height },
      limits: { maxFuel: 5_000_000 },
    }
    return signClaimFact({
      target: { kind: 'log', logId: log.genesis.logId },
      label: 'public',
      authorPublicKey: this.identity.publicKey,
      signingSeed: this.identity.signingSeed,
      claim: {
        kind: 'control',
        derivationHash: computeDerivationHash(drv),
        outputRoot: authorityRoot,
        height: stmt.height,
      },
    })
  }

  /**
   * Settle one authority height holding `entries` (already applied to `log.authority`). The
   * statement's delta names the authority facts, so any holder of the domain can replay them; its
   * signed context names the resulting `can` index root, which boot proofs are checked against.
   */
  async #commitAuthorityHeight(
    log: HostLogState,
    nowMs: number,
    entries: readonly StoredLogEntry[],
  ): Promise<{ height: number; authorityRoot: string; statement: DomainSettlementStatement }> {
    const logId = log.genesis.logId
    const authDom = log.domains.get(AUTHORITY_DOMAIN)!
    const authorityRoot = await this.#indexAuthority(log, log.authorityEval, log.authority)
    const prevStmt = authDom.tip
    const height = prevStmt ? prevStmt.height + 1 : 0
    const predecessor = prevStmt ? computeStatementHash(prevStmt) : null
    const deltaRoot = await buildProllyTree(
      this.cas,
      entries.map(e => ({
        key: utf8(e.factId),
        value: encodeKernelCbor({ position: e.position, factId: e.factId, label: e.label, authorTime: e.authorTime }),
      })),
      { keyMode: 'hash-keyed', domain: `delta:${AUTHORITY_DOMAIN}` },
    )
    await this.#retain(logId, [authorityRoot, deltaRoot])
    const lastTo = prevStmt?.to ?? 0
    const stmt = this.#sign({
      v: 1,
      log: logId,
      domain: AUTHORITY_DOMAIN,
      contract: authDom.tracker.contract.contractId,
      epoch: authDom.tracker.contract.epoch,
      height,
      predecessor,
      from: entries.length > 0 ? entries[0]!.position : lastTo,
      to: entries.length > 0 ? entries[entries.length - 1]!.position : lastTo,
      throughMs: nowMs,
      delta: deltaRoot,
      time: nowMs,
      context: { authorityRoot },
      links: {
        // The authority domain links to its own previous height (genesis links to itself at 0).
        authorityHeight: prevStmt ? prevStmt.height : 0,
        authorityStatementHash: predecessor ?? logId,
        ...(log.authority.imports.size > 0 ? { foreignImports: foreignImportLinks(log) } : {}),
      },
      recoveryFence: authDom.tracker.recoveryFence,
    })
    this.#appendStatement(log, AUTHORITY_DOMAIN, stmt)
    log.authorityRoot = authorityRoot
    log.authorityClaim = this.#authorityClaim(log, stmt, authorityRoot)
    this.#saveAuthority(log)
    return { height, authorityRoot, statement: stmt }
  }

  /**
   * Sequence one signed authority fact: check it against the authority state before it, settle it
   * on the authority domain, and refresh the cached evaluation.
   */
  submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: {
      /** Lockboxes of epochs the fact starts or lists; kept only if the fact settles, and it settles only if they are all kept. */
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<AuthorityFactResult> {
    return this.#run(() => this.#submitAuthorityFact(logId, fact, options))
  }

  async #submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: { readonly lockboxes?: readonly GroupLockbox[] },
  ): Promise<AuthorityFactResult> {
    const log = await this.#getLog(logId)
    this.#assertSequencer(log)
    const authDom = log.domains.get(AUTHORITY_DOMAIN)!
    const factId = computeFactId(fact)
    if ((await this.#entryByFactId(log, AUTHORITY_DOMAIN, factId)) !== null) {
      return { ok: false, code: 'DUPLICATE_FACT', reason: 'this authority fact is already settled' }
    }
    // A binding declares its module, imports, config and initial state: folds read them from here
    const absent = await this.#absentContent(logId, declaredContent(fact))
    if (absent !== null) {
      return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the fact declares content ${absent} the log does not hold; put it first (putContent)` }
    }
    const nowMs = this.#tick(log)
    const genesis = authorityGenesisOf(log.genesis, log.chain)
    // Time-dependent rules (attestation freshness, grant windows) read the authority clock now.
    const current = evaluateAuthority(genesis, log.authority, nowMs)
    const res = applyAuthorityFact(genesis, log.authority, current, fact, nowMs)
    if (!res.ok) return res
    const lockboxes = options?.lockboxes ?? []
    const checked = await this.#checkLockboxes(log, res.registers, lockboxes)
    if (!checked.ok) return { ok: false, code: 'LOCKBOX_REJECTED', reason: checked.reason }
    const before = log.authority
    log.authority = res.registers
    log.authorityEval = res.evaluation
    // Withdrawn facts never happened: their bodies go, their entries stay for the statements' proofs
    if (res.registers.withdrawn.size > before.withdrawn.size) {
      for (const factId of res.registers.withdrawn) if (!before.withdrawn.has(factId)) await this.#dropWithdrawnBody(log, factId)
    }
    // A removed device loses its notice subscriptions
    for (const [subId, sub] of [...log.subscriptions.entries()]) {
      if (res.registers.revoked.has(sub.subscriberHex) && !before.revoked.has(sub.subscriberHex)) {
        log.subscriptions.delete(subId)
        this.#del(LogStoreKeys.subscription(logId, subId))
      }
    }

    const entry: StoredLogEntry = {
      position: authDom.nextPosition++,
      domain: AUTHORITY_DOMAIN,
      label: 'public',
      factId,
      authorTime: fact.authorTime ?? 0,
      statementHeight: authDom.tip!.height + 1,
      publicFact: fact,
    }
    await this.#appendEntry(logId, entry)
    for (const lb of checked.fresh) this.#putLockbox(log, lb)
    const committed = await this.#commitAuthorityHeight(log, nowMs, [entry])
    // Wake subscribers of every group that moved to a new epoch, so sleeping clients fetch the
    // new lockbox before their next write (§9.2).
    let wakeups = 0
    for (const [group, g] of log.authority.groups) {
      const prior = before.groups.get(group)?.currentEpoch ?? 0
      if (g.currentEpoch > prior && prior > 0) wakeups += await this.#emitEpochRotation(log, group, g.currentEpoch)
    }
    try {
      this.authorityListener?.(logId, { before, after: log.authority, factId, height: committed.height })
    } catch {
      // The operator's listener never undoes a settled fact
    }
    return {
      ok: true,
      authorityHeight: committed.height,
      authorityRoot: committed.authorityRoot,
      authorityStatement: committed.statement,
      factId,
      epochWakeups: wakeups,
    }
  }

  async #emitEpochRotation(log: HostLogState, group: string, newEpoch: number): Promise<number> {
    let emitted = 0
    const latestAuthHeight = log.domains.get(AUTHORITY_DOMAIN)!.tip!.height
    for (const sub of log.subscriptions.values()) {
      if (sub.group !== group) continue
      await this.#enqueueNotice(sub.subscriberHex, {
        layer: 1,
        kind: 'epoch_rotation',
        logId: log.genesis.logId,
        group,
        position: latestAuthHeight,
        newEpoch,
      })
      emitted += 1
    }
    return emitted
  }

  /**
   * The host's sign-in attestation service: after OAuth sign-in (or a passkey keyring check) it
   * signs that `deviceHex` acts for `accountId` on `logId`. It is trusted only when the log names
   * this host among its `trustedIssuers`, and the log's rules still check freshness and removal.
   */
  issueJoinAttestation(
    logId: string,
    params: {
      readonly deviceHex: string
      readonly accountId: string
      readonly issuedAtMs: number
      readonly ttlMs?: number
      /** Organization groups the host verified the account belongs to (the log's `org_group_role` rules read them). */
      readonly groups?: readonly string[]
    },
  ): JoinAttestation {
    const expiresAtMs = params.issuedAtMs + (params.ttlMs ?? 600_000)
    const groups = canonicalOrgGroups(params.groups ?? [])
    if (!validOrgGroups(groups)) throw new Error(`JOIN_ATTESTATION_GROUPS: at most ${MAX_ATTESTED_GROUPS} groups named <kind>:<name>`)
    const signatureHex = signJoinAttestation(this.identity.signingSeed, {
      logId,
      deviceHex: params.deviceHex,
      accountId: params.accountId,
      issuedAtMs: params.issuedAtMs,
      expiresAtMs,
      groups,
    })
    return { issuerHex: this.identity.publicKeyHex, issuedAtMs: params.issuedAtMs, expiresAtMs, signatureHex, ...(groups.length > 0 ? { groups } : {}) }
  }

  /**
   * RTT #2 for brand-new devices: the device's signed `join` fact, carrying an issuer attestation,
   * is checked by `ATTESTED_ADMISSION_RULES` at the authority clock (§1.1, §11.2). The account's
   * role comes from the log (`account_role`, else the log's default), never from the device.
   */
  selfAdmit(
    logId: string,
    params: {
      readonly joinFact: SignedFact
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<
    | {
        readonly ok: true
        readonly authorityHeight: number
        readonly authorityRoot: string
        readonly authorityStatement: DomainSettlementStatement
        readonly takeovers: readonly SequencerTakeover[]
        readonly principalProof: ProllyProof
        readonly lockboxes: readonly GroupLockbox[]
      }
    | { readonly ok: false; readonly reason: string }
  > {
    return this.#run(async () => {
      const deviceHex = bytesToHex(params.joinFact.author)
      const res = await this.#submitAuthorityFact(logId, params.joinFact, params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) return { ok: false as const, reason: res.code }
      const log = await this.#getLog(logId)
      const principalProof = await proveProllyLookup(this.cas, res.authorityRoot, canLookupKey(deviceHex, 'read', logId))
      return {
        ok: true as const,
        authorityHeight: res.authorityHeight,
        authorityRoot: res.authorityRoot,
        authorityStatement: res.authorityStatement,
        takeovers: log.takeovers,
        principalProof,
        lockboxes: await this.#lockboxesFor(log, deviceHex),
      }
    })
  }

  /**
   * 1-RTT Boot (§11.2):
   * - Unauthenticated brand-new device: returns genesis, latest public authority statement/root,
   *   and best public checkpoint in RTT #1 (ready to self-admit in RTT #2).
   * - Returning authenticated principal (with verifiable ML-DSA-65 proof): returns genesis,
   *   authority + readable domain statements, verifiable Prolly `principalProof`, best acceptable
   *   checkpoints, delta entries after checkpoint, and group lockboxes in RTT #1.
   */
  boot(request: BootRequest): Promise<BootResponse> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const authStmt = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      const authorityRoot = log.authorityRoot
      const authorityClaim = log.authorityClaim!
      const prefetch = this.#prefetch?.(request.logId)

      const groupEpochs: Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }> = {}
      for (const [gName, gState] of log.authority.groups.entries()) {
        groupEpochs[gName] = { currentEpoch: gState.currentEpoch, minWriteEpoch: gState.minWriteEpoch }
      }

      let authenticated = false
      let principalHex: string | null = null
      let principalProof: ProllyProof | null = null

      if (request.authProof !== undefined) {
        if (!verifyBootAuthProof(request.logId, request.authProof)) {
          throw new Error('BOOT_AUTH_PROOF_INVALID')
        }
        // A boot proof is single-use and fresh: a captured one cannot be replayed
        const nonceKey = `boot:${request.logId}:${bytesToHex(request.authProof.principal)}:${request.authProof.nonce}`
        const fresh = await this.#checkFresh(nonceKey, request.authProof.issuedAtMs)
        if (fresh !== null) throw new Error(`BOOT_AUTH_PROOF_${fresh}`)
        this.#useNonce(nonceKey, request.authProof.issuedAtMs)
        const candidateHex = bytesToHex(request.authProof.principal)
        if (authorityAllows(log.authorityEval, candidateHex, 'read', request.logId)) {
          authenticated = true
          principalHex = candidateHex
          principalProof = await proveProllyLookup(this.cas, authorityRoot, canLookupKey(candidateHex, 'read', request.logId))
        }
      }

      const domainStatements: Record<string, DomainSettlementStatement> = { authority: authStmt }
      const bestCheckpoints: Record<string, BootCheckpoint | null> = {}
      const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}
      const deltaAfter: Record<string, number> = {}
      const deltaStatements: Record<string, readonly DomainSettlementStatement[]> = {}

      for (const [dName, dom] of log.domains.entries()) {
        if (dName === AUTHORITY_DOMAIN) continue
        if (dom.spec.label !== 'public' && !authenticated) continue
        domainStatements[dName] = dom.tip!

        // The newest checkpoint the reader accepts: none for a reader that replays, and none on a log
        // whose every join needs approval (Paranoid: its readers compute the state themselves)
        const allCps = request.checkpoints === false || log.authority.approvalScope === 'every' ? [] : dom.ladder.list()
        let bestCp: LadderCheckpoint | null = null
        for (let i = allCps.length - 1; i >= 0; i--) {
          const cp = allCps[i]!
          const claims = extractClaimAssertions(cp.claim)
          if (claims.length === 0) continue
          if (request.trustedClaimers && !request.trustedClaimers.has(claims[0]!.signerHex)) continue
          bestCp = cp
          break
        }
        const cpStmt = bestCp === null ? null : bestCp.height === dom.tip?.height ? dom.tip : await this.#statementAt(log, dName, bestCp.height)
        if (bestCp !== null && cpStmt !== null) {
          const height = cpStmt.links.authorityHeight
          const authorityStatement = height === authStmt.height ? authStmt : await this.#statementAt(log, AUTHORITY_DOMAIN, height)
          bestCheckpoints[dName] = { ...bestCp, statement: cpStmt, ...(authorityStatement !== null ? { authorityStatement } : {}) }
        } else bestCheckpoints[dName] = bestCp

        const knownPos = request.knownPositions?.[dName] ?? 0
        const delta = await this.#statementEntriesAfter(log, dName, Math.max(knownPos, cpStmt?.to ?? 0), BOOT_DELTA_ENTRIES)
        deltaAfter[dName] = delta.after
        deltaEntries[dName] = delta.entries
        deltaStatements[dName] = await this.#pageStatements(log, dName, delta.after, delta.entries)
      }

      return {
        authenticated,
        principalHex,
        genesis: log.genesis,
        takeovers: log.takeovers,
        authorityStatement: authStmt,
        authorityRoot,
        authorityClaim,
        principalProof,
        domainStatements,
        bestCheckpoints,
        deltaEntries,
        deltaAfter,
        deltaStatements,
        nowMs: this.#now(),
        groupEpochs,
        lockboxes: authenticated && principalHex !== null ? await this.#lockboxesFor(log, principalHex) : [],
        ...(prefetch !== undefined && prefetch.length > 0 ? { prefetch: [...prefetch] } : {}),
      }
    })
  }

  async #lockboxesFor(log: HostLogState, principalHex: string): Promise<GroupLockbox[]> {
    return (await this.#scan(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))).map(e => decodeRecord<GroupLockbox>(e.value))
  }

  // --- Entries ---

  /**
   * Sequence a public fact or encrypted fact envelope into a domain.
   * Enforces:
   *  - minWriteEpoch ingress gating (`EPOCH_ROTATION_REQUIRED`),
   *  - Datalog tumbling ingress rate windows (`INGRESS_RATE_LIMITED`),
   *  - ML-DSA-65 signature / OuterNoticeHeader verification,
   *  - canonical Prolly delta commitment & signed DomainSettlementStatement,
   *  - Layer-1 & Layer-2 notice delivery (respecting Hardened Metadata & bad_notice revocations).
   */
  submitEntry(
    logId: string,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
  ): Promise<SubmitEntryResult> {
    return this.submitEntries(logId, { domain: params.domain, items: [params] }).then(r => r[0]!)
  }

  /** Sequence up to `SUBMIT_BATCH_ENTRIES` facts of one domain under one statement; a result per item. */
  submitEntries(
    logId: string,
    params: {
      readonly domain: string
      readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
    },
  ): Promise<readonly SubmitEntryResult[]> {
    if (params.items.length > SUBMIT_BATCH_ENTRIES) return Promise.reject(new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`))
    if (params.items.length === 0) return Promise.resolve([])
    // Submits that wait together share one statement (group commit): calls arriving while
    // another commit runs, or within the batch window of the last statement
    const key = `${logId}\0${params.domain}`
    return new Promise<readonly SubmitEntryResult[]>((resolve, reject) => {
      let q = this.#submitQueues.get(key)
      if (q === undefined) this.#submitQueues.set(key, (q = { waiters: [], scheduled: false }))
      q.waiters.push({ items: params.items, resolve, reject })
      if (!q.scheduled) this.#scheduleSubmits(key, logId, params.domain)
    })
  }

  #scheduleSubmits(key: string, logId: string, domain: string): void {
    const q = this.#submitQueues.get(key)!
    q.scheduled = true
    const wait = this.#batchWindowMs === 0 ? 0 : Math.max(0, (this.#lastBatchAt.get(key) ?? -Infinity) + this.#batchWindowMs - this.#now())
    const flush = () => { void this.#run(() => this.#flushSubmits(key, logId, domain)).catch(() => undefined) }
    if (wait > 0) setTimeout(flush, wait)
    else flush()
  }

  /** Settle the waiting submits of one log and domain under one statement, up to a batch's worth. */
  async #flushSubmits(key: string, logId: string, domain: string): Promise<void> {
    const q = this.#submitQueues.get(key)
    if (q === undefined) return
    const taken: SubmitWaiter[] = []
    let count = 0
    while (q.waiters.length > 0 && count + q.waiters[0]!.items.length <= SUBMIT_BATCH_ENTRIES) {
      const w = q.waiters.shift()!
      taken.push(w)
      count += w.items.length
    }
    if (q.waiters.length === 0) this.#submitQueues.delete(key)
    else {
      // The rest go in the next statement, at once
      q.scheduled = false
      this.#lastBatchAt.delete(key)
      this.#scheduleSubmits(key, logId, domain)
    }
    try {
      const results = await this.#submitEntries(logId, domain, taken.flatMap(w => w.items))
      if (this.#batchWindowMs > 0) this.#lastBatchAt.set(key, this.#now())
      let at = 0
      for (const w of taken) {
        w.resolve(results.slice(at, at + w.items.length))
        at += w.items.length
      }
    } catch (err) {
      for (const w of taken) w.reject(err)
      throw err
    }
  }

  /**
   * Sequence a batch of one domain's facts under one statement: each item is checked on its own
   * (an item refused leaves the others), and the accepted ones share one delta tree and one
   * signed statement, so a client pushing its outbox costs the service one signature, not one per fact.
   */
  async #submitEntries(
    logId: string,
    domain: string,
    items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[],
  ): Promise<SubmitEntryResult[]> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (!log || log.deleted) return items.map(() => ({ ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }))
    const dom = log.domains.get(domain)
    if (!dom || domain === AUTHORITY_DOMAIN) return items.map(() => ({ ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${domain} not found` }))
    this.#assertSequencer(log)
    if (items.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    const batch = new Map<string, PendingEntry>()
    const admitted: (SubmitEntryResult | PendingEntry)[] = []
    for (const item of items) admitted.push(await this.#admitEntry(log, logId, dom, { domain, ...item }, batch))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
    const { entries, statement } = await this.#commitEntries(log, logId, dom, domain, pending)
    return admitted.map(a => ('pendingIndex' in a ? { ok: true as const, entry: entries[a.pendingIndex]!, statement } : a))
  }

  /**
   * A fact's guest standing (`guestStanding`) under the latest authority: every command part's
   * topic open to guests, and nothing else in it (no upgrade, no authority assertion but its credential).
   */
  async #guestOf(log: HostLogState, domain: string, fact: SignedFact): Promise<{ readonly account: string | null } | undefined> {
    if (log.authority.guestWrites === null) return undefined
    const genesis = authorityGenesisOf(log.genesis, log.chain)
    let standing: { readonly account: string | null } | undefined
    const claimIntentIds: (string | null)[] = []
    for (const part of fact.parts) {
      if (part.kind === 'assertion') {
        const isExecutionClaim = part.relation === 'claim' && Array.isArray(part.tuple) && part.tuple[0] === 'execution'
        if (isExecutionClaim) {
          claimIntentIds.push(typeof part.tuple[5] === 'string' && /^[0-9a-f]{64}$/u.test(part.tuple[5]) ? part.tuple[5] : null)
        }
        if (part.relation !== 'credential' && part.relation !== 'guest_name' && !isExecutionClaim) return undefined
        continue
      }
      if (part.kind !== 'command') return undefined
      standing = guestStanding(genesis, log.authority, fact, part.topic, this.#tick(log))
      if (standing === undefined) return undefined
    }
    if (claimIntentIds.length > 0 && !canDecideDerivation(genesis, log.authority, bytesToHex(fact.author), { fact, timeMs: this.#tick(log) })) {
      return undefined
    }
    if (standing === undefined && claimIntentIds.length > 0 && claimIntentIds.every((id): id is string => id !== null)) {
      // Deferred execution-claim-only fact from a guest writer (`attest: 'deferred'`):
      // ONLY accepted when EVERY claim names a settled command fact authored by THIS SAME guest!
      const senderHex = bytesToHex(fact.author)
      for (const intentId of claimIntentIds) {
        const prior = await this.#entryByFactId(log, domain, intentId)
        if (prior?.publicFact === undefined || bytesToHex(prior.publicFact.author) !== senderHex) return undefined
      }
      const c = credentialOf(fact)
      standing = guestContentStanding(genesis, log.authority, senderHex, c, this.#tick(log))
    }
    return standing
  }

  /**
   * Count a guest's write against the log's guest limits (`guest_writes.limits`): its size, and how
   * many facts its key, its account and all guests together sent in this window. Kept in memory: a
   * restarted service starts the window over.
   */
  #countGuestWrite(log: HostLogState, fact: SignedFact, keyHex: string, guest: { readonly account: string | null }, nowMs: number): SubmitEntryResult | null {
    const limits = guestLimitsOf(log.authority.guestWrites!)
    if (encodeSignedFact(fact).byteLength > limits.maxFactBytes) {
      return { ok: false, code: 'UNAUTHORIZED', reason: `GUEST_FACT_TOO_LARGE: a guest's fact is at most ${limits.maxFactBytes} bytes` }
    }
    return this.#countGuestRequest(log, keyHex, guest, nowMs)
  }

  /**
   * Count one guest request (a fact, or a `putContent` batch) in this window against the log's
   * guest limits: its key's, its account's and all guests' together.
   */
  #countGuestRequest(log: HostLogState, keyHex: string, guest: { readonly account: string | null }, nowMs: number): SubmitEntryResult | null {
    const limits = guestLimitsOf(log.authority.guestWrites!)
    const bucket = Math.floor(nowMs / limits.windowMs)
    let w = this.#guestWindows.get(log.genesis.logId)
    if (w === undefined || w.bucket !== bucket || w.windowMs !== limits.windowMs) {
      w = { bucket, windowMs: limits.windowMs, counts: new Map() }
      this.#guestWindows.set(log.genesis.logId, w)
    }
    const counted: [string, number][] = [['log', limits.perLog], [`key:${keyHex}`, limits.perKey]]
    if (guest.account !== null) counted.push([`account:${guest.account}`, limits.perAccount])
    for (const [who, max] of counted) {
      if ((w.counts.get(who) ?? 0) >= max) {
        return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: who === 'log' ? 'guests' : who, bucket: BigInt(bucket), expiredTuples: 0 }
      }
    }
    for (const [who] of counted) w.counts.set(who, (w.counts.get(who) ?? 0) + 1)
    return null
  }

  /** Check one fact for a batch: a refusal, an entry already sequenced, or one to sequence now. */
  async #admitEntry(
    log: HostLogState,
    logId: string,
    dom: HostDomainRuntime,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
    batch: Map<string, PendingEntry>,
  ): Promise<SubmitEntryResult | PendingEntry> {

    let factId: string
    let authorTime: number
    let senderHex: string
    let label: FactLabel
    let outerNoticeHeader: OuterNoticeHeader | undefined
    let hiddenPseudonym: string | null = null

    if (params.publicFact !== undefined) {
      if (!targetMatchesLog(params.publicFact.target, log.genesis)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: 'SignedFact target does not match this log' }
      }
      if (!verifySignedFact(params.publicFact)) {
        return { ok: false, code: 'INVALID_SIGNATURE', reason: 'SignedFact ML-DSA-65 verification failed' }
      }
      label = params.publicFact.label
      factId = computeFactId(params.publicFact)
      authorTime = params.publicFact.authorTime ?? 0
      senderHex = bytesToHex(params.publicFact.author)
      outerNoticeHeader = params.publicFact.outerNoticeHeader
    } else if (params.encryptedEnvelope !== undefined) {
      const env = params.encryptedEnvelope
      if (!targetMatchesLog(env.target, log.genesis)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: 'EncryptedFactEnvelope target does not match this log' }
      }
      label = env.label
      const epochs = log.authority.groups.get(env.label)
      if (epochs === undefined || !epochs.commitments.has(env.epoch)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: `Group ${env.label} has no epoch ${env.epoch} on the log` }
      }
      const minWriteEpoch = epochs.minWriteEpoch
      // Min-write-epoch ingress gating: reject writes encrypted under exposed pre-rotation epochs!
      if (env.epoch < minWriteEpoch) {
        return {
          ok: false,
          code: 'EPOCH_ROTATION_REQUIRED',
          group: env.label,
          minWriteEpoch,
          receivedEpoch: env.epoch,
        }
      }
      // The sender is whoever signed the outer payload: a named author, or one of the epoch's listed
      // pseudonyms (a member who chose to hide). Claimed authors are never trusted.
      const listed = epochs.pseudonyms.get(env.epoch)
      const outer = verifyEnvelopeOuter(env, key => listed?.has(pseudonymHash(key)) === true)
      if (!outer.ok) {
        return { ok: false, code: 'INVALID_SIGNATURE', reason: outer.reason }
      }
      if (outer.author === null) hiddenPseudonym = pseudonymHash(env.mailboxKey!)
      if (env.content !== undefined) {
        try { validateDeclaredContent(env.content) } catch {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'ENVELOPE_CONTENT_INVALID: content ids are 1 to MAX_FACT_CONTENT ascending 64-hex digests' }
        }
      }
      if (env.outerNoticeHeader !== undefined) {
        if (!verifyOuterNoticeHeader(env.outerNoticeHeader)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader signature invalid' }
        }
        if (outer.author === null || !equalBytes(env.outerNoticeHeader.signer, outer.author)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader is not signed by the envelope author' }
        }
        if (env.outerNoticeHeader.epoch !== env.epoch) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader epoch does not match envelope epoch' }
        }
        if (env.outerNoticeHeader.group !== env.label) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader group does not match envelope label' }
        }
        outerNoticeHeader = env.outerNoticeHeader
        factId = env.outerNoticeHeader.factHash
      } else {
        factId = bytesToHex(sha256Sync(encodeKernelCbor(env)))
      }
      authorTime = env.authorTime ?? 0
      senderHex = outer.author !== null ? bytesToHex(outer.author) : 'anonymous'
    } else {
      return { ok: false, code: 'INVALID_SIGNATURE', reason: 'Must provide publicFact or encryptedEnvelope' }
    }
    if (label !== dom.spec.label) {
      return { ok: false, code: 'UNAUTHORIZED', reason: `Domain ${params.domain} holds label ${dom.spec.label}, not ${label}` }
    }

    // A withdrawn fact is never sequenced again
    if (log.authority.withdrawn.size > 0 && log.authority.withdrawn.has(factId)) {
      return { ok: false, code: 'UNAUTHORIZED', reason: 'FACT_WITHDRAWN: a moderator withdrew this fact' }
    }

    // Named senders need write; a hidden sender proved key-holding with the epoch mailbox tag. A
    // sender without write may write as a guest (`guest_writes`): replicas decide that from the fact
    // itself, the service checks first and counts guests against the log's guest limits.
    let guest: { readonly account: string | null } | undefined
    if (senderHex !== 'anonymous') {
      if (this.#isSuspended(log, senderHex)) return { ok: false, code: 'PRINCIPAL_SUSPENDED', reason: `Principal ${senderHex.slice(0, 12)} is suspended on this service` }
      if (!authorityAllows(log.authorityEval, senderHex, 'write', logId)) {
        guest = params.publicFact !== undefined ? await this.#guestOf(log, params.domain, params.publicFact) : undefined
        if (guest === undefined) return { ok: false, code: 'UNAUTHORIZED', reason: `Principal ${senderHex.slice(0, 12)} lacks write capability` }
      }
    }

    // Deduplicate idempotent retries BEFORE charging the ingress rate limit!
    const inBatch = batch.get(factId)
    if (inBatch !== undefined) return inBatch
    const existing = await this.#entryByFactId(log, params.domain, factId)
    if (existing !== null) {
      return { ok: true, entry: existing, statement: (await this.#statementAt(log, params.domain, existing.statementHeight))! }
    }

    // A fold may read the content a fact declares, and every reader fetches it from here: so a fact
    // declaring content the log does not hold in full is refused, never settled (`declaredContent`;
    // a sealed fact's declarations ride in clear on its envelope)
    {
      const declared = params.publicFact !== undefined ? declaredContent(params.publicFact) : (params.encryptedEnvelope?.content ?? [])
      const absent = await this.#absentContent(logId, declared)
      if (absent !== null) {
        return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the fact declares content ${absent} the log does not hold; put it first (putContent)` }
      }
    }

    const nowMs = this.#tick(log)

    if (guest !== undefined) {
      const refused = this.#countGuestWrite(log, params.publicFact!, senderHex, guest, nowMs)
      if (refused !== null) return refused
    }

    // Datalog tumbling ingress rate window (`FUEL_AND_NOTIFICATIONS_RULES`, §5.1). A hidden sender is
    // rated as its epoch pseudonym, under the same per-member limit, without the service learning who it is.
    if (log.genesis.ingressRateLimit !== undefined) {
      const windowMs = log.genesis.ingressRateLimit.windowMs ?? DEFAULT_INGRESS_WINDOW_MS
      const bucket = Math.floor(nowMs / windowMs)
      // Only the current window counts; earlier events are dropped, so the record stays bounded
      log.ingressEvents = log.ingressEvents.filter(e => Math.floor(e.time / windowMs) === bucket)
      const rated = hiddenPseudonym !== null ? `pseudonym:${hiddenPseudonym}` : senderHex
      const rateEval = this.#evaluateNotificationsAndRateDatalog(log, label, nowMs, rated, hiddenPseudonym !== null)
      if (!rateEval.contains('rate_allowed', [vString(rated), vInt(BigInt(bucket))])) {
        this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
        return {
          ok: false,
          code: 'INGRESS_RATE_LIMITED',
          principalHex: rated,
          bucket: BigInt(bucket),
          expiredTuples: rateEval.gcStats.expiredTuples,
        }
      }
      log.ingressEvents.push({ principal: rated, eventId: factId, time: nowMs })
      this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
    }

    const pendingEntry: PendingEntry = {
      pendingIndex: batch.size,
      factId,
      label,
      authorTime,
      senderHex,
      outerNoticeHeader,
      ...(params.publicFact !== undefined ? { publicFact: params.publicFact } : {}),
      ...(params.encryptedEnvelope !== undefined ? { encryptedEnvelope: params.encryptedEnvelope } : {}),
    }
    batch.set(factId, pendingEntry)
    return pendingEntry
  }

  async #commitEntries(
    log: HostLogState,
    logId: string,
    dom: HostDomainRuntime,
    domain: string,
    pending: readonly PendingEntry[],
  ): Promise<{ readonly entries: readonly StoredLogEntry[]; readonly statement: DomainSettlementStatement }> {
    const nowMs = this.#tick(log)
    const first = dom.nextPosition
    dom.nextPosition += pending.length
    const prevStmt = dom.tip!
    const nextHeight = prevStmt.height + 1
    const entries: StoredLogEntry[] = pending.map((p, i) => ({
      position: first + i,
      domain,
      label: p.label,
      factId: p.factId,
      authorTime: p.authorTime,
      statementHeight: nextHeight,
      ...(p.publicFact !== undefined ? { publicFact: p.publicFact } : {}),
      ...(p.encryptedEnvelope !== undefined ? { encryptedEnvelope: p.encryptedEnvelope } : {}),
    }))
    const deltaRoot = await buildProllyTree(this.cas, entries.map(deltaEntryOf), { keyMode: 'hash-keyed', domain: `delta:${domain}` })
    await this.#retain(logId, [deltaRoot])
    let authStmt = log.domains.get(AUTHORITY_DOMAIN)!.tip!
    if (nowMs - authStmt.time > dom.tracker.contract.maxLinkLagMs) {
      authStmt = (await this.#commitAuthorityHeight(log, nowMs, [])).statement
    }
    const links: CommittedDependencyLinks = {
      authorityHeight: authStmt.height,
      authorityStatementHash: computeStatementHash(authStmt),
      ...(log.authority.imports.size > 0 ? { foreignImports: foreignImportLinks(log) } : {}),
    }

    const watermarkLag = dom.spec.watermarkLagMs ?? 0
    const stmt = this.#sign({
      v: 1,
      log: logId,
      domain,
      contract: dom.tracker.contract.contractId,
      epoch: dom.tracker.contract.epoch,
      height: nextHeight,
      predecessor: computeStatementHash(prevStmt),
      from: first,
      to: first + entries.length - 1,
      throughMs: Math.max(0, nowMs - watermarkLag),
      delta: deltaRoot,
      time: nowMs,
      links,
      recoveryFence: dom.tracker.recoveryFence,
    })
    for (const entry of entries) await this.#appendEntry(logId, entry)
    this.#appendStatement(log, domain, stmt, { linkedAuthorityTimeMs: authStmt.time })

    // Deliver Layer-1 position wakeups & Layer-2 opaque tag notices (§9.2)
    for (const [i, entry] of entries.entries()) {
      await this.#dispatchNoticesForEntry(log, entry, pending[i]!.outerNoticeHeader, pending[i]!.senderHex, nowMs)
    }
    return { entries, statement: stmt }
  }

  getLatestCheckpoint(logId: string, domain: string): Promise<LadderCheckpoint | null> {
    return this.#run(async () => {
      const dom = (await this.#getLog(logId)).domains.get(domain)
      if (!dom) return null
      const list = dom.ladder.list()
      return list.length > 0 ? list[list.length - 1]! : null
    })
  }

  /**
   * Add a checkpoint claim to the domain's ladder. The claim must be signed by a writer and name
   * this domain's statement at `height`. Readers still choose whose claims they accept
   * (`trustedClaimers`).
   */
  publishCheckpoint(
    logId: string,
    params: {
      readonly domain: string
      readonly height: number
      readonly stateRoot: string
      /** The single-signed `SignedFact` claim by an owner or admin of the log (`signCheckpointClaim`). */
      readonly claim: SignedFact
      /** The bundle's parts as content on the log (`putContent` first): readers fetch the state from them. */
      readonly bundle?: { readonly roots: readonly string[]; readonly refs: readonly unknown[] }
    },
  ): Promise<LadderCheckpoint> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      this.#assertSequencer(log)
      const dom = log.domains.get(params.domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${params.domain}`)
      const stmt = await this.#statementAt(log, params.domain, params.height)
      if (!stmt) throw new Error(`UNKNOWN_HEIGHT:${params.height}`)

      const drv = checkpointDerivation(logId, params.domain, stmt)
      const claim = params.claim
      const parsedClaims = extractClaimAssertions(claim)
      if (parsedClaims.length === 0) throw new Error('CHECKPOINT_CLAIM_SIGNATURE_INVALID')
      const expectedDrvHash = computeDerivationHash(drv)
      const matched = parsedClaims.find(
        c => c.derivationHash === expectedDrvHash && c.outputRoot === params.stateRoot && c.height === params.height,
      )
      if (!matched) {
        throw new Error('CHECKPOINT_CLAIM_MISMATCH')
      }
      const signerHex = matched.signerHex
      // A checkpoint stands in for the history before it: only the log's owners and admins claim one
      // (a reader checks the role again in the registers the checkpoint carries)
      const role = effectiveRole(log.authority.toRecord(), authorityGenesisOf(log.genesis, log.chain), signerHex)
      if (role !== 'owner' && role !== 'admin') throw new Error('CHECKPOINT_CLAIM_UNAUTHORIZED')
      const bundle = params.bundle
      if (bundle !== undefined) {
        const roots: unknown = bundle.roots
        const refs: unknown = bundle.refs
        if (!Array.isArray(roots) || !Array.isArray(refs) || roots.length === 0 || roots.length > 256 || refs.length !== roots.length
          || roots.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) || JSON.stringify(refs).length > 256 * 1024) {
          throw new Error('CHECKPOINT_BUNDLE_INVALID')
        }
        for (const r of roots as string[]) {
          if ((await this.#get<number>(LogStoreKeys.content(logId, r))) === null) throw new Error('CHECKPOINT_BUNDLE_UNKNOWN: put the bundle as content first')
        }
      }
      const cp: LadderCheckpoint = { height: params.height, stateRoot: params.stateRoot, claim, ...(bundle !== undefined ? { bundle: { roots: [...bundle.roots], refs: [...bundle.refs] } } : {}) }
      const before = dom.ladder.list()
      dom.ladder.add(cp)
      await this.#retain(logId, [params.stateRoot, ...(bundle?.roots ?? [])])
      // Checkpoints the ladder thinned out: their content goes, unless a kept one names it too
      const kept = dom.ladder.list()
      const keptRoots = new Set(kept.flatMap(k => [k.stateRoot, ...(k.bundle?.roots ?? [])]))
      for (const gone of before) {
        if (kept.some(k => k.height === gone.height && k.stateRoot === gone.stateRoot)) continue
        for (const r of [gone.stateRoot, ...(gone.bundle?.roots ?? [])]) {
          if (keptRoots.has(r)) continue
          this.#del(LogStoreKeys.logRoot(logId, r))
          this.#del(LogStoreKeys.rootHolder(r, logId))
          this.#del(LogStoreKeys.content(logId, r))
          this.#del(LogStoreKeys.contentComplete(logId, r))
        }
      }
      await this.#pruneHistory(log, params.domain)
      this.#saveDomain(log, params.domain)
      return cp
    })
  }

  /** A domain's settlement statement at `height`, read by key (a checkpoint claim signs over it). */
  getStatement(
    logId: string,
    domain: string,
    height: number,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<DomainSettlementStatement | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      return this.#statementAt(log, domain, height)
    })
  }

  /** Sequenced catch-up: O(new facts) cursor pagination with settlement statements & delta roots (§11.1). */
  pullAfter(
    logId: string,
    domain: string,
    afterPosition: number,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
      readonly limit?: number
    },
  ): Promise<{
    readonly entries: readonly StoredLogEntry[]
    readonly nextPosition: number
    /** Entries remain past `nextPosition`: pull again from there. */
    readonly more: boolean
    /** The log's takeovers, so a reader checks statements of every sequencer it has had. */
    readonly takeovers: readonly SequencerTakeover[]
    readonly statements: readonly DomainSettlementStatement[]
    readonly deltaRoots: readonly string[]
    readonly authorityStatement: DomainSettlementStatement
    readonly authorityRoot: string
    /**
     * The height of the domain's latest statement: a reader fetches statements past its tip that
     * settle no entry (an exported view, an authority link height) by height (`getStatement`).
     */
    readonly tipHeight: number
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)

      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }

      const limit = Math.max(1, Math.min(PULL_PAGE_ENTRIES, Math.floor(options?.limit ?? PULL_PAGE_ENTRIES)))
      const { after, entries } = await this.#statementEntriesAfter(log, domain, afterPosition, limit)
      const nextPosition = entries.length > 0 ? Math.max(afterPosition, entries[entries.length - 1]!.position) : afterPosition
      // With the statements between, so a reader checks the chain from the one it verified last
      const statements = await this.#pageStatements(log, domain, after, entries)
      return {
        entries,
        nextPosition,
        more: nextPosition < dom.nextPosition - 1,
        takeovers: log.takeovers,
        statements,
        deltaRoots: statements.map(s => s.delta),
        authorityStatement: log.domains.get(AUTHORITY_DOMAIN)!.tip!,
        authorityRoot: log.authorityRoot,
        tipHeight: dom.tip!.height,
      }
    })
  }

  /**
   * Content-Intrinsic Negentropy reconciliation (§11.1):
   * Keyed STRICTLY by `(authorTime, factId)` (or `(0, factId)` when hidden under Hardened Metadata) —
   * NEVER by sequencer-assigned positions!
   */
  reconcileUnsequenced(
    logId: string,
    domain: string,
    incoming: NegentropyMessage,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<{
    readonly nextMessage: NegentropyMessage | null
    readonly haveIds: readonly string[]
    readonly needIds: readonly string[]
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      return this.#negentropy(logId, domain).reconcile(incoming)
    })
  }

  getEntriesByFactIds(
    logId: string,
    domain: string,
    factIds: readonly string[],
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<readonly StoredLogEntry[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      const out: StoredLogEntry[] = []
      for (const id of factIds) {
        const e = await this.#entryByFactId(log, domain, id)
        if (e !== null) out.push(e)
      }
      return out
    })
  }

  // --- Notifications & Subscriptions (§9) ---

  /**
   * Subscribe the request's signer to notices of one group. A reader of the log may subscribe to
   * its groups; anyone may follow a published export (`export:<view>`), which is public.
   */
  registerSubscription(
    request: SignedHostRequest<{
      readonly group: string
      readonly opaqueTags: readonly string[]
      readonly layer1Wakeups?: boolean
    }>,
  ): Promise<NoticeSubscription> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const isExport = request.body.group.startsWith('export:')
      if (isExport) {
        const viewName = request.body.group.slice('export:'.length)
        if (viewName.length === 0 || viewName.length > 128 || !/^[a-zA-Z0-9._:-]+$/u.test(viewName)) {
          throw new Error('SUBSCRIPTION_EXPORT_INVALID')
        }
      }
      const checked = await this.#checkRequest(log, request, 'subscribe', isExport ? null : 'read')
      if (!checked.ok) throw new Error(checked.reason)
      let existingForSubscriber = 0
      for (const s of log.subscriptions.values()) {
        if (s.subscriberHex === checked.signerHex) existingForSubscriber += 1
      }
      if (existingForSubscriber >= 64) {
        throw new Error('SUBSCRIPTION_LIMIT_EXCEEDED')
      }
      const hardened = log.genesis.trustAxes.metadata === 'hardened'
      const sub: NoticeSubscription = {
        // From the single-use request, so it stays unique when the log moves to another service
        subscriptionId: `sub-${bytesToHex(sha256Sync(utf8(`${checked.signerHex}:${request.nonce}`))).slice(0, 32)}`,
        logId: request.logId,
        subscriberHex: checked.signerHex,
        group: request.body.group,
        opaqueTags: hardened || isExport ? [] : [...new Set(request.body.opaqueTags)].sort(),
        layer1Wakeups: request.body.layer1Wakeups ?? true,
      }
      log.subscriptions.set(sub.subscriptionId, sub)
      this.#put(LogStoreKeys.subscription(request.logId, sub.subscriptionId), sub)
      return sub
    })
  }

  /** Replace a subscription's tags; only its subscriber may. */
  updateSubscriptionTags(
    request: SignedHostRequest<{ readonly subscriptionId: string; readonly opaqueTags: readonly string[] }>,
  ): Promise<void> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const checked = await this.#checkRequest(log, request, 'update_subscription', null)
      if (!checked.ok) throw new Error(checked.reason)
      const { subscriptionId, opaqueTags } = request.body
      const existing = log.subscriptions.get(subscriptionId)
      if (!existing) throw new Error(`SUBSCRIPTION_NOT_FOUND:${subscriptionId}`)
      if (existing.subscriberHex !== checked.signerHex) throw new Error('SUBSCRIPTION_NOT_YOURS')
      const hardened = log.genesis.trustAxes.metadata === 'hardened'
      const updated = { ...existing, opaqueTags: hardened ? [] : [...new Set(opaqueTags)].sort() }
      log.subscriptions.set(subscriptionId, updated)
      this.#put(LogStoreKeys.subscription(request.logId, subscriptionId), updated)
    })
  }

  async #enqueueNotice(subscriberHex: string, notice: DeliveredNotice): Promise<void> {
    this.#put(LogStoreKeys.notice(subscriberHex, notice.logId, await this.#nextSeq()), notice)
  }

  async #dispatchNoticesForEntry(
    log: HostLogState,
    entry: StoredLogEntry,
    outerNoticeHeader: OuterNoticeHeader | undefined,
    senderHex: string,
    nowMs: number,
  ): Promise<void> {
    const hardened = log.genesis.trustAxes.metadata === 'hardened'
    const notifyAllowed =
      !hardened &&
      outerNoticeHeader !== undefined &&
      this.#canNotifyAt(log, entry.label, senderHex, nowMs)

    const headerTagSet = notifyAllowed && outerNoticeHeader !== undefined ? new Set(outerNoticeHeader.tags) : null

    for (const sub of log.subscriptions.values()) {
      if (sub.group !== entry.label) continue
      if (sub.subscriberHex === senderHex) continue

      let deliveredLayer2 = false
      if (headerTagSet !== null && outerNoticeHeader !== undefined && sub.opaqueTags.length > 0) {
        const matched = sub.opaqueTags.filter(t => headerTagSet.has(t))
        if (matched.length > 0) {
          await this.#enqueueNotice(sub.subscriberHex, {
            layer: 2,
            kind: 'opaque_tag',
            logId: log.genesis.logId,
            group: entry.label,
            epoch: outerNoticeHeader.epoch,
            factHash: outerNoticeHeader.factHash,
            viewHash: outerNoticeHeader.viewHash,
            senderHex: bytesToHex(outerNoticeHeader.signer),
            matchedTags: matched,
            position: entry.position,
          })
          deliveredLayer2 = true
        }
      }

      if (sub.layer1Wakeups && (!deliveredLayer2 || hardened)) {
        await this.#enqueueNotice(sub.subscriberHex, {
          layer: 1,
          kind: 'position',
          logId: log.genesis.logId,
          group: entry.label,
          position: entry.position,
        })
      }
    }
  }

  /**
   * Hand the request's signer the notices queued for it from one log, each with its `id`. With
   * `consume: false` they stay queued until the signer acknowledges them (`ackNotices`), so a
   * reader that fails part-way loses none; by default they are dropped as they are read.
   */
  deliverNotices(request: SignedHostRequest<{ readonly consume?: boolean }>): Promise<readonly DeliveredNotice[]> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      // An acknowledgement is not a read: it never drains the queue
      if (typeof request.body !== 'object' || request.body === null || 'ids' in request.body) throw new Error('REQUEST_MISMATCH')
      const checked = await this.#checkRequest(log, request, 'deliver_notices', null)
      if (!checked.ok) throw new Error(checked.reason)
      const prefix = LogStoreKeys.notices(checked.signerHex, request.logId)
      const queued = await this.#scan(prefix)
      if (request.body.consume !== false) for (const e of queued) this.#del(e.key)
      return queued.map(e => ({ ...decodeRecord<DeliveredNotice>(e.value), id: e.key.slice(prefix.length) }))
    })
  }

  /** Drop the signer's queued notices of one log with these ids (from `deliverNotices`); returns how many it dropped. */
  ackNotices(request: SignedHostRequest<{ readonly ids: readonly string[] }>): Promise<number> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const ids = (request.body as { ids?: unknown } | null)?.ids
      if (!Array.isArray(ids) || ids.length > 4096 || ids.some(id => typeof id !== 'string' || !/^\d{15}$/u.test(id))) throw new Error('NOTICE_ACK_MALFORMED')
      const checked = await this.#checkRequest(log, request, 'deliver_notices', null)
      if (!checked.ok) throw new Error(checked.reason)
      const keys = (ids as string[]).map(id => `${LogStoreKeys.notices(checked.signerHex, request.logId)}${id}`)
      let dropped = 0
      for (const [i, held] of (await this.#getMany<unknown>(keys)).entries()) {
        if (held === null) continue
        this.#del(keys[i]!)
        dropped += 1
      }
      return dropped
    })
  }

  canNotify(logId: string, group: string, senderHex: string): Promise<boolean> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      return this.#canNotifyAt(log, group, senderHex, Math.max(log.clockMs, this.#now()))
    })
  }

  #canNotifyAt(log: HostLogState, group: string, senderHex: string, nowMs: number): boolean {
    const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, nowMs, senderHex)
    return authorityAllows(evalRes, senderHex, 'notify', group)
  }

  /** How many members confirmed a bad notice from `senderHex` in `group`, and whether its notices are revoked. */
  badNoticeStatus(logId: string, group: string, senderHex: string): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, log.clockMs, senderHex)
      const confirmed = evalRes
        .query('confirmed_bad_notice')
        .filter(t => t[0]?.kind === 'string' && t[0].value === group && t[1]?.kind === 'string' && t[1].value === senderHex)
      return { confirmedCount: confirmed.length, notifyRevoked: evalRes.contains('notify_revoked', [vString(group), vString(senderHex)]) }
    })
  }

  // --- Cross-Log Exported Lookup Views & Push Delivery (§8.2) ---

  /**
   * Publish an exported lookup view of a domain (signed `publish_export` request by a principal
   * holding `bind`; the source log's index principals in the default trust of §8.2).
   */
  publishExportedView(
    logId: string,
    request: SignedHostRequest<{
      readonly domain: string
      readonly viewName: string
      /** The whole view; or `changes` to the view's latest cut (O(changed) for the service). */
      readonly entries?: readonly (readonly [string, Uint8Array])[]
      readonly changes?: { readonly set: readonly (readonly [string, Uint8Array])[]; readonly removed: readonly string[] }
      readonly keyMode?: ProllyKeyMode
    }>,
  ): Promise<PublishedExportView> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      this.#assertSequencer(log)
      const checked = await this.#checkRequest(log, request, 'publish_export', 'bind')
      if (!checked.ok) throw new Error(checked.reason)
      const { domain, viewName } = request.body
      const dom = log.domains.get(domain)
      if (!dom || domain === AUTHORITY_DOMAIN) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      const nowMs = this.#tick(log)
      const keyMode: ProllyKeyMode = request.body.keyMode ?? 'hash-keyed'

      const { entries, changes } = request.body
      if ((entries === undefined) === (changes === undefined)) throw new Error('EXPORT_VIEW_BODY: publish entries or changes')
      let viewRoot: string
      if (entries !== undefined) {
        const prollyEntries = [...new Map(entries).entries()].map(([k, v]) => ({ key: utf8(k), value: v }))
        viewRoot = await buildProllyTree(this.cas, prollyEntries, { keyMode, domain: `export:${viewName}` })
      } else {
        const latest = await this.#get<number>(LogStoreKeys.latestView(logId, viewName))
        const base = latest === null ? null : await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, latest))
        if (!base || base.domain !== domain || base.keyMode !== keyMode) throw new Error(`EXPORT_VIEW_NO_BASE:${viewName} has no ${keyMode} cut in ${domain} to change`)
        viewRoot = await mutateProllyTree(this.cas, base.viewRoot, [
          ...changes!.removed.map(k => ({ type: 'delete' as const, key: utf8(k) })),
          ...changes!.set.map(([k, v]) => ({ type: 'set' as const, key: utf8(k), value: v })),
        ])
      }
      await this.#retain(logId, [viewRoot])

      // Advance the domain statement to anchor this settled exported cut
      const prevStmt = dom.tip!
      const nextHeight = prevStmt.height + 1
      let authStmt = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      if (nowMs - authStmt.time > dom.tracker.contract.maxLinkLagMs) {
        authStmt = (await this.#commitAuthorityHeight(log, nowMs, [])).statement
      }
      const stmt = this.#sign({
        v: 1,
        log: logId,
        domain,
        contract: dom.tracker.contract.contractId,
        epoch: dom.tracker.contract.epoch,
        height: nextHeight,
        predecessor: computeStatementHash(prevStmt),
        from: prevStmt.to,
        to: prevStmt.to,
        throughMs: nowMs,
        delta: viewRoot,
        time: nowMs,
        links: {
          authorityHeight: authStmt.height,
          authorityStatementHash: computeStatementHash(authStmt),
          localViews: { [viewName]: { height: nextHeight, viewRoot } },
        },
        recoveryFence: dom.tracker.recoveryFence,
      })
      this.#appendStatement(log, domain, stmt, { linkedAuthorityTimeMs: authStmt.time })

      const statementHash = computeStatementHash(stmt)
      const drv: DerivationRecord = {
        v: 1,
        format: 'chronolog-drv/v1',
        kind: 'view',
        fnHash: bytesToHex(sha256Sync(utf8(`chronolog/export-view/v3:${viewName}`))),
        inputs: { logId, domain, statementHash },
        params: { viewName, height: nextHeight },
        limits: { maxFuel: 5_000_000 },
      }
      const claim = signClaimFact({
        target: { kind: 'log', logId },
        label: 'public',
        authorPublicKey: this.identity.publicKey,
        signingSeed: this.identity.signingSeed,
        claim: {
          kind: 'state',
          derivationHash: computeDerivationHash(drv),
          outputRoot: viewRoot,
          height: nextHeight,
        },
      })
      const published: PublishedExportView = {
        logId,
        domain,
        viewName,
        height: nextHeight,
        statementHash,
        viewRoot,
        keyMode,
        claim,
        statement: stmt,
      }
      this.#put(LogStoreKeys.view(logId, viewName, nextHeight), published)
      this.#put(LogStoreKeys.latestView(logId, viewName), nextHeight)

      // Push-deliver notice to all target subscribers listening on `export:<viewName>`
      const exportGroup = `export:${viewName}`
      for (const sub of log.subscriptions.values()) {
        if (sub.group === exportGroup) {
          await this.#enqueueNotice(sub.subscriberHex, { layer: 1, kind: 'position', logId, group: exportGroup, position: nextHeight })
        }
      }
      return published
    })
  }

  proveExportedViewLookup(
    logId: string,
    viewName: string,
    key: Uint8Array,
    atHeight?: number,
  ): Promise<ExportedViewLookupBundle> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, atHeight)
      const proof = await proveProllyLookup(this.cas, view.viewRoot, key)
      return {
        logId,
        domain: view.domain,
        viewName,
        height: view.height,
        statementHash: view.statementHash,
        viewRoot: view.viewRoot,
        claim: view.claim,
        proof,
        statement: view.statement,
        takeovers: log.takeovers,
      }
    })
  }

  /**
   * A page of an `order-keyed` exported view at a cut (the latest by default, or `atHeight`), with
   * the statement settling it: its entries in key order after `after`, or with `since` only those
   * that changed since the cut at that height (O(changed) to find). What a target needs to import a
   * delegation view, and to follow it. Public, as lookups of the view are.
   */
  readExportedView(
    logId: string,
    viewName: string,
    options: { readonly atHeight?: number; readonly since?: number; readonly after?: Uint8Array; readonly limit?: number } = {},
  ): Promise<ExportedViewPage> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, options.atHeight)
      if (view.keyMode !== 'order-keyed') throw new Error(`EXPORT_VIEW_NOT_ENUMERABLE:${viewName} is hash-keyed`)
      const limit = Math.max(1, Math.min(options.limit ?? MAX_EXPORTED_VIEW_READ, MAX_EXPORTED_VIEW_READ))
      const after = options.after
      let found: { readonly key: Uint8Array; readonly value: Uint8Array | null }[]
      if (options.since === undefined) {
        const range = await rangeProllyEntries(this.cas, view.viewRoot, { ...(after !== undefined ? { start: after, startInclusive: false } : {}), limit })
        found = range.map(e => ({ key: e.key, value: e.value }))
      } else {
        const from = await this.#exportedView(logId, viewName, options.since)
        const diff = await diffProllyTreeHashes(this.cas, from.viewRoot, view.viewRoot)
        const keys = [...diff.added, ...diff.changed.map(c => ({ key: c.key, valueHash: c.newValueHash })), ...diff.removed.map(r => ({ key: r.key, valueHash: null }))]
          .filter(e => after === undefined || compareBytes(e.key, after) > 0)
          .sort((a, b) => compareBytes(a.key, b.key))
          .slice(0, limit)
        found = []
        for (const e of keys) found.push({ key: e.key, value: e.valueHash === null ? null : (await this.cas.get(e.valueHash))!.bytes })
      }
      // Within a page of bytes (at least one entry); the next page goes on after the last
      const entries: { readonly key: Uint8Array; readonly value: Uint8Array | null }[] = []
      let bytes = 0
      for (const e of found) {
        const size = e.key.byteLength + (e.value?.byteLength ?? 0)
        if (entries.length > 0 && bytes + size > EXPORTED_VIEW_PAGE_BYTES) break
        entries.push(e)
        bytes += size
      }
      const more = entries.length < found.length || found.length === limit
      return { ...view, entries, next: more && entries.length > 0 ? entries[entries.length - 1]!.key : null, takeovers: log.takeovers }
    })
  }

  async #exportedView(logId: string, viewName: string, atHeight: number | undefined): Promise<PublishedExportView> {
    const height = atHeight ?? (await this.#get<number>(LogStoreKeys.latestView(logId, viewName)))
    if (height === null) throw new Error(`EXPORT_VIEW_NOT_FOUND:${viewName}`)
    const view = await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, height))
    if (!view) throw new Error(`EXPORT_VIEW_HEIGHT_NOT_FOUND:${viewName}@${height}`)
    return view
  }

  /** Prove a group epoch's on-log keys against the latest authority root. */
  proveGroupEpoch(
    logId: string,
    group: string,
    epoch: number,
  ): Promise<{
    readonly authorityStatement: DomainSettlementStatement
    readonly authorityRoot: string
    readonly takeovers: readonly SequencerTakeover[]
    readonly proof: ProllyProof
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const proof = await proveProllyLookup(this.cas, log.authorityRoot, groupEpochLookupKey(group, epoch))
      return { authorityStatement: log.domains.get(AUTHORITY_DOMAIN)!.tip!, authorityRoot: log.authorityRoot, takeovers: log.takeovers, proof }
    })
  }

  /** A log's genesis: anyone checks it against the log id with `computeGenesisLogId`. */
  genesisOf(logId: string): Promise<DomainLogGenesis> {
    return this.#run(async () => (await this.#getLog(logId)).genesis)
  }

  /** A log's sequencer takeovers, oldest first: with its genesis, who sequences each epoch (`sequencerChainOf`). */
  takeoversOf(logId: string): Promise<readonly SequencerTakeover[]> {
    return this.#run(async () => (await this.#getLog(logId)).takeovers)
  }

  /**
   * Learn of takeovers past the ones this service holds for a log: anyone may hand them over, since
   * each is signed under the genesis takeover clause. A service the chain moves past stops
   * sequencing the log (`LOG_HANDED_OVER`) and serves the chain to its readers, who follow it to
   * the new sequencer. Returns who sequences the log now.
   */
  noteTakeovers(logId: string, takeovers: readonly SequencerTakeover[]): Promise<{ readonly epoch: number; readonly sequencerHex: string }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const held = log.takeovers.map(t => computeStatementHash(t.statement))
      if (takeovers.length < held.length || held.some((h, i) => computeStatementHash(takeovers[i]!.statement) !== h)) {
        throw new Error('TAKEOVERS_DIVERGE: the chain does not extend the takeovers this service holds')
      }
      if (takeovers.length > held.length) {
        log.chain = sequencerChainOf(log.genesis, takeovers, { nowMs: this.#now() })
        log.takeovers = takeovers
        this.#saveMeta(log)
        // Pulls now answer the new takeovers: listeners hear it (the settlement mark counts takeovers)
        this.#appended.add(logId)
      }
      return { epoch: log.chain.epoch, sequencerHex: log.chain.sequencerHex }
    })
  }

  // --- Sequencer takeover ---

  /**
   * Who may export a log for a handover: a signer of its takeover clause. An export freezes the
   * log's writes, and only those principals can complete a handover, so nobody else (an admin
   * included) may start one.
   */
  async #authorizeExport(log: HostLogState, request: SignedHostRequest): Promise<void> {
    const checked = await this.#checkRequest(log, request, 'export_log', null)
    if (!checked.ok) throw new Error(checked.reason)
    const clause = takeoverClauseOf(log.genesis)
    if (clause === null) throw new Error('EXPORT_NO_TAKEOVER_CLAUSE: the genesis names no takeover clause, so no handover can complete')
    if (!clause.governedSigners.includes(checked.signerHex) && !(clause.timedStandbys ?? []).includes(checked.signerHex)) {
      throw new Error('REQUEST_UNAUTHORIZED:export')
    }
  }

  /** Keep `log` frozen for a handover from now, within the handover's overall cap. */
  #freezeForHandover(log: HostLogState, anchorHash: string): void {
    const now = this.#now()
    const ongoing = log.frozen !== null && log.frozen.anchorHash === anchorHash && log.frozen.until > now
    const since = ongoing ? (log.frozen!.since ?? now) : now
    const until = Math.min(now + HANDOVER_FREEZE_MS, since + HANDOVER_MAX_FREEZE_MS)
    if (until <= now) throw new Error('EXPORT_FREEZE_EXHAUSTED: this handover held the log frozen as long as one may')
    log.frozen = { anchorHash, until, since }
    this.#saveMeta(log)
  }

  /**
   * One page of a log for a successor (`beginAdoption`, `adoptRecords`; `transferLog` drives the
   * whole handover). The first page (no `after`) freezes the log at its latest authority statement,
   * the anchor a takeover goes on from: writes are refused for `HANDOVER_FREEZE_MS` after each page,
   * so every page reads the log as of that anchor; a later page must name the anchor (`anchorHash`).
   * A service opened over a copy of a failed service's store can export it too: nothing here needs
   * the outgoing sequencer's key. The request is signed by someone who may take the log over (a
   * governed signer or timed standby of its takeover clause) or by an admin of the log.
   */
  exportLog(request: SignedHostRequest<{ readonly after?: string; readonly anchorHash?: string }>): Promise<LogExportPage> {
    return this.#run(async () => {
      const logId = request.logId
      const log = await this.#getLog(logId)
      if (request.body !== null && typeof request.body === 'object' && ('hashes' in request.body || 'abort' in request.body)) {
        throw new Error('EXPORT_LOG_INVALID: exportCasNodes or abort requests cannot be replayed to exportLog')
      }
      await this.#authorizeExport(log, request)
      const anchor = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      const anchorHash = computeStatementHash(anchor)
      const after = request.body.after
      if (after !== undefined) {
        const frozen = log.frozen !== null && log.frozen.anchorHash === anchorHash
        if (request.body.anchorHash !== anchorHash || !frozen) {
          throw new Error('EXPORT_STALE: the log moved past the anchor of this export; start again')
        }
      }
      this.#freezeForHandover(log, anchorHash)
      if (after === undefined) {
        // A new export: its roots are read afresh when the successor starts on the state
        this.#exportableNodes.delete(logId)
        this.#exportableComplete.delete(logId)
      }

      // Records in key order from `after`, up to a page of bytes (at least one record)
      const prefix = LogStoreKeys.log(logId)
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      const records: BytesStoreEntry[] = []
      let bytes = 0
      let next: string | null = null
      const start = after === undefined ? undefined : `${prefix}${after}`
      for await (const e of this.store.iteratePrefix(prefix, start === undefined ? undefined : { after: start })) {
        if (start !== undefined && e.key <= start) continue
        const key = e.key.slice(prefix.length)
        if (!TRANSFERRED_RECORDS.test(key)) continue
        if (records.length > 0 && bytes + e.value.byteLength > HANDOVER_PAGE_BYTES) {
          next = records[records.length - 1]!.key
          break
        }
        records.push({ key, value: e.value })
        bytes += e.value.byteLength
      }
      const domainTips: Record<string, { height: number; statementHash: string }> = {}
      for (const [name, dom] of log.domains) {
        if (name !== AUTHORITY_DOMAIN) domainTips[name] = { height: dom.tip!.height, statementHash: computeStatementHash(dom.tip!) }
      }
      const notices: { subscriberHex: string; notice: DeliveredNotice }[] = []
      if (next === null) {
        for (const sub of new Set([...log.subscriptions.values()].map(x => x.subscriberHex))) {
          for (const e of await this.#scan(LogStoreKeys.notices(sub, logId))) {
            notices.push({ subscriberHex: sub, notice: decodeRecord<DeliveredNotice>(e.value) })
          }
        }
      }
      const roots = (await this.#scan(LogStoreKeys.logRoots(logId))).map(e => e.key.slice(LogStoreKeys.logRoots(logId).length))
      return { genesis: log.genesis, takeovers: log.takeovers, anchor, domainTips, roots, records, next, notices }
    })
  }

  /** End a handover export early: the log takes writes again (`transferLog` calls it when it fails). */
  abortExport(request: SignedHostRequest<{ readonly abort: true }>): Promise<void> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      if (request.body?.abort !== true) throw new Error('EXPORT_ABORT_INVALID')
      await this.#authorizeExport(log, request)
      if (log.frozen === null) return
      log.frozen = null
      this.#saveMeta(log)
    })
  }

  /**
   * CAS nodes a successor asks for by hash while adopting a log (`adoptCasNodes` names them), up to
   * a batch of bytes. A log may retain roots this service never held (a checkpoint whose state
   * lives in another mirror): those come back in `absent`, for the successor to stop asking.
   */
  exportCasNodes(
    request: SignedHostRequest<{ readonly hashes: readonly string[]; readonly encodings?: readonly string[] }>,
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      await this.#authorizeExport(log, request)
      const hashes: unknown = request.body.hashes
      if (!Array.isArray(hashes) || hashes.length > 4096 || !hashes.every((h): h is string => typeof h === 'string')) {
        throw new Error('EXPORT_CAS_INVALID')
      }
      // The walk of a large state can outlast a freeze: each batch keeps the export's freeze on
      if (log.frozen !== null && log.frozen.until > this.#now()) this.#freezeForHandover(log, log.frozen.anchorHash)
      // Only nodes of this log's state go out. A successor walks down from the retained roots, so
      // what it asks for is a root or a link of a node it was sent: the set grows as nodes go out,
      // O(1) a hash. Only a service restarted mid-walk computes the whole closure, once.
      let allowedHashes = this.#exportableNodes.get(request.logId)
      if (allowedHashes === undefined) {
        const retainedRoots = (await this.#scan(LogStoreKeys.logRoots(request.logId)))
          .map(e => e.key.slice(LogStoreKeys.logRoots(request.logId).length))
        allowedHashes = new Set(retainedRoots)
        this.#exportableNodes.set(request.logId, allowedHashes)
      }
      if (hashes.some(h => !allowedHashes.has(h)) && !this.#exportableComplete.has(request.logId)) {
        const retainedRoots = (await this.#scan(LogStoreKeys.logRoots(request.logId)))
          .map(e => e.key.slice(LogStoreKeys.logRoots(request.logId).length))
        for (const h of await this.cas.reachable(retainedRoots)) allowedHashes.add(h)
        this.#exportableComplete.add(request.logId)
      }
      const out: TransferredCasNode[] = []
      const absent: string[] = []
      let bytes = 0
      for (const hash of hashes) {
        if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('EXPORT_CAS_INVALID')
        if (!allowedHashes.has(hash)) {
          absent.push(hash)
          continue
        }
        const encoded = await this.cas.getRaw(hash)
        if (encoded === null) {
          absent.push(hash)
          continue
        }
        if (out.length > 0 && bytes + encoded.byteLength > HANDOVER_PAGE_BYTES) break
        const partition = (await this.store.get(`cas/pub/${hash}`)) !== null ? 'public' : 'private'
        for (const link of decodeCasNode(encoded).links) allowedHashes.add(link)
        // A public node stored compressed may leave as it is stored; a private one goes plain.
        const body = partition === 'public' && acceptsDeflate(request.body) ? (await this.cas.getTransferBody(hash))?.body ?? encoded : encoded
        out.push({ hash, encoded: body, partition })
        bytes += encoded.byteLength
      }
      return { nodes: out, absent }
    })
  }

  async #staging(logId: string, request: SignedHostRequest<{ readonly step: AdoptionStep }>, step: AdoptionStep): Promise<StoredAdoption> {
    const staging = await this.#get<StoredAdoption>(LogStoreKeys.staging(logId))
    if (staging === null) throw new Error('ADOPTION_NOT_BEGUN: call beginAdoption first')
    await this.#checkAdoptionRequest(staging.genesis, request, step)
    return staging
  }

  /**
   * A handover step must be asked for by someone the log trusts with its sequencer: a principal its
   * takeover clause names (governed signer or timed standby), or this service itself. Anyone else
   * could otherwise wipe a staged handover, fill the store, or plant records in it.
   */
  async #checkAdoptionRequest(
    genesis: DomainLogGenesis,
    request: SignedHostRequest<{ readonly step: AdoptionStep }> | undefined,
    step: AdoptionStep,
  ): Promise<string> {
    const logId = genesis.logId
    if (request === undefined) throw new Error('ADOPT_UNAUTHORIZED: a signed adopt_log request is required')
    if (request.action !== 'adopt_log' || request.logId !== logId || request.body?.step !== step) {
      throw new Error('ADOPT_UNAUTHORIZED: REQUEST_MISMATCH')
    }
    if (!verifyHostRequestSignature(request)) throw new Error('ADOPT_UNAUTHORIZED: REQUEST_SIGNATURE_INVALID')
    const signerHex = bytesToHex(request.signer)
    const clause = takeoverClauseOf(genesis)
    const trusted = new Set([this.identity.publicKeyHex, ...(clause?.governedSigners ?? []), ...(clause?.timedStandbys ?? [])])
    if (!trusted.has(signerHex)) throw new Error('ADOPT_UNAUTHORIZED: not a takeover principal of this log')
    const nonceKey = `adopt:${logId}:${signerHex}:${request.nonce}`
    const fresh = await this.#checkFresh(nonceKey, request.issuedAtMs)
    if (fresh !== null) throw new Error(`ADOPT_UNAUTHORIZED: REQUEST_${fresh}`)
    this.#useNonce(nonceKey, request.issuedAtMs)
    return signerHex
  }

  /**
   * Begin carrying on a log as its new sequencer, after a takeover (`createTakeover`) names this
   * service. Pages of the log (`adoptRecords`) and its CAS nodes (`adoptCasNodes`) follow, then
   * `completeAdoption` checks them against the takeover before the log opens here. Beginning again
   * with the same takeovers resumes; other takeovers need `abortAdoption` first.
   */
  beginAdoption(params: {
    readonly genesis: DomainLogGenesis
    readonly takeovers: readonly SequencerTakeover[]
    readonly request: SignedHostRequest<{ readonly step: AdoptionStep }>
  }): Promise<{ readonly logId: string }> {
    return this.#run(async () => {
      const { genesis, takeovers } = params
      const logId = genesis.logId
      if (genesis.v !== 1 || computeGenesisLogId(genesis) !== logId) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
      if (
        this.#logs.has(logId) ||
        (await this.#getBytes(LogStoreKeys.meta(logId))) !== null ||
        (await this.#getBytes(LogStoreKeys.restoring(logId))) !== null
      ) {
        throw new Error('LOG_EXISTS: this service already holds the log')
      }
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      if (takeovers.length === 0 || chain.sequencerHex !== this.identity.publicKeyHex) {
        throw new Error('ADOPT_NOT_SUCCESSOR: the takeovers do not hand the log to this service')
      }
      const driverHex = await this.#checkAdoptionRequest(genesis, params.request, 'begin')
      const last = computeStatementHash(takeovers[takeovers.length - 1]!.statement)
      const existing = await this.#get<StoredAdoption>(LogStoreKeys.staging(logId))
      if (existing !== null && computeStatementHash(existing.takeovers[existing.takeovers.length - 1]!.statement) !== last) {
        throw new Error('ADOPTION_IN_PROGRESS: another adoption of this log is staged; abortAdoption first')
      }
      if (existing === null) this.#put(LogStoreKeys.staging(logId), { genesis, takeovers, driverHex } satisfies StoredAdoption)
      return { logId }
    })
  }

  /** Stage a page of the log's records (`exportLog`), indexing its facts as they arrive. */
  adoptRecords(logId: string, records: readonly BytesStoreEntry[], request: SignedHostRequest<{ readonly step: AdoptionStep }>): Promise<void> {
    return this.#run(async () => {
      await this.#staging(logId, request, 'records')
      if (records.length > 100_000) throw new Error('ADOPT_PAGE_TOO_LARGE')
      for (const rec of records) {
        if (!TRANSFERRED_RECORDS.test(rec.key)) throw new Error(`ADOPT_RECORD_INVALID:${rec.key}`)
        // This service keeps its own clock and ingress windows: an outgoing service's (or anyone's)
        // would otherwise set its clock, which only moves forward, or its rate state
        if (rec.key === 'clock' || rec.key === 'ingress') continue
        this.#tx_().set(`${LogStoreKeys.log(logId)}${rec.key}`, Uint8Array.from(rec.value))
        const fact = /^d\/([^/]+)\/f\/([0-9a-f]+)$/u.exec(rec.key)
        if (fact !== null) {
          const domain = decodeURIComponent(fact[1]!)
          await this.#negentropy(logId, domain).insert({ timestamp: decodeRecord<{ readonly authorTime: number }>(rec.value).authorTime, id: fact[2]! })
        }
      }
    })
  }

  /**
   * Stage CAS nodes of the log (each checked against its hash) and answer which of their links,
   * and of `want`, this service still lacks: the successor asks the outgoing service for those
   * (`exportCasNodes`) until nothing is missing.
   */
  adoptCasNodes(
    logId: string,
    nodes: readonly TransferredCasNode[],
    want: readonly string[],
    request: SignedHostRequest<{ readonly step: AdoptionStep }>,
  ): Promise<{ readonly missing: readonly string[] }> {
    return this.#run(async () => {
      await this.#staging(logId, request, 'cas')
      if (nodes.length > 4096 || want.length > 4096) throw new Error('ADOPT_PAGE_TOO_LARGE')
      const candidates = new Set<string>(want)
      const inflate = { inflated: 0 }
      for (const n of nodes) {
        const encoded = plainCasTransferBody(n.hash, n.encoded, this.cas.maxChunkBytes + 65_536, inflate)
        await this.cas.putRaw(n.hash, encoded, n.partition === 'public' ? 'public' : 'private')
        for (const link of decodeCasNode(encoded).links) candidates.add(link)
      }
      const missing: string[] = []
      for (const hash of candidates) if ((await this.cas.getRaw(hash)) === null) missing.push(hash)
      return { missing }
    })
  }

  /**
   * Open the staged log here. Its records must be the log as of the takeover's anchor: the authority
   * tip is the anchor, the registers rebuild the anchor's authority root, the domain tips are the
   * ones the takeover names, each signed by the outgoing chain, and every root it retains is held.
   */
  completeAdoption(
    logId: string,
    params: { readonly roots: readonly string[]; readonly notices: LogExportPage['notices'] },
    request: SignedHostRequest<{ readonly step: AdoptionStep }>,
  ): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const { genesis, takeovers } = await this.#staging(logId, request, 'complete')
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      const takeover = takeovers[takeovers.length - 1]!
      const prior = sequencerChainOf(genesis, takeovers.slice(0, -1), { nowMs: this.#now() })
      const tips = domainTipsOf(takeover.statement)!

      const meta: StoredLogMeta = { genesis, takeovers: takeovers.slice(0, -1), deleted: false, frozen: null }
      this.#put(LogStoreKeys.meta(logId), meta)
      const log = await this.#load(logId)
      if (log === null) throw new Error('ADOPT_INCOMPLETE')

      const authDom = log.domains.get(AUTHORITY_DOMAIN)!
      if (authDom.tip === null || computeStatementHash(authDom.tip) !== computeStatementHash(takeover.anchor)) {
        throw new Error('ADOPT_ANCHOR_MISMATCH: the staged log is not the log as of the takeover anchor')
      }
      if ((await this.#indexAuthority(log, log.authorityEval, log.authority)) !== log.authorityRoot || log.authorityRoot !== takeover.anchor.context?.['authorityRoot']) {
        throw new Error('ADOPT_AUTHORITY_MISMATCH: the registers do not rebuild the anchor authority root')
      }
      if (tips.size !== genesis.domains.length) throw new Error('ADOPT_TIPS_MISMATCH: the takeover must name every domain tip')
      for (const [name, dom] of log.domains) {
        if (name === AUTHORITY_DOMAIN) continue
        const tip = tips.get(name)
        if (tip === undefined || dom.tip === null || dom.tip.height !== tip.height || computeStatementHash(dom.tip) !== tip.statementHash) {
          throw new Error(`ADOPT_TIPS_MISMATCH:${name}`)
        }
        if (!statementInChain(prior, dom.tip)) throw new Error(`ADOPT_TIP_UNSIGNED:${name}`)
      }
      for (const root of params.roots) {
        if ((await this.cas.getRaw(root)) === null) throw new Error(`ADOPT_CAS_INCOMPLETE:${root}`)
      }

      // Settle the takeover on the authority domain, then sequence every domain in the new epoch
      const clause = takeoverClauseOf(genesis)
      const self = this.identity.publicKeyHex
      authDom.tracker = DomainSettlementTracker.restore(
        authDom.tracker.snapshot(),
        makeSequencerContract(logId, AUTHORITY_DOMAIN, prior.sequencerHex, 'arrival', 0, prior.epoch, clause),
      )
      this.#appendStatement(log, AUTHORITY_DOMAIN, takeover.statement, {
        successorContract: makeSequencerContract(logId, AUTHORITY_DOMAIN, self, 'arrival', 0, chain.epoch, clause),
        // A timed takeover's delay is measured on this service's clock, never the standby's
        nowMs: this.#now(),
      })
      for (const [name, dom] of log.domains) {
        if (name === AUTHORITY_DOMAIN) continue
        dom.tracker = DomainSettlementTracker.restore(
          dom.tracker.snapshot(),
          makeSequencerContract(logId, name, self, dom.spec.order, dom.spec.watermarkLagMs ?? 0, chain.epoch, clause),
        )
        this.#saveDomain(log, name)
      }
      for (const n of params.notices) {
        if (n.notice.logId !== logId || ![...log.subscriptions.values()].some(x => x.subscriberHex === n.subscriberHex)) {
          throw new Error('ADOPT_NOTICE_INVALID')
        }
        await this.#enqueueNotice(n.subscriberHex, n.notice)
      }
      log.takeovers = takeovers
      log.chain = chain
      log.authorityClaim = this.#authorityClaim(log, takeover.statement, log.authorityRoot)
      this.#saveAuthority(log)
      this.#saveMeta(log)
      // Its listeners pull the log from this sequencer now
      this.#appended.add(logId)
      this.#del(LogStoreKeys.staging(logId))
      await this.#retain(logId, params.roots)
      this.#tick(log)
      return genesis
    })
  }

  /** Drop a staged adoption, a batch of records per call: call again until it answers `done`. */
  abortAdoption(logId: string, request: SignedHostRequest<{ readonly step: AdoptionStep }>): Promise<{ readonly done: boolean }> {
    return this.#run(async () => {
      await this.#staging(logId, request, 'abort')
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      let removed = 0
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key === LogStoreKeys.staging(logId)) continue
        this.#del(e.key)
        if (++removed >= 5_000) return { done: false }
      }
      this.#del(LogStoreKeys.staging(logId))
      return { done: true }
    })
  }

  // --- Restoring a log from a replica ---

  /**
   * A restore step must be a fresh signed `restore_log` request for this step. Anyone may stage
   * history (it is checked statement by statement against this service's own signatures, so only
   * the log's real history can be staged); opening it needs an admin (`completeRestore`).
   */
  async #checkRestoreRequest(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }> | undefined, step: RestoreStep): Promise<string> {
    if (request === undefined) throw new Error('RESTORE_UNAUTHORIZED: a signed restore_log request is required')
    if (request.action !== 'restore_log' || request.logId !== logId || request.body?.step !== step) {
      throw new Error('RESTORE_UNAUTHORIZED: REQUEST_MISMATCH')
    }
    if (!verifyHostRequestSignature(request)) throw new Error('RESTORE_UNAUTHORIZED: REQUEST_SIGNATURE_INVALID')
    const signerHex = bytesToHex(request.signer)
    const nonceKey = `restore:${logId}:${signerHex}:${request.nonce}`
    const fresh = await this.#checkFresh(nonceKey, request.issuedAtMs)
    if (fresh !== null) throw new Error(`RESTORE_UNAUTHORIZED: REQUEST_${fresh}`)
    this.#useNonce(nonceKey, request.issuedAtMs)
    return signerHex
  }

  async #restoreProgress(genesis: DomainLogGenesis): Promise<RestoreProgress> {
    const out: Record<string, { height: number; to: number }> = {}
    for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
      const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(genesis.logId, spec.domain))
      out[spec.domain] = { height: head?.tip?.height ?? -1, to: head?.tip?.to ?? 0 }
    }
    return out
  }

  /**
   * Begin restoring a log this service sequenced and no longer holds (its store was lost or the log
   * deleted, `deleteLog`), from a replica that holds its whole history (`LogSession.restoreHost`,
   * driven by `restoreLog`). The genesis must hash to the log id and its sequencer chain (with
   * `takeovers`) must end at this service. Pages of history follow (`restoreRecords`), checked as
   * they arrive; `completeRestore` opens the log. Beginning again with the same takeovers resumes
   * and answers how far the staged history goes. Refused while the log is open, adopted or holds
   * any record but a deleted log's meta.
   */
  beginRestore(params: {
    readonly genesis: DomainLogGenesis
    readonly takeovers: readonly SequencerTakeover[]
    readonly request: SignedHostRequest<{ readonly step: RestoreStep }>
  }): Promise<RestoreProgress> {
    return this.#run(async () => {
      const { genesis, takeovers } = params
      const logId = genesis.logId
      if (genesis.v !== 1 || computeGenesisLogId(genesis) !== logId) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      if (chain.sequencerHex !== this.identity.publicKeyHex) {
        throw new Error('RESTORE_NOT_SEQUENCER: the log\'s sequencer chain does not end at this service')
      }
      await this.#checkRestoreRequest(logId, params.request, 'begin')
      const existing = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (existing !== null) {
        const hashes = (list: readonly SequencerTakeover[]) => list.map(t => computeStatementHash(t.statement)).join(',')
        if (hashes(existing.takeovers) !== hashes(takeovers)) {
          throw new Error('RESTORE_IN_PROGRESS: a restore of this log with other takeovers is staged; abortRestore first')
        }
        return this.#restoreProgress(existing.genesis)
      }
      const meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
      const cached = this.#logs.get(logId)
      if ((meta !== null && !meta.deleted) || (cached !== undefined && !cached.deleted)) {
        throw new Error('LOG_EXISTS: this service holds the log')
      }
      if ((await this.#getBytes(LogStoreKeys.staging(logId))) !== null) throw new Error('LOG_EXISTS: the log is being adopted')
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key !== LogStoreKeys.meta(logId)) throw new Error('RESTORE_STORE_NOT_EMPTY: records of the log remain here')
      }
      this.#put(LogStoreKeys.restoring(logId), { genesis, takeovers, evalEpoch: 1, evalTimeMs: genesis.createdAtMs } satisfies StoredRestore)
      this.#put(LogStoreKeys.auth(logId), { root: '', claim: null } satisfies StoredAuthority)
      this.#putRegisterRows(logId, null, AuthorityRegisters.initial(authorityGenesisOf(genesis)))
      return this.#restoreProgress(genesis)
    })
  }

  /**
   * Stage a page of one domain's history (the authority's first: every statement of a domain links
   * an authority height, which must be staged). Each statement must be the next of its domain:
   * signed in the log's sequencer chain (this service's key, or a predecessor's the takeovers hand
   * the log on from), naming its predecessor's hash, settling the positions that follow on (or
   * none), with the entries it settles on the page and its delta root recomputed from them, and
   * linking a staged authority statement. Authority facts are replayed as the service applied them,
   * and every authority statement's committed root must be rebuilt. Nothing is signed or changed:
   * the statements and entries are kept as given. A page already staged (a retry) is skipped.
   */
  restoreRecords(logId: string, page: RestorePage, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<RestoreProgress> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: call beginRestore first')
      await this.#checkRestoreRequest(logId, request, 'records')
      const { genesis, takeovers } = staged
      const raw = page as { readonly domain?: unknown; readonly statements?: unknown; readonly entries?: unknown } | null
      const domain = raw?.domain
      if (
        typeof domain !== 'string' ||
        !Array.isArray(raw?.statements) ||
        !Array.isArray(raw.entries) ||
        raw.statements.length > RESTORE_PAGE_STATEMENTS ||
        raw.entries.length > RESTORE_PAGE_ENTRIES
      ) {
        throw new Error('RESTORE_PAGE_INVALID')
      }
      const pageStatements: readonly DomainSettlementStatement[] = page.statements
      const pageEntries: readonly StoredLogEntry[] = page.entries
      const spec = domain === AUTHORITY_DOMAIN ? AUTHORITY_SPEC : genesis.domains.find(d => d.domain === domain)
      if (spec === undefined) throw new Error(`RESTORE_UNKNOWN_DOMAIN:${domain}`)
      const isAuthority = domain === AUTHORITY_DOMAIN
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      const clause = takeoverClauseOf(genesis)
      const contractAt = (epoch: number): SettlementContract => {
        const sequencerHex = chain.sequencers.get(epoch)
        if (sequencerHex === undefined) throw new Error(`RESTORE_STATEMENT_UNSIGNED:${domain}: no sequencer for epoch ${epoch}`)
        return makeSequencerContract(logId, domain, sequencerHex, spec.order, spec.watermarkLagMs ?? 0, epoch, clause)
      }
      const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(logId, domain))
      let tracker = head !== null ? DomainSettlementTracker.restore(head.tracker) : new DomainSettlementTracker(contractAt(1))
      let tip = head?.tip ?? null
      const auth = isAuthority ? await this.#get<StoredAuthority>(LogStoreKeys.auth(logId)) : null
      if (isAuthority && auth === null) throw new Error('RESTORE_NOT_BEGUN: the staged authority is missing')
      const stored = auth !== null ? await this.#readRegisterRows(logId) : null
      let registers = stored?.registers ?? null
      let root = auth?.root ?? ''
      // Each height's root is built from the previous one's index (the page's first, whole)
      let index: AuthorityIndexState | null = null
      let { evalEpoch, evalTimeMs } = staged
      const genesisAt = (epoch: number) => authorityGenesisAtEpoch(authorityGenesisOf(genesis), chain, epoch)

      const byHeight = new Map<number, StoredLogEntry[]>()
      for (const e of pageEntries) {
        if (e === null || typeof e !== 'object' || !Number.isSafeInteger(e.statementHeight)) throw new Error('RESTORE_PAGE_INVALID')
        const list = byHeight.get(e.statementHeight) ?? []
        list.push(e)
        byHeight.set(e.statementHeight, list)
      }
      let taken = 0
      for (const st of pageStatements) {
        if (st === null || typeof st !== 'object' || !Number.isSafeInteger(st.height)) throw new Error('RESTORE_PAGE_INVALID')
        const at = `${domain}@${st.height}`
        const covered = (byHeight.get(st.height) ?? []).sort((a, b) => a.position - b.position)
        byHeight.delete(st.height)
        taken += covered.length
        if (tip !== null && st.height <= tip.height) {
          // A page sent again: it must be the history already staged
          const held = await this.#get<DomainSettlementStatement>(LogStoreKeys.statement(logId, domain, st.height))
          if (held === null || computeStatementHash(held) !== computeStatementHash(st)) throw new Error(`RESTORE_CONFLICT:${at}`)
          continue
        }
        const checked = await checkHistoryStatement({
          genesis,
          chain,
          spec,
          prev: tip === null ? HISTORY_CHAIN_START : { height: tip.height, hash: computeStatementHash(tip), to: tip.to },
          statement: st,
          entries: covered,
          cas: this.cas,
        })
        if ('problem' in checked) {
          switch (checked.problem) {
            case 'out_of_order': throw new Error(`RESTORE_STATEMENT_OUT_OF_ORDER:${at}`)
            case 'unsigned': throw new Error(`RESTORE_STATEMENT_UNSIGNED:${at}`)
            case 'predecessor': throw new Error(`RESTORE_PREDECESSOR_MISMATCH:${at}`)
            case 'positions': throw new Error(`RESTORE_POSITIONS_MISMATCH:${at}`)
            case 'entries': throw new Error(`RESTORE_ENTRIES_MISSING:${at}`)
            case 'entry': throw new Error(`RESTORE_ENTRY_INVALID:${at}:${checked.position}:${checked.why}`)
            case 'delta': throw new Error(`RESTORE_DELTA_MISMATCH:${at}`)
            case 'link': throw new Error(`RESTORE_LINK_MISMATCH:${at}`)
          }
        }
        if (checked.delta !== null) await this.#retain(logId, [checked.delta])
        const entries: StoredLogEntry[] = []
        for (const e of covered) {
          if (e.publicFact === undefined && e.encryptedEnvelope === undefined) this.#put(LogStoreKeys.restoredWithdrawn(logId, e.factId), 1)
          entries.push({
            position: e.position,
            domain,
            label: e.label,
            factId: e.factId,
            authorTime: e.authorTime,
            statementHeight: e.statementHeight,
            ...(e.publicFact !== undefined ? { publicFact: e.publicFact } : {}),
            ...(e.encryptedEnvelope !== undefined ? { encryptedEnvelope: e.encryptedEnvelope } : {}),
          })
        }
        // The authority statement it links: staged, by its hash (the authority's links its own predecessor)
        let linkedTimeMs: number | undefined
        if (!isAuthority) {
          const linked = await this.#get<DomainSettlementStatement>(LogStoreKeys.statement(logId, AUTHORITY_DOMAIN, st.links.authorityHeight))
          if (linked === null) throw new Error(`RESTORE_AUTHORITY_FIRST:${at}: authority height ${st.links.authorityHeight} is not staged`)
          if (computeStatementHash(linked) !== st.links.authorityStatementHash) throw new Error(`RESTORE_LINK_MISMATCH:${at}`)
          linkedTimeMs = linked.time
        }
        // The domain's settlement tracker takes it as the service's did (a takeover moves the epoch on)
        let options: Parameters<DomainSettlementTracker['applyStatement']>[1]
        if (st.takeover !== undefined) {
          options = { successorContract: contractAt(st.epoch), nowMs: this.#now() }
        } else {
          if (!isAuthority && st.epoch > tracker.contract.epoch) tracker = DomainSettlementTracker.restore(tracker.snapshot(), contractAt(st.epoch))
          options = linkedTimeMs !== undefined ? { linkedAuthorityTimeMs: linkedTimeMs } : undefined
        }
        const step = tracker.applyStatement(st, options)
        if (step.status !== 'accepted') throw new Error(`RESTORE_STATEMENT_REJECTED:${at}:${step.status}${'reason' in step ? `:${step.reason}` : ''}`)

        if (isAuthority) {
          // Replay its facts as the service applied them (at the statement's time, under its epoch's
          // genesis) and rebuild the root it committed
          const committed = st.context?.['authorityRoot']
          if (typeof committed !== 'string') throw new Error(`RESTORE_AUTHORITY_ROOT_MISSING:${at}`)
          if (entries.length > 0) {
            const g = genesisAt(st.epoch)
            let evaluation: ReferenceResult | null = null
            for (const e of entries) {
              const res = applyAuthorityFact(g, registers!, evaluateAuthority(g, registers!, st.time), e.publicFact!, st.time)
              if (!res.ok) throw new Error(`RESTORE_AUTHORITY_REJECTED:${at}:${res.code}`)
              registers = res.registers
              evaluation = res.evaluation
            }
            evalEpoch = st.epoch
            evalTimeMs = st.time
            index = await commitAuthorityIndex(this.cas, index, registers!, evaluation!)
            root = index.root
            if (root !== committed) throw new Error(`RESTORE_AUTHORITY_MISMATCH:${at}`)
          } else if (committed !== root) {
            // An empty height commits the evaluation the service held: the last fact's, or (after a
            // restart) the one it loaded at its tip's time
            const candidates: [number, number][] = [[evalEpoch, evalTimeMs], [st.epoch, tip?.time ?? evalTimeMs], [evalEpoch, tip?.time ?? evalTimeMs], [st.epoch, evalTimeMs]]
            let matched = false
            // The current evaluation built `root` (none built before height 0)
            const tried = new Set<string>(root === '' ? [] : [`${evalEpoch}:${evalTimeMs}`])
            for (const [epoch, time] of candidates) {
              if (tried.has(`${epoch}:${time}`)) continue
              tried.add(`${epoch}:${time}`)
              const g = genesisAt(epoch)
              const candidate = await commitAuthorityIndex(this.cas, index, registers!, evaluateAuthority(g, registers!, time))
              if (candidate.root !== committed) continue
              index = candidate
              evalEpoch = epoch
              evalTimeMs = time
              root = committed
              matched = true
              break
            }
            if (!matched) throw new Error(`RESTORE_AUTHORITY_MISMATCH:${at}`)
          }
          await this.#retain(logId, [root])
        }

        for (const e of entries) await this.#appendEntry(logId, e)
        this.#put(LogStoreKeys.statement(logId, domain, st.height), st)
        tip = st
      }
      if (taken !== pageEntries.length || byHeight.size > 0) throw new Error('RESTORE_ENTRY_UNSETTLED: the page carries entries none of its statements settles')
      if (tip !== null) {
        const stored: StoredDomainHead = { nextPosition: tip.to + 1, tip, tracker: tracker.snapshot(), ladder: [] }
        this.#put(LogStoreKeys.domain(logId, domain), stored)
      }
      if (isAuthority) {
        this.#put(LogStoreKeys.auth(logId), { root, claim: null } satisfies StoredAuthority)
        this.#putRegisterRows(logId, stored, registers!)
        this.#put(LogStoreKeys.restoring(logId), { ...staged, evalEpoch, evalTimeMs } satisfies StoredRestore)
      }
      return this.#restoreProgress(genesis)
    })
  }

  /**
   * Open the restored log. Every domain must be staged (from height 0), and the request must be
   * signed by an admin of the log as its restored authority says. The log then goes on from the
   * restored tips: reads, boots and writes work as before, and new statements chain onto them.
   * What a replica does not hold is not restored: lockboxes (members store them again,
   * `storeLockboxes`), notice subscriptions and queued notices, exported views, checkpoint claims,
   * content and other retained CAS roots, and the ingress rate window.
   */
  completeRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: call beginRestore first')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'complete')
      const { genesis, takeovers } = staged
      let clockMs = genesis.createdAtMs
      for (const [domain, at] of Object.entries(await this.#restoreProgress(genesis))) {
        if (at.height < 0) throw new Error(`RESTORE_INCOMPLETE:${domain}`)
      }
      for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
        const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(logId, spec.domain))
        clockMs = Math.max(clockMs, head!.tip!.time)
      }
      this.#put(LogStoreKeys.meta(logId), { genesis, takeovers, deleted: false, frozen: null } satisfies StoredLogMeta)
      this.#put(LogStoreKeys.clock(logId), clockMs)
      this.#logs.delete(logId)
      const log = await this.#load(logId)
      if (log === null) throw new Error('RESTORE_INCOMPLETE')
      const authTip = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      if (log.authorityRoot !== authTip.context?.['authorityRoot']) throw new Error('RESTORE_AUTHORITY_MISMATCH: the registers do not rebuild the latest authority root')
      // An entry restored without its body is one the log withdrew, and none other
      for (const e of await this.#scan(LogStoreKeys.restoredWithdrawns(logId))) {
        const factId = e.key.slice(LogStoreKeys.restoredWithdrawns(logId).length)
        if (!log.authority.withdrawn.has(factId)) throw new Error(`RESTORE_ENTRY_INVALID: ${factId} has no body and the log did not withdraw it`)
        this.#del(e.key)
      }
      // A replica's history may still hold a withdrawn fact's body: the restored service does not
      for (const factId of log.authority.withdrawn) await this.#dropWithdrawnBody(log, factId)
      if (!authorityAllows(log.authorityEval, signerHex, 'admin', logId)) {
        throw new Error('RESTORE_UNAUTHORIZED: only an admin of the restored log opens it')
      }
      log.authorityClaim = this.#authorityClaim(log, authTip, log.authorityRoot)
      this.#saveAuthority(log)
      this.#del(LogStoreKeys.restoring(logId))
      this.#tick(log)
      this.#appended.add(logId)
      return genesis
    })
  }

  /**
   * Drop a staged restore, a batch of records per call: call again until it answers `done`. Asked
   * by this service or by an admin as the staged authority says.
   */
  abortRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<{ readonly done: boolean }> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: no restore of this log is staged')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'abort')
      if (signerHex !== this.identity.publicKeyHex) {
        const auth = await this.#get<StoredAuthority>(LogStoreKeys.auth(logId))
        const registers = auth === null ? null : (await this.#readRegisterRows(logId)).registers
        const chain = sequencerChainOf(staged.genesis, staged.takeovers, { nowMs: this.#now() })
        const g = authorityGenesisAtEpoch(authorityGenesisOf(staged.genesis), chain, staged.evalEpoch)
        if (registers === null || !authorityAllows(evaluateAuthority(g, registers, staged.evalTimeMs), signerHex, 'admin', logId)) {
          throw new Error('RESTORE_UNAUTHORIZED: only an admin of the staged log, or this service, drops it')
        }
      }
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      let removed = 0
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key === LogStoreKeys.restoring(logId) || e.key === LogStoreKeys.meta(logId)) continue
        this.#del(e.key)
        if (++removed >= 5_000) return { done: false }
      }
      await this.#releaseLogRetention(logId)
      this.#del(LogStoreKeys.restoring(logId))
      return { done: true }
    })
  }

  // --- Per-Log Reference-Counted CAS Retention (§8.4) ---

  async #retain(logId: string, roots: readonly string[]): Promise<void> {
    for (const h of roots) {
      this.#put(LogStoreKeys.logRoot(logId, h), 1)
      this.#put(LogStoreKeys.rootHolder(h, logId), 1)
    }
  }

  retainRoot(logId: string, rootHash: string, extraClosureHashes?: readonly string[]): Promise<void> {
    return this.#run(() => this.#retain(logId, [rootHash, ...(extraClosureHashes ?? [])]))
  }

  getRootRefCount(rootHash: string): Promise<number> {
    return this.#run(async () => (await this.#scan(LogStoreKeys.rootHolders(rootHash))).length)
  }

  async #releaseLogRetention(logId: string): Promise<{ readonly releasedRoots: readonly string[]; readonly stillReferencedRoots: readonly string[] }> {
    const releasedRoots: string[] = []
    const stillReferencedRoots: string[] = []
    const prefix = LogStoreKeys.logRoots(logId)
    for (const e of await this.#scan(prefix)) {
      const root = e.key.slice(prefix.length)
      this.#del(e.key)
      this.#del(LogStoreKeys.rootHolder(root, logId))
      if ((await this.#scan(LogStoreKeys.rootHolders(root))).length === 0) releasedRoots.push(root)
      else stillReferencedRoots.push(root)
    }
    return { releasedRoots, stillReferencedRoots }
  }

  releaseLogRetention(logId: string): Promise<{ readonly releasedRoots: readonly string[]; readonly stillReferencedRoots: readonly string[] }> {
    return this.#run(() => this.#releaseLogRetention(logId))
  }

  /** Delete every CAS node no log retains (`retainRoot`); the call's own writes count. */
  async #sweepUnretainedRoots(): Promise<{ readonly sweptNodes: number; readonly retainedNodes: number }> {
    const liveRoots = new Set<string>()
    for (const e of await this.#scan('retain/root/')) liveRoots.add(e.key.slice('retain/root/'.length).split('/')[0]!)
    const reachable = await this.cas.reachable(liveRoots)
    const toDelete: string[] = []
    let retainedNodes = 0
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    for await (const { key } of this.store.iteratePrefix('cas/')) {
      const hash = key.slice(key.lastIndexOf('/') + 1)
      if (reachable.has(hash)) retainedNodes += 1
      else toDelete.push(key)
    }
    for (const k of toDelete) this.#del(k)
    return { sweptNodes: toDelete.length, retainedNodes }
  }

  sweepUnretainedRoots(): Promise<{ readonly sweptNodes: number; readonly retainedNodes: number }> {
    return this.#run(() => this.#sweepUnretainedRoots())
  }

  /**
   * Delete a log (signed `delete_log` request by an admin): drop its records and only its own
   * retention, so roots a fork retains under its own id stay readable (§8.4). Its id stays taken.
   */
  deleteLog(request: SignedHostRequest<Record<string, never>>): Promise<{
    readonly deletedLogId: string
    readonly releasedRoots: readonly string[]
    readonly preservedSharedRoots: readonly string[]
    readonly sweptNodes: number
  }> {
    return this.#run(async () => {
      const logId = request.logId
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'delete_log', 'admin')
      if (!checked.ok) throw new Error(checked.reason)
      for (const e of await this.#scan(LogStoreKeys.log(logId))) this.#del(e.key)
      log.deleted = true
      this.#saveMeta(log)
      for (const e of await this.#scan('notice/')) {
        if (e.key.split('/')[2] === logId) this.#del(e.key)
      }
      const { releasedRoots, stillReferencedRoots } = await this.#releaseLogRetention(logId)
      const { sweptNodes } = await this.#sweepUnretainedRoots()
      return { deletedLogId: logId, releasedRoots, preservedSharedRoots: stillReferencedRoots, sweptNodes }
    })
  }

  /**
   * Store public content for a log (program modules, packages, public assets): CAS nodes whose
   * hashes are checked, retained for the log, and served by `getContent`. Needs `write`. Private
   * content never comes here in plaintext; it travels sealed.
   */
  putContent(
    request: SignedHostRequest<{
      readonly nodes: readonly TransferredCasNode[]
      readonly roots: readonly string[]
      readonly credential?: { readonly accountId: string } & JoinAttestation
    }>,
  ): Promise<{ readonly stored: number }> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const checked = await this.#checkRequest(log, request, 'put_content', null)
      if (!checked.ok) throw new Error(`CONTENT_UNAUTHORIZED:${checked.reason}`)
      const body: unknown = request.body
      const rawCredential: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['credential'] : undefined
      let guest: { readonly account: string | null } | undefined
      let guestNowMs = 0
      if (!authorityAllows(log.authorityEval, checked.signerHex, 'write', log.genesis.logId)) {
        guestNowMs = this.#tick(log)
        guest = guestContentStanding(authorityGenesisOf(log.genesis, log.chain), log.authority, checked.signerHex, rawCredential, guestNowMs)
        if (guest === undefined) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_UNAUTHORIZED:write')
      }
      const rawNodes: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['nodes'] : undefined
      const rawRoots: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['roots'] : undefined
      if (!Array.isArray(rawNodes) || !Array.isArray(rawRoots) || rawRoots.length > 4096) throw new Error('CONTENT_INVALID')
      const nodes: TransferredCasNode[] = []
      let bytes = 0
      // A compressed node body (`encodeCasBody`) is inflated and hash-checked like a plain one.
      // The batch limit counts the bytes sent; what they inflate to has its own, larger bound.
      const inflate = { inflated: 0, max: LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES }
      for (const raw of rawNodes as unknown[]) {
        const n = raw as Partial<TransferredCasNode> | null
        if (n === null || typeof n !== 'object' || typeof n.hash !== 'string' || !/^[0-9a-f]{64}$/u.test(n.hash) || !(n.encoded instanceof Uint8Array)) {
          throw new Error('CONTENT_INVALID')
        }
        if (n.partition !== 'public') throw new Error('CONTENT_NOT_PUBLIC: private content travels sealed')
        let encoded: Uint8Array
        try { encoded = plainCasTransferBody(n.hash, n.encoded, this.cas.maxChunkBytes + 65_536, inflate) } catch { throw new Error('CONTENT_BATCH_TOO_LARGE') }
        bytes += n.encoded.byteLength
        nodes.push({ hash: n.hash, encoded, partition: 'public' })
      }
      const roots = rawRoots as unknown[]
      // Match publishContent and getContent: a valid node cannot be split across batches.
      const limit = nodes.length === 1 ? this.cas.maxChunkBytes + 65_536 : LOG_SERVICE_CONTENT_BATCH_BYTES
      if (bytes > limit) throw new Error('CONTENT_BATCH_TOO_LARGE')
      const known = new Set(nodes.map(n => n.hash))
      const rootHashes: string[] = []
      for (const r of roots) {
        if (typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) throw new Error('CONTENT_INVALID')
        if (!known.has(r) && (await this.#get<number>(LogStoreKeys.content(request.logId, r))) === null) throw new Error('CONTENT_ROOT_UNKNOWN')
        rootHashes.push(r)
      }
      // A guest's upload counts against the log's guest limits like a guest's fact: without it,
      // anyone a log lets write as a guest could store and retain content without bound
      if (guest !== undefined && (nodes.length > 0 || rootHashes.length > 0)) {
        const refused = this.#countGuestRequest(log, checked.signerHex, guest, guestNowMs)
        if (refused !== null && !refused.ok) throw new Error(`CONTENT_RATE_LIMITED:${refused.code}`)
      }
      if (nodes.length > 0) await this.cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
      for (const n of nodes) this.#put(LogStoreKeys.content(request.logId, n.hash), 1)
      await this.#retain(request.logId, rootHashes)
      return { stored: nodes.length }
    })
  }

  /**
   * The first node under `roots` the log does not hold as content (`putContent`), or null when it
   * holds them all. A root found whole is remembered (`contentComplete`): content is immutable and
   * retained for the log, so each root is walked once.
   */
  async #absentContent(logId: string, roots: readonly string[]): Promise<string | null> {
    for (const root of roots) {
      if ((await this.#get<number>(LogStoreKeys.contentComplete(logId, root))) !== null) continue
      const seen = new Set<string>([root])
      const todo = [root]
      while (todo.length > 0) {
        const hash = todo.pop()!
        const encoded = (await this.#get<number>(LogStoreKeys.content(logId, hash))) === null ? null : await this.cas.getRaw(hash, 'public')
        if (encoded === null) return hash
        for (const link of decodeCasNode(encoded).links) if (!seen.has(link)) { seen.add(link); todo.push(link) }
      }
      this.#put(LogStoreKeys.contentComplete(logId, root), 1)
    }
    return null
  }

  /**
   * Public content of a log by hash: the nodes held, and the hashes it does not hold. With
   * `encodings: ['deflate-raw']` a node stored compressed comes back as its compressed body
   * (`encodeCasBody`), which the caller inflates and hash-checks; the answer's byte budget counts
   * plain bytes either way.
   */
  getContent(
    logId: string,
    hashes: readonly string[],
    options?: { readonly encodings?: readonly string[] },
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    return this.#run(async () => {
      await this.#getLog(logId)
      if (!Array.isArray(hashes) || hashes.length > 4096) throw new Error('CONTENT_INVALID')
      const compression = acceptsDeflate(options) ? 'deflate-raw' : 'none'
      const nodes: TransferredCasNode[] = []
      const absent: string[] = []
      let bytes = 0, plainBytes = 0
      for (const hash of hashes) {
        if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) throw new Error('CONTENT_INVALID')
        const got = (await this.#get<number>(LogStoreKeys.content(logId, hash))) === null ? null : await this.cas.getTransferBody(hash, compression)
        if (got === null) {
          absent.push(hash)
          continue
        }
        if (nodes.length > 0 && (bytes + got.body.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES ||
          plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES)) break
        nodes.push({ hash, encoded: got.body, partition: 'public' })
        bytes += got.body.byteLength
        plainBytes += got.plainByteLength
      }
      return { nodes, absent }
    })
  }

  hasCasNode(hash: string): Promise<boolean> {
    return this.#run(async () => (await this.store.get(`cas/pub/${hash}`)) !== null || (await this.store.get(`cas/priv/${hash}`)) !== null)
  }

  // ── Live signals: ephemeral messages between a log's readers, relayed and never stored ──

  readonly #signalRings = new Map<string, SignalRing>()
  /**
   * Called with every signal relayed, so a host can push it to listeners it holds (hibernating
   * WebSockets, say) instead of their polling.
   */
  signalListener: ((logId: string, signal: RelayedSignal) => void) | null = null
  /**
   * Called after each authority fact settles, with the registers before and after it: an operator
   * serves what they name (a page host serves each branch's `releases`).
   */
  authorityListener: ((logId: string, change: AuthorityChange) => void) | null = null
  /** A log's current authority registers (an operator reads releases and routes from them). */
  async authorityRegisters(logId: string): Promise<AuthorityRegisters> {
    return (await this.#getLog(logId)).authority
  }

  #ring(logId: string): SignalRing {
    let ring = this.#signalRings.get(logId)
    if (ring === undefined) {
      ring = { id: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8))), seq: 0, items: [], waiters: new Set(), nonces: new Map() }
      this.#signalRings.set(logId, ring)
    }
    const cutoff = this.#now() - SIGNAL_TTL_MS
    while (ring.items.length > 0 && (ring.items.length > SIGNAL_RING_SIZE || ring.items[0]!.sentAtMs < cutoff)) ring.items.shift()
    for (const [nonce, at] of ring.nonces) if (at < this.#now() - REQUEST_FRESHNESS_MS) ring.nonces.delete(nonce)
    return ring
  }

  #canUseSignals(log: HostLogState, principalHex: string): boolean {
    if (this.#isSuspended(log, principalHex)) return false
    if (authorityAllows(log.authorityEval, principalHex, 'read', log.genesis.logId)) return true
    return log.authority.guestWrites?.who === 'anyone' && logSignalDomain(log.genesis)?.label === 'public'
  }

  /** A signed request to the relay: fresh, not replayed (nonces kept in memory only), and the signer may use signals. */
  async #checkSignalRequest(request: SignedHostRequest, action: 'signal' | 'signal_poll'): Promise<{ readonly signerHex: string; readonly ring: SignalRing }> {
    if (request === null || typeof request !== 'object' || request.action !== action) throw new Error('SIGNAL_REQUEST_INVALID')
    const log = await this.#getLog(request.logId)
    if (request.logId !== log.genesis.logId || !verifyHostRequestSignature(request)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!Number.isFinite(request.issuedAtMs) || Math.abs(this.#now() - request.issuedAtMs) > REQUEST_FRESHNESS_MS) throw new Error('SIGNAL_REQUEST_STALE')
    const signerHex = bytesToHex(request.signer)
    if (!this.#canUseSignals(log, signerHex)) throw new Error('SIGNAL_UNAUTHORIZED')
    const ring = this.#ring(request.logId)
    const nonceKey = `${signerHex}:${request.nonce}`
    if (ring.nonces.has(nonceKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
    ring.nonces.set(nonceKey, request.issuedAtMs)
    return { signerHex, ring }
  }

  /**
   * Relay a signal to the log's other readers (or to one of them, `to`). Signals are ephemeral: kept
   * in memory for at most `SIGNAL_TTL_MS`, never stored, lost on restart. A private log's
   * participants send them sealed under a key group (the service sees only ciphertext).
   */
  async sendSignal(
    request: SignedHostRequest<{ readonly topic: string; readonly payload: unknown; readonly to?: string | null }>,
  ): Promise<{ readonly ring: string; readonly seq: number }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal'))
    const body = request.body as { topic?: unknown; payload?: unknown; to?: unknown } | null
    const topic = body?.topic
    const to = body?.to ?? null
    if (typeof topic !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$/u.test(topic)) throw new Error('SIGNAL_TOPIC_INVALID')
    if (to !== null && (typeof to !== 'string' || !/^[0-9a-f]{64,4000}$/u.test(to))) throw new Error('SIGNAL_RECIPIENT_INVALID')
    if (encodeKernelCbor(body?.payload ?? null).byteLength > SIGNAL_MAX_BYTES) throw new Error('SIGNAL_TOO_LARGE')
    ring.seq += 1
    ring.items.push({ seq: ring.seq, from: signerHex, to: to, topic, payload: body?.payload ?? null, sentAtMs: this.#now() })
    if (ring.items.length > SIGNAL_RING_SIZE) ring.items.shift()
    for (const wake of ring.waiters) wake()
    try {
      this.signalListener?.(request.logId, ring.items[ring.items.length - 1]!)
    } catch {
      // A host's push failure is its own
    }
    return { ring: ring.id, seq: ring.seq }
  }

  /**
   * Operator: check a listener's signed `signal_poll` request (the first frame of a signal socket)
   * and answer the signals it has not seen. The host then pushes it the signals `signalListener`
   * reports that are addressed to it.
   */
  async authorizeSignalWatch(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
  ): Promise<{ readonly signerHex: string; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal_poll'))
    const body = (request.body ?? {}) as { ring?: unknown; after?: unknown }
    const after = body.ring === ring.id && typeof body.after === 'number' && Number.isSafeInteger(body.after) ? body.after : 0
    const signals = ring.items.filter(i => i.seq > after && i.from !== signerHex && (i.to === null || i.to === signerHex))
    return { signerHex, ring: ring.id, cursor: ring.seq, signals }
  }

  /** Operator: whether `principalHex` may still receive signals on `logId` (a host re-checks pushed listeners). */
  async canReadLog(logId: string, principalHex: string): Promise<boolean> {
    return this.#run(async () => this.#canUseSignals(await this.#getLog(logId), principalHex))
  }

  /**
   * Signals after `after` in ring `ring` (a different or absent ring: everything held), addressed
   * to everyone or to the caller, not sent by it. With `waitMs`, waits up to that long (at most
   * `SIGNAL_MAX_WAIT_MS`) for one to arrive.
   */
  async pollSignals(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number; readonly waitMs?: number }>,
  ): Promise<{ readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal_poll'))
    const body = (request.body ?? {}) as { ring?: unknown; after?: unknown; waitMs?: unknown }
    const after = body.ring === ring.id && typeof body.after === 'number' && Number.isSafeInteger(body.after) ? body.after : 0
    const waitMs = typeof body.waitMs === 'number' && body.waitMs > 0 ? Math.min(body.waitMs, SIGNAL_MAX_WAIT_MS) : 0
    const pick = () => this.#ring(request.logId).items.filter(i => i.seq > after && i.from !== signerHex && (i.to === null || i.to === signerHex))
    let got = pick()
    if (got.length === 0 && waitMs > 0) {
      await new Promise<void>(resolve => {
        const done = () => {
          clearTimeout(timer)
          ring.waiters.delete(done)
          resolve()
        }
        const timer = setTimeout(done, waitMs)
        ring.waiters.add(done)
      })
      got = pick()
    }
    return { ring: ring.id, cursor: Math.max(after, ring.seq), signals: got.map(({ seq, from, to, topic, payload, sentAtMs }) => ({ seq, from, to, topic, payload, sentAtMs })) }
  }
}

/** Relay admission and signal sealing use the same domain, even on a mixed public/private log. */
export function logSignalDomain(genesis: DomainLogGenesis): DomainSpec | undefined {
  return genesis.domains.find(d => d.isDefaultDomain) ?? genesis.domains[0]
}

interface SignalRing {
  readonly id: string
  seq: number
  readonly items: RelayedSignal[]
  readonly waiters: Set<() => void>
  readonly nonces: Map<string, number>
}

/** Signals a log's relay holds at most, and for how long. */
export const SIGNAL_RING_SIZE = 512

export const SIGNAL_TTL_MS = 120_000

/** Most bytes in one signal's payload (CBOR). */
export const SIGNAL_MAX_BYTES = 64 * 1024

/** The longest a poll waits for a signal. */
export const SIGNAL_MAX_WAIT_MS = 25_000

/**
 * The service methods a remote caller may use: each takes only public data and the caller's own
 * signed facts and requests. Service-internal methods (join attestations, retention, sweeping) are
 * left out; a host exposes them only to its own operator.
 */
export const LOG_SERVICE_METHODS = [
  'info',
  'openLog',
  'boot',
  'submitAuthorityFact',
  'selfAdmit',
  'storeLockboxes',
  'fetchLockbox',
  'listLockboxes',
  'lockboxPresence',
  'getGroupEpochInfo',
  'submitEntry',
  'getLatestCheckpoint',
  'publishCheckpoint',
  'pullAfter',
  'getStatement',
  'submitEntries',
  'reconcileUnsequenced',
  'getEntriesByFactIds',
  'registerSubscription',
  'updateSubscriptionTags',
  'deliverNotices',
  'ackNotices',
  'canNotify',
  'badNoticeStatus',
  'publishExportedView',
  'proveExportedViewLookup',
  'readExportedView',
  'proveGroupEpoch',
  'genesisOf',
  'takeoversOf',
  'noteTakeovers',
  'exportLog',
  'exportCasNodes',
  'abortExport',
  'beginAdoption',
  'adoptRecords',
  'adoptCasNodes',
  'completeAdoption',
  'abortAdoption',
  'beginRestore',
  'restoreRecords',
  'completeRestore',
  'abortRestore',
  'deleteLog',
  'hasCasNode',
  'putContent',
  'getContent',
  'sendSignal',
  'pollSignals',
] as const satisfies readonly (keyof LogService)[]

export type LogServiceMethod = (typeof LOG_SERVICE_METHODS)[number]

type AnyFunction = (...args: never[]) => unknown

/** A log service in process (`LogService`) or across a network (`connectLogService`). */
export type LogServiceApi = {
  readonly [K in LogServiceMethod]: LogService[K] extends AnyFunction
    ? (...args: Parameters<LogService[K]>) => ReturnType<LogService[K]> | Promise<Awaited<ReturnType<LogService[K]>>>
    : never
} & {
  /**
   * A pushed signal stream (a WebSocket to the service), when the connection offers one: sends the
   * signed `signal_poll` request, then calls `onSignals` for each batch until `signal` aborts or the
   * stream ends (resolving) or fails (rejecting). Without it, sessions long-poll `pollSignals`.
   */
  readonly watchSignals?: (
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ) => Promise<void>
}

export async function authorTimeOf(service: LogServiceApi, authorTimeMs: number | undefined): Promise<number> {
  return authorTimeMs ?? (await service.info()).nowMs
}

/**
 * A log's settlement mark: its sequencer epoch count and the sum of its domains' statement heights.
 * Every settled statement raises it, it survives a restart (both are stored), and every listener
 * of one notice hears the same mark.
 */
function logSettlementMark(log: HostLogState): string {
  let heights = 0
  for (const dom of log.domains.values()) heights += dom.tip?.height ?? 0
  return `${log.takeovers.length}-${heights}`
}
