import { evaluateNotaryAuthority, notaryTimeKey, signNotaryReceipt, verifyNotaryCheckpoint, validReceiptedEntry, signNotaryExportedView } from './log-notary.js'
import { bytesToHex, compareBytes, equalBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { vInt, vString, type ReferenceResult } from '@chronolog/datalog'
import { computeFactId, encodeKernelCbor, verifyEnvelopeOuter, validateDeclaredContent, encodeSignedFact, flowRulePermitsRead, verifyOuterNoticeHeader, verifySignedFact, type EncryptedFactEnvelope, type FactLabel, type NegentropyMessage, type OuterNoticeHeader, type SignedFact } from '@chronolog/kernel'
import { buildProllyTree, diffProllyTreeHashes, mutateProllyTree, proveProllyLookup, rangeProllyEntries, type ProllyKeyMode } from '@chronolog/prolly'
import {
  BYTES_STORE_CONDITIONAL_BATCH_LIMIT,
  ContentAddressedStore,
  MemoryBytesStore,
  decodeCasNode,
  plainCasTransferBody,
  type BytesStore,
  type BytesStoreEntry,
} from '@chronolog/records'
import { historyRetentionOf, applyAuthorityFact, AUTHORITY_DOMAIN, AuthorityRegisters, evaluateAuthority, signJoinAttestation, canonicalOrgGroups, validOrgGroups, MAX_ATTESTED_GROUPS, type JoinAttestation, verifyHostRequestSignature, effectiveRole, guestStanding, guestContentStanding, guestLimitsOf, canDecideDerivation, credentialOf, type HostRequestAction, type SignedHostRequest } from './datalog-authority.js'
import { RegisterRowOrder, registerRowAt, registerRowChanges, registerRowPath, registersFromRows } from './authority-index.js'
import { evaluateNotificationRules } from './notification-rules.js'
import { authorityAllows } from './log-authority-view.js'
import { declaredContent } from './log-programs.js'
import { encodeLogWire } from './log-wire.js'
import { NegentropyIndex } from './negentropy-index.js'
import type { AuthorityChange, DomainSpec, DomainLogGenesis, StoredLogEntry, NotaryCheckpoint, PullAfterResponse, BootRequest, BootCheckpoint, BootResponse, NoticeSubscription, DeliveredNotice, PublishedExportView, ExportedViewPage, ExportedViewLookupBundle, SubmitEntryResult, RestoreStep, RestoreProgress, RestorePage, TransferredCasNode, PendingEntry, RelayedSignal, LogServiceInfo, OpenLogParams, AuthorityFactResult } from './log-session-types.js'
import {
  type LogPrincipalIdentity,
  createLogIdentity,
  verifyBootAuthProof,
  type GroupLockbox,
  pseudonymHash,
} from './log-session-identity.js'
import { targetMatchesLog, computeGenesisLogId, authorityGenesisOf, AUTHORITY_SPEC } from './log-session-genesis.js'
import { MAX_LOCKBOX_PRESENCE, lockboxRecipientDigest, MAX_EXPORTED_VIEW_READ, EXPORTED_VIEW_PAGE_BYTES, RESTORE_PAGE_ENTRIES, DEFAULT_INGRESS_WINDOW_MS, MAX_FORK_RETAINED_ROOTS, REQUEST_FRESHNESS_MS, PULL_PAGE_ENTRIES, BOOT_DELTA_ENTRIES, SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, acceptsDeflate, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_CHANGED_SIGNAL } from './log-session-wire-limits.js'
import { LogStoreKeys, type StoredRestore, encodeRecord, decodeRecord, type StoredAuthority, type StoredRegisterRecord, type StoredRegisters, type StoredLogMeta } from './log-session-storage.js'
interface HostLogState {
  readonly genesis: DomainLogGenesis
  authority: AuthorityRegisters
  authorityEval: ReferenceResult
  /** The can-index root and the service's claim for it, at the latest authority statement. */
  authorityRoot: string
  /** Ingress events of the current rate window only. */
  ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  readonly subscriptions: Map<string, NoticeSubscription>
  deleted: boolean
}

/** A `submitEntries` call waiting in its domain's queue. */
interface SubmitWaiter {
  readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
  readonly resolve: (results: readonly SubmitEntryResult[]) => void
  readonly reject: (err: unknown) => void
}

/** The service timestamps signed facts, stores their receipts, and serves content, checkpoints, views and notices. Domain order is derived by readers; it is not assigned by a chain of commits. */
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
  readonly #casStore: BytesStore
  readonly cas: ContentAddressedStore

  /** Logs loaded from the store, by id. */
  readonly #logs = new Map<string, HostLogState>()
  /** The writes of the call in progress, committed together when it returns. */
  #tx: Map<string, Uint8Array | null> | null = null
  readonly #casTx = new Map<string, Uint8Array | null>()
  readonly #readNonces = new Map<string, number>()
  #pendingReadNonce: readonly [string, number] | null = null
  #queue: Promise<unknown> = Promise.resolve()
  #seq: number | null = null

  /** Wall clock that signed requests are checked against (not a log's logical clock). */
  readonly #now: () => number
  readonly #batchWindowMs: number
  /** Submits waiting to share a storage batch, by log and domain (`submitEntries`). */
  readonly #submitQueues = new Map<string, { waiters: SubmitWaiter[]; scheduled: boolean }>()
  /** When each log and domain last committed a batch (wall clock). */
  readonly #lastBatchAt = new Map<string, number>()
  readonly #suspendedAccount: ((logId: string, accountId: string) => boolean) | null
  readonly #prefetch: ((logId: string) => readonly string[] | undefined) | null

  constructor(options?: {
    readonly identity?: LogPrincipalIdentity
    readonly store?: BytesStore
    /** CAS bodies and per-log content markers; a separate store must support deletion for rollback. */
    readonly casStore?: BytesStore
    readonly now?: () => number
    /**
     * Accounts this service no longer serves on a log (say, an agent whose grant was revoked):
     * requests signed by their devices and writes they author are refused at once
     * (`PRINCIPAL_SUSPENDED`), before an administrator removes them on the log itself.
     */
    readonly suspendedAccount?: (logId: string, accountId: string) => boolean
    /** Group submits into storage batches under load (0: no delay). Each entry still has an independent receipt. */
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
    this.#casStore = options?.casStore ?? this.store
    if (this.#casStore !== this.store && !this.#casStore.delete && !this.#casStore.deleteMany) {
      throw new Error('LOG_SERVICE_CAS_STORE: a separate casStore must support delete or deleteMany for rollback')
    }
    this.cas = new ContentAddressedStore({ store: this.#casStore })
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
        if (this.#casTx.size === 0) await this.#commit(tx, this.store)
        else await this.#commitWithCas(tx)
        if (this.#pendingReadNonce !== null) this.#readNonces.set(...this.#pendingReadNonce)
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
        this.#pendingReadNonce = null
        this.#casTx.clear()
        this.#touched.clear()
      }
    })
    this.#queue = next.catch(() => undefined)
    return next
  }

  // Commit external markers and swept nodes only after validation. If either backing store
  // rejects the commit, restore the CAS records (immutable uploaded bodies can be collected).
  async #commitWithCas(tx: Map<string, Uint8Array | null>): Promise<void> {
    const before = new Map<string, Uint8Array | null>()
    for (const key of this.#casTx.keys()) before.set(key, await this.#casStore.get(key))
    try {
      await this.#commit(this.#casTx, this.#casStore)
      await this.#commit(tx, this.store)
    } catch (error) {
      await this.#commit(before, this.#casStore)
      throw error
    }
  }

  async #commit(tx: Map<string, Uint8Array | null>, store: BytesStore): Promise<void> {
    if (tx.size === 0) return
    const puts: BytesStoreEntry[] = []
    const dels: string[] = []
    for (const [key, value] of tx) {
      if (value === null) dels.push(key)
      else puts.push({ key, value })
    }
    if (puts.length > 0 && dels.length > 0 && store.conditionalBatch && tx.size <= BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      // Single-transaction atomic commit across mixed puts and deletes (e.g. deliverNotices, nonce GC)
      const sentinelKey = '__log_service_tx_sentinel__'
      const expected = await store.get(sentinelKey)
      const changes = [...tx.entries()].map(([key, value]) => ({ key, value }))
      const committed = await store.conditionalBatch({ key: sentinelKey, expected }, changes)
      if (!committed) throw new Error('LOG_SERVICE_TX_CONFLICT')
      return
    }
    // A call larger than one store batch (deleting or restoring a log) goes in batches, puts before
    // deletes: a log is marked deleted before its records go, and new records land before old ones leave
    for (let i = 0; i < puts.length; i += BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      const chunk = puts.slice(i, i + BYTES_STORE_CONDITIONAL_BATCH_LIMIT)
      if (store.putMany) await store.putMany(chunk)
      else for (const e of chunk) await store.put(e.key, e.value)
    }
    for (let i = 0; i < dels.length; i += BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      const chunk = dels.slice(i, i + BYTES_STORE_CONDITIONAL_BATCH_LIMIT)
      if (store.deleteMany) await store.deleteMany(chunk)
      else if (store.delete) for (const k of chunk) await store.delete(k)
    }
  }

  #tx_(store: BytesStore = this.store): Map<string, Uint8Array | null> {
    if (this.#tx === null) throw new Error('LOG_SERVICE_NO_CALL: a write outside a service call')
    return store === this.store ? this.#tx : this.#casTx
  }

  #put(key: string, value: unknown, store = this.store): void {
    this.#tx_(store).set(key, encodeRecord(value))
  }

  #del(key: string, store = this.store): void {
    this.#tx_(store).set(key, null)
  }

  async #getBytes(key: string, store = this.store): Promise<Uint8Array | null> {
    const pending = (store === this.store ? this.#tx : this.#casTx)?.get(key)
    if (pending !== undefined) return pending
    return store.get(key)
  }

  async #get<T>(key: string, store = this.store): Promise<T | null> {
    const bytes = await this.#getBytes(key, store)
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
    const meta: StoredLogMeta = { genesis: log.genesis, deleted: log.deleted }
    this.#put(LogStoreKeys.meta(log.genesis.logId), meta)
  }

  #saveAuthority(log: HostLogState): void {
    const auth: StoredAuthority = { root: log.authorityRoot }
    this.#put(LogStoreKeys.auth(log.genesis.logId), auth)
    this.#storedRegisters.set(log, this.#putRegisterRows(log.genesis.logId, this.#storedRegisters.get(log) ?? null, log.authority))
  }

  /** Registers each cached log's store rows hold (a log stored before this call writes only rows that changed). */
  readonly #storedRegisters = new WeakMap<HostLogState, StoredRegisters>()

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
      const payload = log === undefined ? null : { mark: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(12))) }
      try {
        this.signalListener(logId, { seq: ring.seq, from: this.identity.publicKeyHex, to: null, topic: LOG_CHANGED_SIGNAL, payload, sentAtMs: this.#now() })
      } catch {
        // A host's push failure is its own
      }
    }
  }

  /** A log, loaded from the store on first use. */
  async #getLog(logId: string): Promise<HostLogState> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (log === null || log.deleted) throw new Error(`LOG_NOT_FOUND:${logId}`)
    log.authorityEval = evaluateAuthority(authorityGenesisOf(log.genesis),log.authority,this.#now())
    return log
  }

  async #load(logId: string): Promise<HostLogState | null> {
    const meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
    // A deleted log keeps only its meta record: it is not found until restored (`beginRestore`)
    if (meta === null || meta.deleted) return null
    const [auth, ingress] = await Promise.all([
      this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
      this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
    ])
    if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
    const stored = await this.#readRegisterRows(logId)
    const genesis = meta.genesis
    const subscriptions = new Map<string, NoticeSubscription>()
    for (const e of await this.#scan(LogStoreKeys.subscriptions(logId))) {
      const sub = decodeRecord<NoticeSubscription>(e.value)
      subscriptions.set(sub.subscriptionId, sub)
    }
    const authority = stored.registers
    const log: HostLogState = {
      genesis,
      authority,
      // The evaluation the latest authority statement settled, at its time
      authorityEval: evaluateAuthority(authorityGenesisOf(genesis), authority, this.#now()),
      authorityRoot: auth.root,
      ingressEvents: ingress ?? [],
      subscriptions,
      deleted: meta.deleted,
    }
    this.#storedRegisters.set(log, stored)
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    return log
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

  /** The notary key pinned by genesis and the service clock. */
  info(): LogServiceInfo {
    return { notaryPublicKeyHex: this.identity.publicKeyHex, nowMs: this.#now() }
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
    if (genesis.notaryPublicKeyHex !== this.identity.publicKeyHex) {
      throw new Error('GENESIS_NOTARY_MISMATCH: the genesis names another notary')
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
      (await this.#getBytes(LogStoreKeys.restoring(genesis.logId))) !== null
    ) {
      throw new Error('LOG_EXISTS: a log with this genesis is already open or being restored')
    }
    const window = genesis.ingressRateLimit?.windowMs
    if (window !== undefined && (!Number.isSafeInteger(window) || window <= 0)) {
      throw new Error('INGRESS_WINDOW_INVALID: windowMs must be a positive integer')
    }
    const names = genesis.domains.map(d => d.domain)
    if (new Set(names).size !== names.length || names.includes(AUTHORITY_DOMAIN)) {
      throw new Error('GENESIS_DOMAINS_INVALID')
    }
    const retain = params.retain ?? []
    if (retain.length > 0 && genesis.origin === undefined) {
      throw new Error('RETAIN_NOT_A_FORK: only a fork retains roots when it opens')
    }
    if (retain.length > MAX_FORK_RETAINED_ROOTS || retain.some(h => !/^[0-9a-f]{64}$/u.test(h))) {
      throw new Error(`RETAIN_INVALID: at most ${MAX_FORK_RETAINED_ROOTS} root hashes`)
    }
    const logId = genesis.logId
    const createdAtMs = genesis.createdAtMs

    const registers = AuthorityRegisters.initial(authorityGenesisOf(genesis))
    const log: HostLogState = {
      genesis, authority: registers, authorityEval: evaluateAuthority(authorityGenesisOf(genesis), registers, createdAtMs),
      authorityRoot: '', subscriptions: new Map(), ingressEvents: [], deleted: false,
    }
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    this.#saveMeta(log)
    notaryTimeKey(genesis.watermarkLagMs)
    this.#saveNotaryAuthority(log)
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
   * the capability check). Mutation nonces survive a restart; read nonces last for this service's lifetime at most.
   */
  async #checkRequest(
    log: HostLogState,
    req: SignedHostRequest,
    action: HostRequestAction,
    need: string | null,
    readOnly = action === 'pull' || action === 'fetch_lockbox' || action === 'list_lockboxes' || action === 'lockbox_presence',
  ): Promise<{ readonly ok: true; readonly signerHex: string } | { readonly ok: false; readonly reason: string }> {
    if (req.action !== action || req.logId !== log.genesis.logId) return { ok: false, reason: 'REQUEST_MISMATCH' }
    if (!verifyHostRequestSignature(req)) return { ok: false, reason: 'REQUEST_SIGNATURE_INVALID' }
    const signerHex = bytesToHex(req.signer)
    if (this.#isSuspended(log, signerHex)) return { ok: false, reason: 'PRINCIPAL_SUSPENDED' }
    const nonceKey = `request:${log.genesis.logId}:${signerHex}:${req.nonce}`
    const fresh = await this.#checkFresh(nonceKey, req.issuedAtMs, readOnly)
    if (fresh !== null) return { ok: false, reason: `REQUEST_${fresh}` }
    if (need !== null && !authorityAllows(log.authorityEval, signerHex, need, log.genesis.logId)) {
      return { ok: false, reason: `REQUEST_UNAUTHORIZED:${need}` }
    }
    this.#useNonce(nonceKey, req.issuedAtMs, readOnly)
    return { ok: true, signerHex }
  }

  /** Whether the host suspended the account `principalHex` acts for on this log. */
  #isSuspended(log: HostLogState, principalHex: string): boolean {
    if (this.#suspendedAccount === null) return false
    const account = log.authority.accounts.get(principalHex) ?? log.authority.settledJoins.get(principalHex)
    return account !== undefined && this.#suspendedAccount(log.genesis.logId, account)
  }

  /** Refuse a stale or replayed proof, or a read we cannot remember without dropping a live nonce. */
  async #checkFresh(nonceKey: string, issuedAtMs: number, readOnly = false): Promise<'STALE' | 'REPLAYED' | 'NONCE_CAPACITY' | null> {
    const now = this.#now()
    if (!Number.isFinite(issuedAtMs) || Math.abs(now - issuedAtMs) > REQUEST_FRESHNESS_MS) return 'STALE'
    if (readOnly) {
      if ((this.#readNonces.get(nonceKey) ?? -Infinity) > now) return 'REPLAYED'
      if (this.#readNonces.size >= 8192) {
        for (const [key, expires] of this.#readNonces) if (expires <= now) this.#readNonces.delete(key)
        if (this.#readNonces.size >= 8192) return 'NONCE_CAPACITY'
      }
      return null
    }
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    let removed = 0
    for await (const e of this.store.iteratePrefix('nonce-expiry/', { before: LogStoreKeys.nonceExpiry(now, ''), limit: 64 })) {
      const staleAt = Number(e.key.slice('nonce-expiry/'.length, 'nonce-expiry/'.length + 15))
      if (staleAt >= now) break
      this.#del(e.key)
      this.#del(`nonce/${e.key.slice('nonce-expiry/'.length + 16)}`)
      if (++removed >= 64) break
    }
    const staleAt = await this.#get<number>(LogStoreKeys.nonce(nonceKey))
    if (staleAt === null) return null
    if (staleAt >= now) return 'REPLAYED'
    // If the bounded sweep did not reach this key, retire its old expiry before reusing it.
    this.#del(LogStoreKeys.nonceExpiry(staleAt, nonceKey))
    return null
  }

  #useNonce(nonceKey: string, issuedAtMs: number, readOnly = false): void {
    const staleAt = issuedAtMs + REQUEST_FRESHNESS_MS
    if (readOnly) {
      // Freshness includes the final millisecond; the nonce expires just after it.
      this.#pendingReadNonce = [nonceKey, staleAt + 1]
      return
    }
    this.#put(LogStoreKeys.nonce(nonceKey), staleAt)
    this.#put(LogStoreKeys.nonceExpiry(staleAt, nonceKey), 1)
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
      if (log.genesis.trustAxes.metadata === 'hardened' || options?.reader !== undefined) {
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

  #saveNotaryAuthority(log: HostLogState): void {
    log.authorityRoot = bytesToHex(sha256Sync(utf8(encodeLogWire(log.authority.toRecord()))))
    this.#saveAuthority(log)
  }

  #throughMs(genesis: DomainLogGenesis): number {
    return Math.max(0, this.#now() - (genesis.watermarkLagMs))
  }

  #receiptPrefix(logId: string, domain: string): string {
    return `${LogStoreKeys.log(logId)}r/${encodeURIComponent(domain)}/`
  }

  #receive(log: HostLogState, body: Omit<StoredLogEntry, 'receipt'>, receivedAtMs: number): StoredLogEntry {
    const logId = log.genesis.logId
    const receipt = signNotaryReceipt(this.identity, { logId, domain: body.domain, factId: body.factId, receivedAtMs })
    const entry = { ...body, receipt }
    const key = this.#receiptPrefix(logId, body.domain) + notaryTimeKey(receipt.receivedAtMs) + '-' + body.factId
    this.#put(key, entry)
    this.#put(LogStoreKeys.fact(logId, body.domain, body.factId), key)
    this.#appended.add(logId)
    return entry
  }

  #stripBody(key: string, entry: StoredLogEntry, pruned = false): void {
    const {publicFact, encryptedEnvelope, ...stub} = entry
    this.#put(key, pruned ? {...stub, pruned: true} : stub)
  }

  /** Authored order may invert a checkpoint, so only arrival domains may discard a replay body. */
  async #pruneBehindCheckpoint(log: HostLogState, domain: string, previous: NotaryCheckpoint): Promise<void> {
    const retention = historyRetentionOf(log.authority)
    if (retention.keep === 'all' || log.genesis.domains.find(d => d.domain === domain)?.order !== 'arrival') return
    const prefix = this.#receiptPrefix(log.genesis.logId, domain)
    const cutoff = Math.min(previous.throughMs, this.#now() - retention.minAgeMs)
    if (cutoff < 0) return
    const scan = this.store.iteratePrefix!.bind(this.store)
    let count = 0
    for await (const _ of scan(prefix, {limit: retention.minEntries})) if (++count >= retention.minEntries) break
    if (count < retention.minEntries) return
    const cursor = `${LogStoreKeys.log(log.genesis.logId)}pruned/${encodeURIComponent(domain)}`
    const after = await this.#get<string>(cursor)
    let last: string | undefined, visited = 0
    for await (const row of scan(prefix, after ? {after} : {})) {
      if (after && row.key <= after) continue
      const entry = decodeRecord<StoredLogEntry>(row.value)
      if (entry.receipt.receivedAtMs > cutoff) break
      const body = entry.publicFact ?? entry.encryptedEnvelope
      if (body && body.target.kind !== 'family') this.#stripBody(row.key,entry,true)
      last = row.key
      if (++visited === 256) break
    }
    if (last) this.#put(cursor,last)
  }

  async #received(logId: string, domain: string, factId: string): Promise<StoredLogEntry | null> {
    const key = await this.#get<string>(LogStoreKeys.fact(logId, domain, factId))
    return key === null ? null : this.#get<StoredLogEntry>(key)
  }

  async #notaryAuthority(log: Pick<HostLogState, 'genesis'>, time?: number) {
    const rows = await this.#scan(this.#receiptPrefix(log.genesis.logId, AUTHORITY_DOMAIN))
    return evaluateNotaryAuthority(log.genesis, rows.map(e => decodeRecord<StoredLogEntry>(e.value)), time)
  }

  async #notaryPage(log: HostLogState, domain: string, afterMs: number, afterFactId: string | undefined, limit: number) {
    const prefix = this.#receiptPrefix(log.genesis.logId, domain)
    const after = prefix + notaryTimeKey(afterMs) + '-' + (afterFactId ?? '')
    const entries: StoredLogEntry[] = []
    let more = false, size = 0
    for await (const row of this.store.iteratePrefix!(prefix, { after })) {
      if (row.key <= after) continue // A BytesStore may ignore the range hint.
      if (entries.length >= limit || (entries.length && size + row.value.length > LOG_BATCH_BYTES)) { more = true; break }
      entries.push(decodeRecord<StoredLogEntry>(row.value))
      size += row.value.length
    }
    return { entries, more, nextAfterFactId: entries.at(-1)?.factId, throughMs: this.#throughMs(log.genesis) }
  }

  async #submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: { readonly lockboxes?: readonly GroupLockbox[] },
  ): Promise<AuthorityFactResult> {
    const log = await this.#getLog(logId)
    const factId = computeFactId(fact)
    if (await this.#received(logId, AUTHORITY_DOMAIN, factId) !== null) {
      return { ok: false, code: 'DUPLICATE_FACT', reason: 'this authority fact is already settled' }
    }
    // A binding declares its module, imports, config and initial state: folds read them from here
    const absent = await this.#absentContent(logId, declaredContent(fact))
    if (absent !== null) {
      return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the fact declares content ${absent} the log does not hold; put it first (putContent)` }
    }
    const nowMs = this.#now()
    const genesis = authorityGenesisOf(log.genesis)
    // Time-dependent rules (attestation freshness, grant windows) read the authority clock now.
    const current = evaluateAuthority(genesis, log.authority, nowMs)
    const res = applyAuthorityFact(genesis, log.authority, current, fact, nowMs)
    if (!res.ok) return res
    const before = log.authority
      const checked = await this.#checkLockboxes(log, res.ok ? res.registers : log.authority, options?.lockboxes ?? [])
      if (!checked.ok) return { ok: false, code: 'LOCKBOX_REJECTED', reason: checked.reason }
      const entry = this.#receive(log, { domain: AUTHORITY_DOMAIN, label: 'public', factId, authorTime: fact.authorTime ?? 0, publicFact: fact }, nowMs)
      const state = await this.#notaryAuthority(log)
      log.authority = state.registers
      log.authorityEval = state.evaluation
      this.#saveNotaryAuthority(log)
      await this.#negentropy(logId,AUTHORITY_DOMAIN).insert({timestamp:entry.authorTime,id:entry.factId})
      for (const lb of checked.fresh) this.#putLockbox(log, lb)
    for (const id of log.authority.withdrawn) {
      if (before.withdrawn.has(id)) continue
      for (const { domain } of log.genesis.domains) {
        const key = await this.#get<string>(LogStoreKeys.fact(logId, domain, id))
        if (!key) continue
        const entry = await this.#get<StoredLogEntry>(key)
        if (entry) this.#stripBody(key, entry)
      }
    }
    let wakeups = 0
    for (const [group, g] of log.authority.groups) {
      const prior = before.groups.get(group)?.currentEpoch ?? 0
      if (g.currentEpoch > prior && prior > 0) wakeups += await this.#emitEpochRotation(log, group, g.currentEpoch)
    }
    try {
      this.authorityListener?.(logId, { before, after: log.authority, factId, receivedAtMs: entry.receipt.receivedAtMs })
    } catch {
      // The operator's listener never undoes a settled fact
    }
    return { ok: true, entry, authorityRoot: log.authorityRoot, factId, epochWakeups: wakeups }
  }

  async #emitEpochRotation(log: HostLogState, group: string, newEpoch: number): Promise<number> {
    let emitted = 0
    for (const sub of log.subscriptions.values()) {
      if (sub.group !== group) continue
      await this.#enqueueNotice(sub.subscriberHex, {
        layer: 1,
        kind: 'epoch_rotation',
        logId: log.genesis.logId,
        group,
        receivedAtMs: this.#now(),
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
    | { readonly ok: true; readonly entry: StoredLogEntry; readonly lockboxes: readonly GroupLockbox[] }
    | { readonly ok: false; readonly reason: string }
  > {
    return this.#run(async () => {
      const deviceHex = bytesToHex(params.joinFact.author)
      const res = await this.#submitAuthorityFact(logId, params.joinFact, params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) return { ok: false as const, reason: res.code }
      const log = await this.#getLog(logId)
      return { ok: true, entry: res.entry, lockboxes: await this.#lockboxesFor(log, deviceHex) }
    })
  }

  /** Serve genesis, eligible checkpoints, receipt deltas and, for authenticated members, their epoch lockboxes. */
  boot(request: BootRequest): Promise<BootResponse> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const prefetch = this.#prefetch?.(request.logId)

      const groupEpochs: Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }> = {}
      for (const [gName, gState] of log.authority.groups.entries()) {
        groupEpochs[gName] = { currentEpoch: gState.currentEpoch, minWriteEpoch: gState.minWriteEpoch }
      }

      let authenticated = false
      let principalHex: string | null = null

      if (request.authProof !== undefined) {
        if (!verifyBootAuthProof(request.logId, request.authProof)) {
          throw new Error('BOOT_AUTH_PROOF_INVALID')
        }
        // A boot proof is single-use and fresh: a captured one cannot be replayed
        const nonceKey = `boot:${request.logId}:${bytesToHex(request.authProof.principal)}:${request.authProof.nonce}`
        const fresh = await this.#checkFresh(nonceKey, request.authProof.issuedAtMs, true)
        if (fresh !== null) throw new Error(`BOOT_AUTH_PROOF_${fresh}`)
        this.#useNonce(nonceKey, request.authProof.issuedAtMs, true)
        const candidateHex = bytesToHex(request.authProof.principal)
        if (this.#isSuspended(log, candidateHex)) throw new Error('PRINCIPAL_SUSPENDED')
        if (authorityAllows(log.authorityEval, candidateHex, 'read', request.logId)) {
          authenticated = true
          principalHex = candidateHex
        }
      }

        const bestCheckpoints: Record<string, NotaryCheckpoint | null> = {}
        const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}
        const deltaAfter: Record<string, number> = {}
        for (const spec of [AUTHORITY_SPEC, ...log.genesis.domains]) {
          if (spec.label !== 'public' && !authenticated) continue
          const domain = spec.domain
          const cp = request.checkpoints === false || log.authority.approvalScope === 'every' ? null : await this.#get<NotaryCheckpoint>(this.#notaryCheckpointKey(request.logId, domain))
          const best = cp && (!request.trustedClaimers || request.trustedClaimers.has(bytesToHex(cp.notaryClaim.signer))) ? cp : null
          bestCheckpoints[domain] = best
          deltaAfter[domain] = Math.max(0, (request.knownTimes?.[domain] ?? 0) - (log.genesis.watermarkLagMs), best ? best.throughMs + 1 : 0)
          deltaEntries[domain] = (await this.#notaryPage(log, domain, deltaAfter[domain], undefined, BOOT_DELTA_ENTRIES)).entries
        }
        return { throughMs: this.#throughMs(log.genesis), authenticated, principalHex, genesis: log.genesis,
          bestCheckpoints, deltaEntries, deltaAfter, nowMs: this.#now(), groupEpochs, ...(prefetch ? { prefetch } : {}),
          lockboxes: principalHex ? await this.#lockboxesFor(log, principalHex) : [] }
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

  /** Notarize up to `SUBMIT_BATCH_ENTRIES` facts of one domain; a result per item. */
  submitEntries(
    logId: string,
    params: {
      readonly domain: string
      readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
    },
  ): Promise<readonly SubmitEntryResult[]> {
    if (params.items.length > SUBMIT_BATCH_ENTRIES) return Promise.reject(new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`))
    if (params.items.length === 0) return Promise.resolve([])
    // Coalesce durable writes while still signing a distinct receipt for each entry.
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

  /** Commit the waiting submits of one domain, up to a batch at a time. */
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
      // The rest go in the next batch, at once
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

  /** Check each item independently; retries reuse the stored receipt. */
  async #submitEntries(
    logId: string,
    domain: string,
    items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[],
  ): Promise<SubmitEntryResult[]> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (!log || log.deleted) return items.map(() => ({ ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }))
    const spec = log.genesis.domains.find(d => d.domain === domain)
    if (!spec || domain === AUTHORITY_DOMAIN) return items.map(() => ({ ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${domain} not found` }))
    if (items.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    const batch = new Map<string, PendingEntry>()
    const receivedAtMs = this.#now()
    log.authorityEval = evaluateAuthority(authorityGenesisOf(log.genesis),log.authority,receivedAtMs)
    const admitted: (SubmitEntryResult | PendingEntry)[] = []
    for (const item of items) admitted.push(await this.#admitEntry(log, logId, spec, { domain, ...item }, batch))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
      const entries = pending.map(p => this.#receive(log, { domain, label: p.label, factId: p.factId, authorTime: p.authorTime,
        ...(p.publicFact ? { publicFact: p.publicFact } : {}), ...(p.encryptedEnvelope ? { encryptedEnvelope: p.encryptedEnvelope } : {}) },receivedAtMs))
      for (const [i, entry] of entries.entries()) {
        await this.#negentropy(logId, domain).insert({timestamp:entry.authorTime, id:entry.factId})
        await this.#dispatchNoticesForEntry(log, entry, pending[i]!.outerNoticeHeader, pending[i]!.senderHex, entry.receipt.receivedAtMs)
      }
      return admitted.map(a => 'pendingIndex' in a ? { ok: true, entry: entries[a.pendingIndex]! } : a)
  }

  /**
   * A fact's guest standing (`guestStanding`) under the latest authority: every command part's
   * topic open to guests, and nothing else in it (no upgrade, no authority assertion but its credential).
   */
  async #guestOf(log: HostLogState, domain: string, fact: SignedFact): Promise<{ readonly account: string | null } | undefined> {
    if (log.authority.guestWrites === null) return undefined
    const genesis = authorityGenesisOf(log.genesis)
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
      standing = guestStanding(genesis, log.authority, fact, part.topic, this.#now())
      if (standing === undefined) return undefined
    }
    if (claimIntentIds.length > 0 && !canDecideDerivation(genesis, log.authority, bytesToHex(fact.author), { fact, timeMs: this.#now() })) {
      return undefined
    }
    if (standing === undefined && claimIntentIds.length > 0 && claimIntentIds.every((id): id is string => id !== null)) {
      // Deferred execution-claim-only fact from a guest writer (`attest: 'deferred'`):
      // ONLY accepted when EVERY claim names a settled command fact authored by THIS SAME guest!
      const senderHex = bytesToHex(fact.author)
      for (const intentId of claimIntentIds) {
        const prior = await this.#received(log.genesis.logId, domain, intentId)
        if (prior?.publicFact === undefined || bytesToHex(prior.publicFact.author) !== senderHex) return undefined
      }
      const c = credentialOf(fact)
      standing = guestContentStanding(genesis, log.authority, senderHex, c, this.#now())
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
    spec: DomainSpec,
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
    if (label !== spec.label) {
      return { ok: false, code: 'UNAUTHORIZED', reason: `Domain ${params.domain} holds label ${spec.label}, not ${label}` }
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
      const entry = await this.#received(logId, params.domain, factId)
      if (entry !== null) return { ok: true, entry }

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

    const nowMs = this.#now()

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

  #notaryCheckpointKey(logId: string, domain: string): string { return `${LogStoreKeys.log(logId)}cp/${encodeURIComponent(domain)}` }

  getLatestCheckpoint(logId: string, domain: string): Promise<BootCheckpoint | null> {
    return this.#run(async () => {
      await this.#getLog(logId)
      return this.#get<NotaryCheckpoint>(this.#notaryCheckpointKey(logId, domain))
    })
  }

  /** Publish a signed checkpoint if its publisher is authorized at the cut and on the current log. */
  publishCheckpoint(
    logId: string,
    params: NotaryCheckpoint & { readonly domain: string },
  ): Promise<BootCheckpoint> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const bundle = params.bundle
      if (bundle !== undefined) {
        const roots: unknown = bundle.roots
        const refs: unknown = bundle.refs
        if (!Array.isArray(roots) || !Array.isArray(refs) || roots.length === 0 || roots.length > 256 || refs.length !== roots.length
          || roots.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) || JSON.stringify(refs).length > 256 * 1024) {
          throw new Error('CHECKPOINT_BUNDLE_INVALID')
        }
        for (const r of roots as string[]) {
          if ((await this.#get<number>(LogStoreKeys.content(logId, r), this.#casStore)) === null) throw new Error('CHECKPOINT_BUNDLE_UNKNOWN: put the bundle as content first')
        }
      }
        const claim = params.notaryClaim
        if (!log.genesis.domains.some(d => d.domain === params.domain) || !verifyNotaryCheckpoint(claim) || claim.domain !== params.domain || claim.logId !== logId || claim.stateRoot !== params.stateRoot || claim.throughMs !== params.throughMs || claim.authorityThroughMs !== params.authorityThroughMs || claim.throughMs !== claim.authorityThroughMs || claim.throughMs > this.#throughMs(log.genesis)) throw new Error('CHECKPOINT_CLAIM_INVALID')
        const signer = bytesToHex(claim.signer)
        const at = await this.#notaryAuthority(log, claim.authorityThroughMs)
        if (![at.registers, log.authority].every(r => ['owner', 'admin'].includes(effectiveRole(r, log.genesis, signer) ?? ''))) throw new Error('CHECKPOINT_CLAIM_UNAUTHORIZED')
        const cp: NotaryCheckpoint = { throughMs: claim.throughMs, authorityThroughMs: claim.authorityThroughMs, stateRoot: claim.stateRoot, notaryClaim: claim, ...(bundle ? { bundle } : {}) }
        const key = this.#notaryCheckpointKey(logId, params.domain)
        const prev = await this.#get<NotaryCheckpoint>(key)
        if (!prev || cp.throughMs >= prev.throughMs) {
          this.#put(key, cp)
          if (prev && cp.throughMs > prev.throughMs) await this.#pruneBehindCheckpoint(log,params.domain,prev)
        }
        await this.#retain(logId, [cp.stateRoot, ...(bundle?.roots ?? [])])
        return cp
    })
  }

  pullAfter(
    logId: string,
    domain: string,
    afterMs: number,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
      readonly afterFactId?: string
      readonly limit?: number
    },
  ): Promise<PullAfterResponse> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = [AUTHORITY_SPEC,...log.genesis.domains].find(d=>d.domain===domain)
      const spec = dom
      if (!spec) throw new Error(`UNKNOWN_DOMAIN:${domain}`)

      if (spec.label !== 'public' || options?.reader !== undefined) {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }

      const limit = Math.max(1, Math.min(PULL_PAGE_ENTRIES, Math.floor(options?.limit ?? PULL_PAGE_ENTRIES)))
      return this.#notaryPage(log, domain, afterMs, options?.afterFactId, limit)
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
      const dom = [AUTHORITY_SPEC,...log.genesis.domains].find(d=>d.domain===domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.label !== 'public' || options?.reader !== undefined) {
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
      const dom = [AUTHORITY_SPEC,...log.genesis.domains].find(d=>d.domain===domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.label !== 'public' || options?.reader !== undefined) {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      const out: StoredLogEntry[] = []
      for (const id of factIds) {
        const e = await this.#received(logId, domain, id)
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
            receivedAtMs: entry.receipt.receivedAtMs,
          })
          deliveredLayer2 = true
        }
      }

      if (sub.layer1Wakeups && (!deliveredLayer2 || hardened)) {
        await this.#enqueueNotice(sub.subscriberHex, {
          layer: 1,
          kind: 'receipt',
          logId: log.genesis.logId,
          group: entry.label,
          receivedAtMs: entry.receipt.receivedAtMs,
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
      return this.#canNotifyAt(log, group, senderHex, this.#now())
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
      const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, this.#now(), senderHex)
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
      const checked = await this.#checkRequest(log, request, 'publish_export', 'bind')
      if (!checked.ok) throw new Error(checked.reason)
      const { domain, viewName } = request.body
      const dom = [AUTHORITY_SPEC,...log.genesis.domains].find(d=>d.domain===domain)
      if (!dom || domain === AUTHORITY_DOMAIN) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      const nowMs = this.#now()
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

      const cutTimeMs = nowMs
      const key = LogStoreKeys.view(logId, viewName, cutTimeMs)
      const existing = await this.#get<PublishedExportView>(key)
      if (existing) {
        if (existing.viewRoot === viewRoot && existing.domain === domain) return existing
        throw Object.assign(new Error('EXPORT_CUT_CONFLICT: retry after this millisecond'), { retryable: true })
      }
      const cut = signNotaryExportedView(this.identity, {logId, domain, viewName, cutTimeMs, viewRoot})
      const published: PublishedExportView = {logId, domain, viewName, cutTimeMs, viewRoot, keyMode, cut}
      this.#put(key, published)
      this.#put(LogStoreKeys.latestView(logId, viewName), cutTimeMs)
      // Push-deliver notice to all target subscribers listening on `export:<viewName>`
      const exportGroup = `export:${viewName}`
      for (const sub of log.subscriptions.values()) {
        if (sub.group === exportGroup) {
          await this.#enqueueNotice(sub.subscriberHex, { layer: 1, kind: 'receipt', logId, group: exportGroup, receivedAtMs: cutTimeMs })
        }
      }
      return published
    })
  }

  proveExportedViewLookup(
    logId: string,
    viewName: string,
    key: Uint8Array,
    cutTimeMs?: number,
  ): Promise<ExportedViewLookupBundle> {
    return this.#run(async () => {
      await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, cutTimeMs)
      const proof = await proveProllyLookup(this.cas, view.viewRoot, key)
      return { ...view, proof }
    })
  }

  /**
   * A page of an `order-keyed` exported view at a cut (the latest by default, or `cutTimeMs`), with
   * the statement settling it: its entries in key order after `after`, or with `since` only those
   * that changed since the cut at that height (O(changed) to find). What a target needs to import a
   * delegation view, and to follow it. Public, as lookups of the view are.
   */
  readExportedView(
    logId: string,
    viewName: string,
    options: { readonly cutTimeMs?: number; readonly since?: number; readonly after?: Uint8Array; readonly limit?: number } = {},
  ): Promise<ExportedViewPage> {
    return this.#run(async () => {
      await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, options.cutTimeMs)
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
      return { ...view, entries, next: more && entries.length > 0 ? entries[entries.length - 1]!.key : null }
    })
  }

  async #exportedView(logId: string, viewName: string, cutTimeMs: number | undefined): Promise<PublishedExportView> {
    const time = cutTimeMs ?? (await this.#get<number>(LogStoreKeys.latestView(logId, viewName)))
    if (time === null) throw new Error(`EXPORT_VIEW_NOT_FOUND:${viewName}`)
    const view = await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, time))
    if (!view) throw new Error(`EXPORT_VIEW_TIME_NOT_FOUND:${viewName}@${time}`)
    return view
  }

  /** A log's genesis: anyone checks it against the log id with `computeGenesisLogId`. */
  genesisOf(logId: string): Promise<DomainLogGenesis> {
    return this.#run(async () => (await this.#getLog(logId)).genesis)
  }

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
    const counts: Record<string,number> = {}
    for (const {domain} of [AUTHORITY_SPEC, ...genesis.domains]) counts[domain] = (await this.#scan(this.#receiptPrefix(genesis.logId,domain))).length
    return counts
  }

  beginRestore(params: {
    readonly genesis: DomainLogGenesis
    readonly request: SignedHostRequest<{ readonly step: RestoreStep }>
  }): Promise<RestoreProgress> {
    return this.#run(async () => {
      const { genesis } = params
      const logId = genesis.logId
      if (genesis.v !== 1 || computeGenesisLogId(genesis) !== logId) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
      if (genesis.notaryPublicKeyHex !== this.identity.publicKeyHex) throw new Error('RESTORE_NOT_NOTARY')
      await this.#checkRestoreRequest(logId, params.request, 'begin')
      const existing = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (existing !== null) {
        return this.#restoreProgress(existing.genesis)
      }
      const meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
      const cached = this.#logs.get(logId)
      if ((meta !== null && !meta.deleted) || (cached !== undefined && !cached.deleted)) {
        throw new Error('LOG_EXISTS: this service holds the log')
      }
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE')
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key !== LogStoreKeys.meta(logId)) throw new Error('RESTORE_STORE_NOT_EMPTY: records of the log remain here')
      }
      this.#put(LogStoreKeys.restoring(logId), {genesis} satisfies StoredRestore)
      return this.#restoreProgress(genesis)
    })
  }

  /** Verify every presented receipt and body before staging; repeating a page is idempotent. */
  restoreRecords(logId: string, page: RestorePage, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<RestoreProgress> {
    return this.#run(async () => {
      await this.#checkRestoreRequest(logId,request,'records')
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (!staged) throw new Error('RESTORE_NOT_BEGUN')
      const spec = [AUTHORITY_SPEC,...staged.genesis.domains].find(d=>d.domain===page.domain)
      if (!spec || page.entries.length > RESTORE_PAGE_ENTRIES) throw new Error('RESTORE_PAGE_INVALID')
      for (const entry of page.entries) {
        if (!validReceiptedEntry(staged.genesis,spec,entry)) throw new Error('RESTORE_ENTRY_INVALID')
        const existing = await this.#received(logId,page.domain,entry.factId)
        if (existing) {
          if (existing.receipt.receivedAtMs !== entry.receipt.receivedAtMs) throw new Error('RESTORE_RECEIPT_CONFLICT')
          continue
        }
        const key = this.#receiptPrefix(logId,page.domain) + notaryTimeKey(entry.receipt.receivedAtMs) + '-' + entry.factId
        this.#put(key,entry)
        this.#put(LogStoreKeys.fact(logId,page.domain,entry.factId),key)
        await this.#negentropy(logId,page.domain).insert({timestamp:entry.authorTime,id:entry.factId})
      }
      return this.#restoreProgress(staged.genesis)
    })
  }

  completeRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: call beginRestore first')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'complete')
      const { genesis } = staged
      const state = await this.#notaryAuthority({genesis})
      if (!authorityAllows(state.evaluation, signerHex, 'admin', logId)) {
        throw new Error('RESTORE_UNAUTHORIZED: only an admin of the restored log opens it')
      }
      for (const {domain} of genesis.domains) {
        for (const row of await this.#scan(this.#receiptPrefix(logId,domain))) {
          const entry = decodeRecord<StoredLogEntry>(row.value)
          if (state.registers.withdrawn.has(entry.factId)) this.#stripBody(row.key,entry)
          else if (!entry.publicFact && !entry.encryptedEnvelope) throw new Error('RESTORE_ENTRY_INVALID')
        }
      }
      this.#put(LogStoreKeys.meta(logId),{genesis,deleted:false} satisfies StoredLogMeta)
      this.#put(LogStoreKeys.auth(logId),{root: bytesToHex(sha256Sync(utf8(encodeLogWire(state.registers.toRecord()))))})
      this.#putRegisterRows(logId,null,state.registers)
      this.#logs.delete(logId)
      this.#del(LogStoreKeys.restoring(logId))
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
        const state = await this.#notaryAuthority(staged)
        if (!authorityAllows(state.evaluation,signerHex,'admin',logId)) {
          throw new Error('RESTORE_UNAUTHORIZED')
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
    if (!this.#casStore.iteratePrefix) return { sweptNodes: 0, retainedNodes: reachable.size }
    for await (const { key } of this.#casStore.iteratePrefix('cas/')) {
      const hash = key.slice(key.lastIndexOf('/') + 1)
      if (reachable.has(hash)) retainedNodes += 1
      else toDelete.push(key)
    }
    for (const k of toDelete) this.#del(k, this.#casStore)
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
      if (this.#casStore !== this.store && this.#casStore.iteratePrefix) {
        for (const prefix of [LogStoreKeys.content(logId, ''), LogStoreKeys.contentComplete(logId, '')]) {
          for await (const { key } of this.#casStore.iteratePrefix(prefix)) this.#del(key, this.#casStore)
        }
      }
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
        guestNowMs = this.#now()
        guest = guestContentStanding(authorityGenesisOf(log.genesis), log.authority, checked.signerHex, rawCredential, guestNowMs)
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
        if (!known.has(r) && (await this.#get<number>(LogStoreKeys.content(request.logId, r), this.#casStore)) === null) throw new Error('CONTENT_ROOT_UNKNOWN')
        rootHashes.push(r)
      }
      // A guest's upload counts against the log's guest limits like a guest's fact: without it,
      // anyone a log lets write as a guest could store and retain content without bound
      if (guest !== undefined && (nodes.length > 0 || rootHashes.length > 0)) {
        const refused = this.#countGuestRequest(log, checked.signerHex, guest, guestNowMs)
        if (refused !== null && !refused.ok) throw new Error(`CONTENT_RATE_LIMITED:${refused.code}`)
      }
      if (nodes.length > 0) await this.cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
      for (const n of nodes) this.#put(LogStoreKeys.content(request.logId, n.hash), 1, this.#casStore)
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
      if ((await this.#get<number>(LogStoreKeys.contentComplete(logId, root), this.#casStore)) !== null) continue
      const seen = new Set<string>([root])
      const todo = [root]
      while (todo.length > 0) {
        const hash = todo.pop()!
        const encoded = (await this.#get<number>(LogStoreKeys.content(logId, hash), this.#casStore)) === null ? null : await this.cas.getRaw(hash, 'public')
        if (encoded === null) return hash
        for (const link of decodeCasNode(encoded).links) if (!seen.has(link)) { seen.add(link); todo.push(link) }
      }
      this.#put(LogStoreKeys.contentComplete(logId, root), 1, this.#casStore)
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
        const got = (await this.#get<number>(LogStoreKeys.content(logId, hash), this.#casStore)) === null ? null : await this.cas.getTransferBody(hash, compression)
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
    return this.#run(async () => (await this.#casStore.get(`cas/pub/${hash}`)) !== null || (await this.#casStore.get(`cas/priv/${hash}`)) !== null)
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

  #canUseSignals(log: HostLogState, principalHex: string, action: 'signal' | 'signal_poll'): boolean {
    if (this.#isSuspended(log, principalHex)) return false
    if (authorityAllows(log.authorityEval, principalHex, 'read', log.genesis.logId)) return true
    return (action === 'signal_poll' || log.authority.guestWrites?.who === 'anyone') && logSignalDomain(log.genesis)?.label === 'public'
  }

  /** A signed request to the relay: fresh, not replayed (nonces kept in memory only), and the signer may use signals. */
  async #checkSignalRequest(request: SignedHostRequest, action: 'signal' | 'signal_poll'): Promise<{ readonly signerHex: string; readonly ring: SignalRing }> {
    if (request === null || typeof request !== 'object' || request.action !== action) throw new Error('SIGNAL_REQUEST_INVALID')
    const log = await this.#getLog(request.logId)
    if (request.logId !== log.genesis.logId || !verifyHostRequestSignature(request)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!Number.isFinite(request.issuedAtMs) || Math.abs(this.#now() - request.issuedAtMs) > REQUEST_FRESHNESS_MS) throw new Error('SIGNAL_REQUEST_STALE')
    const signerHex = bytesToHex(request.signer)
    if (!this.#canUseSignals(log, signerHex, action)) throw new Error('SIGNAL_UNAUTHORIZED')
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
    return this.#run(async () => this.#canUseSignals(await this.#getLog(logId), principalHex, 'signal_poll'))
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
  'genesisOf',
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
