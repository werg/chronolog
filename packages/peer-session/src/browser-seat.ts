/**
 * Browser & Worker committee seat safety primitives (`NATIVE.md` §3):
 *
 * - `IndexedDbStepJournal`: strict-durability (`durability: 'strict'`) IndexedDB-backed
 *   `ProtocolStepJournal` wrapper so every vote/batch commit is flushed to durable storage before
 *   any network frame is emitted.
 * - `MemoryStrictStepJournal`: in-memory strict-durability `ProtocolStepJournal` wrapper for tests,
 *   ephemeral Workers, and deterministic harnesses.
 * - `acquireSingleTabSeatLock`: Web Locks API (`navigator.locks`) exclusive single-tab voting guard
 *   with an injectable lock provider so two tabs can never race to vote under one seat key.
 * - `checkPersistentSeatStorage`: `navigator.storage.persist()` check with structured warnings and
 *   an explicit backup-restore equivocation warning.
 * - `SeatKeyVault`: isolated ML-DSA-65 seat signing key generated inside and co-located with the
 *   journal's store (never the person's or session's key), so evicting the store destroys the key
 *   with the journal rather than allowing silent equivocation.
 */
import { bytesToHex, equalBytes, hexToBytes, principalIdHexSync, type PrincipalId, type StepName } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { ProtocolStepJournal, type LastSigned, type SignedThere, type SigningPlace } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore, type BytesStore, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from '@chronolog/records'

const HEX64 = /^[0-9a-f]{64}$/u
const HEX_PUBKEY = /^[0-9a-f]{3904}$/u
const SEAT_SEED_BYTES = 32
const SEAT_STORE_NAME = 'seat-journal'
const SEAT_DB_PREFIX = 'chronolog-seat:'
const SEAT_DB_VERSION = 1

export const BACKUP_RESTORE_EQUIVOCATION_WARNING =
  'Restoring a browser profile or OS backup rolls back the seat journal while retaining the seat key, which can cause double-voting (equivocation). Exclude this seat store from backups.'

/** Structural surface of Chronolog's `ProtocolStepJournal` (avoids nominal `#private` constraints). */
export type ProtocolStepJournalLike = Pick<
  ProtocolStepJournal,
  | 'isOf'
  | 'lost'
  | 'lose'
  | 'failed'
  | 'assertCurrent'
  | 'get'
  | 'countPrefix'
  | 'entries'
  | 'stage'
  | 'write'
  | 'sign'
  | 'last'
  | 'lastUnder'
  | 'settled'
  | 'initializeCore'
  | 'recoverCore'
  | 'persistCore'
>

// ============================================================================
// 1. Minimal Injectable IndexedDB Adapter (durability: 'strict')
// ============================================================================

/** Minimal request shape matching `IDBRequest` (injectable for Node/Worker tests). */
export interface StrictIdbRequestLike<T = unknown> {
  readonly result: T
  readonly error: Error | null
  onsuccess: ((ev: unknown) => void) | null
  onerror: ((ev: unknown) => void) | null
}

/** Minimal object-store shape matching `IDBObjectStore`. */
export interface StrictIdbObjectStoreLike {
  get(key: string): StrictIdbRequestLike<unknown>
  put(value: Uint8Array, key: string): StrictIdbRequestLike<unknown>
  delete(key: string): StrictIdbRequestLike<unknown>
  getAllKeys(): StrictIdbRequestLike<readonly unknown[]>
}

/** Minimal transaction shape matching `IDBTransaction`. */
export interface StrictIdbTransactionLike {
  objectStore(name: string): StrictIdbObjectStoreLike
  abort(): void
  readonly error: Error | null
  oncomplete: ((ev: unknown) => void) | null
  onerror: ((ev: unknown) => void) | null
  onabort: ((ev: unknown) => void) | null
}

/** Minimal database shape matching `IDBDatabase`. */
export interface StrictIdbDatabaseLike {
  readonly objectStoreNames: { contains(name: string): boolean }
  createObjectStore(name: string): unknown
  transaction(storeNames: string | readonly string[], mode: 'readonly' | 'readwrite', options?: { readonly durability?: 'default' | 'strict' | 'relaxed' }): StrictIdbTransactionLike
  close(): void
}

/** Minimal open-request shape matching `IDBOpenDBRequest`. */
export interface StrictIdbOpenRequestLike extends StrictIdbRequestLike<StrictIdbDatabaseLike> {
  onupgradeneeded: ((ev: unknown) => void) | null
  onblocked: ((ev: unknown) => void) | null
}

/** Minimal factory shape matching `IDBFactory` (`globalThis.indexedDB`). */
export interface StrictIdbFactoryLike {
  open(name: string, version?: number): StrictIdbOpenRequestLike
  deleteDatabase?(name: string): StrictIdbRequestLike<unknown>
}

function idbRequest<T>(req: StrictIdbRequestLike<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => { resolve(req.result) }
    req.onerror = () => { reject(req.error ?? new Error('SEAT_IDB_REQUEST_FAILED')) }
  })
}

function copyBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.byteLength)
  out.set(bytes)
  return out
}

function toBytes(value: unknown): Uint8Array | null {
  if (value === undefined || value === null) return null
  if (value instanceof Uint8Array) return copyBytes(value)
  if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0))
  return null
}

/**
 * Dedicated `BytesStore` over IndexedDB that ALWAYS opens write transactions with
 * `{ durability: 'strict' }` and serializes operations to guarantee atomic conditional batches.
 */
export class StrictIndexedDbBytesStore implements BytesStore {
  readonly #db: StrictIdbDatabaseLike
  readonly databaseName: string
  #queue: Promise<void> = Promise.resolve()
  #closed = false
  #strictTxCount = 0

  private constructor(db: StrictIdbDatabaseLike, databaseName: string) {
    this.#db = db
    this.databaseName = databaseName
  }

  static open(name: string, factory?: StrictIdbFactoryLike): Promise<StrictIndexedDbBytesStore> {
    const idb = factory ?? (globalThis as { indexedDB?: StrictIdbFactoryLike }).indexedDB
    if (idb === undefined || typeof idb.open !== 'function') {
      return Promise.reject(new Error('SEAT_STORAGE_INDEXEDDB_UNSUPPORTED'))
    }
    const databaseName = name.startsWith(SEAT_DB_PREFIX) ? name : SEAT_DB_PREFIX + name
    return new Promise((resolve, reject) => {
      const req = idb.open(databaseName, SEAT_DB_VERSION)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(SEAT_STORE_NAME)) db.createObjectStore(SEAT_STORE_NAME)
      }
      req.onblocked = () => { reject(new Error('SEAT_STORAGE_INDEXEDDB_BLOCKED')) }
      req.onerror = () => { reject(req.error ?? new Error('SEAT_STORAGE_INDEXEDDB_OPEN_FAILED')) }
      req.onsuccess = () => { resolve(new StrictIndexedDbBytesStore(req.result, databaseName)) }
    })
  }

  /** Number of strict-durability IndexedDB write transactions committed by this store. */
  get strictWriteTransactions(): number { return this.#strictTxCount }

  #assertOpen(): void {
    if (this.#closed) throw new Error('SEAT_STORAGE_CLOSED')
  }

  #enqueue<T>(run: () => Promise<T>): Promise<T> {
    const next = this.#queue.then(() => {
      this.#assertOpen()
      return run()
    })
    this.#queue = next.then(() => undefined, () => undefined)
    return next
  }

  async get(key: string): Promise<Uint8Array | null> {
    this.#assertOpen()
    const tx = this.#db.transaction([SEAT_STORE_NAME], 'readonly')
    const val = await idbRequest(tx.objectStore(SEAT_STORE_NAME).get(key))
    return toBytes(val)
  }

  async put(key: string, bytes: Uint8Array, options?: BytesStoreWriteOptions): Promise<void> {
    if (options?.durability === 'relaxed') throw new Error('SEAT_STORAGE_STRICT_DURABILITY_REQUIRED')
    const snapshot = copyBytes(bytes)
    await this.#enqueue(() => this.#strictWrite(store => {
      store.put(snapshot, key)
      return true
    }))
  }

  async delete(key: string, options?: BytesStoreWriteOptions): Promise<void> {
    if (options?.durability === 'relaxed') throw new Error('SEAT_STORAGE_STRICT_DURABILITY_REQUIRED')
    await this.#enqueue(() => this.#strictWrite(store => {
      store.delete(key)
      return true
    }))
  }

  async keys(prefix?: string): Promise<readonly string[]> {
    this.#assertOpen()
    const tx = this.#db.transaction([SEAT_STORE_NAME], 'readonly')
    const rawKeys = await idbRequest(tx.objectStore(SEAT_STORE_NAME).getAllKeys())
    const out: string[] = []
    for (const k of rawKeys) {
      if (typeof k === 'string' && (prefix === undefined || k.startsWith(prefix))) out.push(k)
    }
    return out.sort()
  }

  async conditionalBatch(
    condition: BytesStoreCondition | null,
    changes: readonly BytesStoreMutation[],
    options?: BytesStoreWriteOptions,
  ): Promise<boolean> {
    if (options?.durability === 'relaxed') throw new Error('SEAT_STORAGE_STRICT_DURABILITY_REQUIRED')
    const expected = condition === null || condition.expected === null ? null : copyBytes(condition.expected)
    const staged = changes.map(c => ({ key: c.key, value: c.value === null ? null : copyBytes(c.value) }))
    return this.#enqueue(async () => {
      const tx = this.#db.transaction([SEAT_STORE_NAME], 'readwrite', { durability: 'strict' })
      const store = tx.objectStore(SEAT_STORE_NAME)
      let committed = false
      const done = new Promise<boolean>((resolve, reject) => {
        tx.oncomplete = () => {
          if (committed) this.#strictTxCount++
          resolve(committed)
        }
        tx.onerror = () => { reject(tx.error ?? new Error('SEAT_STORAGE_TX_FAILED')) }
        tx.onabort = () => {
          if (!committed) resolve(false)
          else reject(tx.error ?? new Error('SEAT_STORAGE_TX_ABORTED'))
        }
      })
      if (condition !== null) {
        const current = toBytes(await idbRequest(store.get(condition.key)))
        const matches = expected === null ? current === null : current !== null && equalBytes(current, expected)
        if (!matches) {
          tx.abort()
          return await done
        }
      }
      for (const change of staged) {
        if (change.value === null) store.delete(change.key)
        else store.put(change.value, change.key)
      }
      committed = true
      return await done
    })
  }

  #strictWrite<T>(act: (store: StrictIdbObjectStoreLike) => T): Promise<T> {
    return new Promise((resolve, reject) => {
      const tx = this.#db.transaction([SEAT_STORE_NAME], 'readwrite', { durability: 'strict' })
      const store = tx.objectStore(SEAT_STORE_NAME)
      const result = act(store)
      tx.oncomplete = () => {
        this.#strictTxCount++
        resolve(result)
      }
      tx.onerror = () => { reject(tx.error ?? new Error('SEAT_STORAGE_TX_FAILED')) }
      tx.onabort = () => { reject(tx.error ?? new Error('SEAT_STORAGE_TX_ABORTED')) }
    })
  }

  close(): void {
    if (this.#closed) return
    this.#closed = true
    this.#db.close()
  }
}

// ============================================================================
// 2. IndexedDbStepJournal & MemoryStrictStepJournal
// ============================================================================

abstract class StrictStepJournalBase implements ProtocolStepJournalLike {
  readonly durability = 'strict' as const
  readonly protocolJournal: ProtocolStepJournal

  protected constructor(protocolJournal: ProtocolStepJournal) {
    this.protocolJournal = protocolJournal
  }

  isOf(logId: string, signer: string): boolean { return this.protocolJournal.isOf(logId, signer) }
  get lost(): boolean { return this.protocolJournal.lost }
  lose(): Promise<void> { return this.protocolJournal.lose() }
  get failed(): boolean { return this.protocolJournal.failed }
  assertCurrent(): Promise<void> { return this.protocolJournal.assertCurrent() }
  get<T>(key: string): Promise<T | null> { return this.protocolJournal.get<T>(key) }
  countPrefix(prefix: string): Promise<number> { return this.protocolJournal.countPrefix(prefix) }
  entries<T>(prefix: string): Promise<readonly { readonly key: string; readonly value: T }[]> { return this.protocolJournal.entries<T>(prefix) }
  stage(changes: readonly { readonly key: string; readonly value: unknown }[]): void { this.protocolJournal.stage(changes) }
  write(changes: readonly { readonly key: string; readonly value: unknown }[]): Promise<void> { return this.protocolJournal.write(changes) }
  sign(place: SigningPlace, make: () => SignedThere | Promise<SignedThere>): Promise<SignedThere> { return this.protocolJournal.sign(place, make) }
  last(domain: string, kind: SigningPlace['kind']): Promise<LastSigned | null> { return this.protocolJournal.last(domain, kind) }
  lastUnder(domain: string, step: StepName): Promise<Pick<LastSigned, 'n' | 'id' | 'settled'> | null> { return this.protocolJournal.lastUnder(domain, step) }
  settled(place: SigningPlace, id: string): Promise<void> { return this.protocolJournal.settled(place, id) }
  initializeCore(contract: string, initial: Readonly<Record<string, unknown>>): Promise<Record<string, unknown>> { return this.protocolJournal.initializeCore(contract, initial) }
  recoverCore(contract: string): Promise<Record<string, unknown>> { return this.protocolJournal.recoverCore(contract) }
  persistCore(contract: string, previous: Readonly<Record<string, unknown>>, raw: unknown): Promise<Record<string, unknown>> { return this.protocolJournal.persistCore(contract, previous, raw) }
}

export interface IndexedDbStepJournalOpenOptions {
  readonly databaseName: string
  readonly logId: string
  readonly signer: string
  readonly owner: string
  /** Set true if this key may have signed in `logId` before (missing journal becomes `lost`). */
  readonly known?: boolean
  /** Optional injected IndexedDB factory (defaults to `globalThis.indexedDB`). */
  readonly indexedDB?: StrictIdbFactoryLike
}

/**
 * Browser/Worker committee step journal backed by IndexedDB with `{ durability: 'strict' }` on
 * every transaction, wrapping Chronolog's `ProtocolStepJournal`.
 */
export class IndexedDbStepJournal extends StrictStepJournalBase {
  readonly store: StrictIndexedDbBytesStore

  private constructor(store: StrictIndexedDbBytesStore, protocolJournal: ProtocolStepJournal) {
    super(protocolJournal)
    this.store = store
  }

  static async open(options: IndexedDbStepJournalOpenOptions): Promise<IndexedDbStepJournal> {
    const store = await StrictIndexedDbBytesStore.open(options.databaseName, options.indexedDB)
    try {
      const protocolJournal = await ProtocolStepJournal.openOrBegin(
        { store, logId: options.logId, signer: options.signer, owner: options.owner },
        options.known === true,
      )
      return new IndexedDbStepJournal(store, protocolJournal)
    } catch (error) {
      store.close()
      throw error
    }
  }

  get strictWriteTransactions(): number { return this.store.strictWriteTransactions }

  close(): void { this.store.close() }
}

/** `BytesStore` decorator over `MemoryBytesStore` that enforces `{ durability: 'strict' }` on writes. */
export class StrictMemoryBytesStore implements BytesStore {
  readonly #inner: MemoryBytesStore
  #strictWrites = 0

  constructor(inner = new MemoryBytesStore()) {
    this.#inner = inner
  }

  get strictWrites(): number { return this.#strictWrites }

  get(key: string): Promise<Uint8Array | null> { return this.#inner.get(key) }

  async put(key: string, bytes: Uint8Array, options?: BytesStoreWriteOptions): Promise<void> {
    if (options?.durability === 'relaxed') throw new Error('SEAT_STORAGE_STRICT_DURABILITY_REQUIRED')
    await this.#inner.put(key, bytes)
    this.#strictWrites++
  }

  async delete(key: string, options?: BytesStoreWriteOptions): Promise<void> {
    if (options?.durability === 'relaxed') throw new Error('SEAT_STORAGE_STRICT_DURABILITY_REQUIRED')
    await this.#inner.delete(key)
    this.#strictWrites++
  }

  keys(prefix?: string): Promise<readonly string[]> { return this.#inner.keys(prefix) }

  async conditionalBatch(
    condition: BytesStoreCondition | null,
    changes: readonly BytesStoreMutation[],
    options?: BytesStoreWriteOptions,
  ): Promise<boolean> {
    if (options?.durability === 'relaxed') throw new Error('SEAT_STORAGE_STRICT_DURABILITY_REQUIRED')
    const ok = await this.#inner.conditionalBatch(condition, changes, { durability: 'strict' })
    if (ok) this.#strictWrites++
    return ok
  }
}

export interface MemoryStrictStepJournalOpenOptions {
  readonly store?: StrictMemoryBytesStore
  readonly logId: string
  readonly signer: string
  readonly owner: string
  readonly known?: boolean
}

/**
 * In-memory strict-durability `ProtocolStepJournal` wrapper for tests, ephemeral Workers, and
 * deterministic committee harnesses.
 */
export class MemoryStrictStepJournal extends StrictStepJournalBase {
  readonly store: StrictMemoryBytesStore

  private constructor(store: StrictMemoryBytesStore, protocolJournal: ProtocolStepJournal) {
    super(protocolJournal)
    this.store = store
  }

  static async open(options: MemoryStrictStepJournalOpenOptions): Promise<MemoryStrictStepJournal> {
    const store = options.store ?? new StrictMemoryBytesStore()
    const protocolJournal = await ProtocolStepJournal.openOrBegin(
      { store, logId: options.logId, signer: options.signer, owner: options.owner },
      options.known === true,
    )
    return new MemoryStrictStepJournal(store, protocolJournal)
  }

  get strictWrites(): number { return this.store.strictWrites }
}

// ============================================================================
// 3. Single-Tab Seat Lock (`navigator.locks` with injectable provider)
// ============================================================================

export interface SeatLockProvider {
  request<T>(
    name: string,
    options: { readonly mode: 'exclusive'; readonly ifAvailable?: boolean },
    callback: (lock: { readonly name: string } | null) => Promise<T> | T,
  ): Promise<T>
}

export type SeatTabLockResult =
  | {
    readonly acquired: true
    readonly lockName: string
    readonly held: () => boolean
    release(): Promise<void>
  }
  | {
    readonly acquired: false
    readonly lockName: string
    readonly reason: 'already-held' | 'unsupported'
  }

export interface AcquireSingleTabSeatLockOptions {
  readonly logId: string
  readonly domain: string
  /** Optional seat public key hex to scope the lock per seat key. */
  readonly seatKeyHex?: string
  /** Optional injectable lock provider (defaults to `globalThis.navigator?.locks`). */
  readonly locks?: SeatLockProvider | null
  /** Default true: immediately fail closed if another tab holds the lock. */
  readonly ifAvailable?: boolean
}

/** Deterministic lock name for a seat in `(logId, domain)`. */
export function seatLockName(logId: string, domain: string, seatKeyHex?: string): string {
  if (!HEX64.test(logId) || domain.length === 0 || domain.length > 256) throw new Error('SEAT_LOCK_TARGET_INVALID')
  if (seatKeyHex !== undefined && !HEX_PUBKEY.test(seatKeyHex)) throw new Error('SEAT_KEY_INVALID')
  return seatKeyHex === undefined ? `chronolog-seat:${logId}:${domain}` : `chronolog-seat:${logId}:${domain}:${seatKeyHex.slice(0, 16)}`
}

/**
 * Acquire an exclusive single-tab lock before activating a browser/Worker committee seat so two
 * tabs never race to vote with the same seat key (`NATIVE.md` §3).
 */
export async function acquireSingleTabSeatLock(options: AcquireSingleTabSeatLockOptions): Promise<SeatTabLockResult> {
  const lockName = seatLockName(options.logId, options.domain, options.seatKeyHex)
  const provider = options.locks !== undefined
    ? options.locks
    : ((globalThis as { navigator?: { locks?: SeatLockProvider } }).navigator?.locks ?? null)
  if (provider === null || typeof provider.request !== 'function') {
    return { acquired: false, lockName, reason: 'unsupported' }
  }
  const ifAvailable = options.ifAvailable !== false
  let isHeld = false
  let releaseLock: (() => void) | null = null
  let settledDone: Promise<void> = Promise.resolve()

  return await new Promise<SeatTabLockResult>((resolve, reject) => {
    settledDone = provider.request(lockName, { mode: 'exclusive', ifAvailable }, lock => {
      if (lock === null) {
        resolve({ acquired: false, lockName, reason: 'already-held' })
        return
      }
      isHeld = true
      return new Promise<void>(done => {
        releaseLock = () => {
          if (!isHeld) return
          isHeld = false
          done()
        }
        resolve({
          acquired: true,
          lockName,
          held: () => isHeld,
          release: async () => {
            releaseLock?.()
            await settledDone
          },
        })
      })
    }).catch(err => {
      reject(err)
    })
  })
}

/** Deterministic in-memory `SeatLockProvider` implementing Web Locks exclusive semantics for tests. */
export function createMemorySeatLockProvider(): SeatLockProvider {
  const active = new Map<string, Promise<void>>()
  return {
    async request<T>(
      name: string,
      options: { readonly mode: 'exclusive'; readonly ifAvailable?: boolean },
      callback: (lock: { readonly name: string } | null) => Promise<T> | T,
    ): Promise<T> {
      const existing = active.get(name)
      if (existing !== undefined) {
        if (options.ifAvailable === true) return await callback(null)
        await existing
        return await this.request(name, options, callback)
      }
      let release!: () => void
      const gate = new Promise<void>(r => { release = r })
      active.set(name, gate)
      try {
        return await callback({ name })
      } finally {
        if (active.get(name) === gate) active.delete(name)
        release()
      }
    },
  }
}

// ============================================================================
// 4. Persistent Storage Check & Backup-Restore Equivocation Warning
// ============================================================================

export interface SeatStorageManagerLike {
  persist?: () => Promise<boolean>
  persisted?: () => Promise<boolean>
  estimate?: () => Promise<{ readonly usage?: number; readonly quota?: number }>
}

export type SeatStorageWarning =
  | 'STORAGE_NOT_PERSISTED'
  | 'STORAGE_API_UNSUPPORTED'
  | 'BACKUP_RESTORE_EQUIVOCATION_RISK'

export interface PersistentSeatStorageReport {
  readonly state: 'persisted' | 'best-effort' | 'unsupported'
  readonly persisted: boolean
  readonly warnings: readonly SeatStorageWarning[]
  readonly backupWarning: string
  readonly usageBytes?: number
  readonly quotaBytes?: number
}

/**
 * Request or check browser persistent storage before taking a committee seat (`NATIVE.md` §3).
 * Always surfaces the backup-restore equivocation warning and warns if the browser refuses
 * persistent storage. Never throws on storage API failures.
 */
export async function checkPersistentSeatStorage(options: {
  readonly storage?: SeatStorageManagerLike | null
  /** Default true: request `storage.persist()` before taking a seat. Set false to probe without prompting. */
  readonly requestPersist?: boolean
} = {}): Promise<PersistentSeatStorageReport> {
  const manager = options.storage !== undefined
    ? options.storage
    : ((globalThis as { navigator?: { storage?: SeatStorageManagerLike } }).navigator?.storage ?? null)
  const warnings: SeatStorageWarning[] = ['BACKUP_RESTORE_EQUIVOCATION_RISK']

  if (manager === null || (typeof manager.persisted !== 'function' && typeof manager.persist !== 'function')) {
    warnings.unshift('STORAGE_API_UNSUPPORTED')
    return { state: 'unsupported', persisted: false, warnings, backupWarning: BACKUP_RESTORE_EQUIVOCATION_WARNING }
  }

  let persisted = false
  try {
    if (typeof manager.persisted === 'function') persisted = await manager.persisted()
    if (!persisted && options.requestPersist !== false && typeof manager.persist === 'function') {
      persisted = await manager.persist()
    }
  } catch {
    persisted = false
  }

  let usageBytes: number | undefined
  let quotaBytes: number | undefined
  if (typeof manager.estimate === 'function') {
    try {
      const est = await manager.estimate()
      if (typeof est.usage === 'number' && Number.isFinite(est.usage)) usageBytes = est.usage
      if (typeof est.quota === 'number' && Number.isFinite(est.quota)) quotaBytes = est.quota
    } catch { /* estimate is advisory */ }
  }

  if (!persisted) warnings.unshift('STORAGE_NOT_PERSISTED')
  return {
    state: persisted ? 'persisted' : 'best-effort',
    persisted,
    warnings,
    backupWarning: BACKUP_RESTORE_EQUIVOCATION_WARNING,
    ...(usageBytes === undefined ? {} : { usageBytes }),
    ...(quotaBytes === undefined ? {} : { quotaBytes }),
  }
}

// ============================================================================
// 5. Isolated SeatKeyVault (ML-DSA-65, co-located with seat journal store)
// ============================================================================

export interface SeatKeyVaultOpenOptions {
  /** The SAME strict store holding this seat's `ProtocolStepJournal`. */
  readonly store: BytesStore
  readonly logId: string
  readonly domain: string
  /** Optional public keys (hex) that must never collide with the seat key (e.g. session or personal keys). */
  readonly forbiddenPublicKeys?: readonly string[]
  /** Optional deterministic RNG for tests; defaults to `crypto.getRandomValues`. */
  readonly randomBytes?: (length: number) => Uint8Array
}

const vaultStorageKey = (logId: string, domain: string): string => `chronolog-seat-key:${logId}:${domain}`

/**
 * Isolated ML-DSA-65 seat key vault stored inside the exact same durable store as the seat's
 * `ProtocolStepJournal` (`NATIVE.md` §3). If the browser wipes the store, the seat key disappears
 * with the journal so the device cannot inadvertently double-vote with a forgotten history.
 */
export class SeatKeyVault {
  readonly #store: BytesStore
  readonly #key: string
  readonly #seed: Uint8Array
  readonly #publicKeyBytes: Uint8Array
  readonly publicKeyHex: string
  readonly principalId: PrincipalId
  readonly createdFresh: boolean
  #destroyed = false

  private constructor(
    store: BytesStore,
    storageKey: string,
    seed: Uint8Array,
    publicKeyBytes: Uint8Array,
    createdFresh: boolean,
  ) {
    this.#store = store
    this.#key = storageKey
    this.#seed = seed
    this.#publicKeyBytes = publicKeyBytes
    this.publicKeyHex = bytesToHex(publicKeyBytes)
    this.principalId = principalIdHexSync(publicKeyBytes)
    this.createdFresh = createdFresh
  }

  static async openOrCreate(options: SeatKeyVaultOpenOptions): Promise<SeatKeyVault> {
    if (!HEX64.test(options.logId) || options.domain.length === 0 || options.domain.length > 256) {
      throw new Error('SEAT_VAULT_TARGET_INVALID')
    }
    const key = vaultStorageKey(options.logId, options.domain)
    const existing = await options.store.get(key)
    let seed: Uint8Array
    let createdFresh = false
    if (existing !== null) {
      if (existing.byteLength !== SEAT_SEED_BYTES) throw new Error('SEAT_KEY_VAULT_CORRUPT')
      seed = copyBytes(existing)
    } else {
      const generated = options.randomBytes !== undefined
        ? options.randomBytes(SEAT_SEED_BYTES)
        : crypto.getRandomValues(new Uint8Array(SEAT_SEED_BYTES))
      if (generated.byteLength !== SEAT_SEED_BYTES) throw new Error('SEAT_KEY_SEED_LENGTH_INVALID')
      seed = copyBytes(generated)
      await options.store.put(key, copyBytes(seed), { durability: 'strict' })
      createdFresh = true
    }
    const publicKeyBytes = mldsa65PublicKeyFromSeedSync(seed)
    const publicKeyHex = bytesToHex(publicKeyBytes)
    if (options.forbiddenPublicKeys?.includes(publicKeyHex) === true) {
      seed.fill(0)
      throw new Error('SEAT_KEY_REUSED_WITH_SESSION')
    }
    return new SeatKeyVault(options.store, key, seed, publicKeyBytes, createdFresh)
  }

  get destroyed(): boolean { return this.#destroyed }

  /** Sign `message` under Chronolog's FIPS 204 ML-DSA-65 context without exposing the raw seed. */
  sign(message: Uint8Array): Uint8Array {
    if (this.#destroyed) throw new Error('SEAT_KEY_VAULT_DESTROYED')
    return signMLDSA65Sync(this.#seed, message, this.#publicKeyBytes)
  }

  /** Verify `signature` against this seat vault's ML-DSA-65 public key. */
  verify(message: Uint8Array, signature: Uint8Array): boolean {
    return verifyMLDSA65Sync(hexToBytes(this.publicKeyHex), message, signature)
  }

  /** Permanently wipe the seat key from durable storage and zero its in-memory seed. */
  async destroy(): Promise<void> {
    if (this.#destroyed) return
    this.#destroyed = true
    this.#seed.fill(0)
    if (this.#store.delete !== undefined) {
      await this.#store.delete(this.#key, { durability: 'strict' })
    } else if (this.#store.conditionalBatch !== undefined) {
      await this.#store.conditionalBatch(null, [{ key: this.#key, value: null }], { durability: 'strict' })
    }
  }
}
