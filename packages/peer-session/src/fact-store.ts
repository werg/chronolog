import type { CasPartition } from '@chronolog/records'
import { partitionKey, type InputSettlement, type SettlementInput, type Partition } from '@chronolog/authority/settlement'
/**
 * FactStore: the facts one replica holds for one log — public operations, encrypted envelopes,
 * admission evidence, retention receipts and own `local-pending` operations — with their
 * persistence under `v2/<logId>/`, the sync-v3 reconciliation id sets, the facts-delta feed and
 * the trusted-op-id set (ops this replica verified or authored itself).
 *
 * It owns ingest (peer merges and store hydration), the `local-pending` lifecycle (authored
 * offline, rewrapped on rotation, settled once a remote member retains the op or a host or peer
 * stores its current envelope) and envelope decryption; it never touches kernels.
 * `ApplicationSession` decides when to materialize.
 */
import { CanonicalError, bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, perfCount } from '@chronolog/canonical'
import { decryptEpochPayload } from '@chronolog/crypto'
import { writeBytesMany, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import {
  ANONYMOUS_AUTHOR,
  ProtocolError,
  requestPartition,
  commandRequestKey,
  operationRequestIdentity,
  type RequestPartition,
  decodeEncryptedEnvelope,
  decodeSignedOperation,
  decodeTrustedEncryptedEnvelope,
  decodeTrustedOperationCore,
  decodeTrustedSignedOperation,
  encryptedEnvelopeDigest,
  envelopeAad,
  operationIdDigest,
  verifySignedOperation,
  type EncryptedOperationEnvelope,
  type OperationCore,
  type SignedOperation,
} from '@chronolog/protocol'
import {
  check,
  decodeRecord,
  encodeRecord,
  evidenceDigest,
  recordDigest,
  signRecord,
  verifyRecord,
  type AdmissionEvidence,
  type SigningIdentity,
} from '@chronolog/authority'
import type { KernelOperationInput, KernelOperationOrder, KernelSettlementBatch } from '@chronolog/materializer'
import { FactIdSet } from './reconcile.js'
import { decodeFactPack, encodeFactPack, factPackHash, FACT_PACK_OPS, FACT_PACK_PREFIX, FACT_PACKS_KEY, PackedFacts, type PackedEnvelope } from './fact-packs.js'
import { DEFAULT_KEY_GROUP } from './key-store.js'
import { FACTS_SOURCE_STORE } from './session-types.js'
import type { RetentionEvidence } from './operation.js'
import type {
  EnvelopeHead,
  FactsDelta,
  LocalPendingOp,
  PublicOpBody,
  SessionFacts,
  StoredEncryptedEnvelope,
  StoredPublicOp,
} from './session-model.js'

/** Upper bound on op ids one retention receipt may cover (senders batch at most 1024). */
const MAX_RETENTION_ITEMS = 4096
const HEX32 = /^[0-9a-f]{64}$/u

function compareAuthor(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length && i < b.length; i++) if (a[i] !== b[i]) return a[i]! - b[i]!
  return a.length - b.length
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

/** Map that mirrors its keys into a reconciliation id set and reports additions (with their source). */
class FactMap<V> extends Map<string, V> {
  #source: string | undefined
  constructor(readonly ids: FactIdSet, readonly onAdd: (key: string, source: string | undefined) => void, readonly onChange: (key: string, value: V | undefined) => void = () => undefined) { super() }
  override set(key: string, value: V): this {
    // An id already held as packed (an envelope unpacked for a replay) is not news.
    if (this.ids !== undefined && !super.has(key) && this.ids.add(key)) this.onAdd(key, this.#source)
    this.onChange(key, value)
    return super.set(key, value)
  }
  /** Insert a fact delivered by peer link `source` (synchronous, so concurrent local writes are never mis-tagged). */
  setFrom(key: string, value: V, source: string | undefined): this {
    this.#source = source
    try { return this.set(key, value) } finally { this.#source = undefined }
  }
  override delete(key: string): boolean {
    this.ids.delete(key)
    this.onChange(key, super.get(key))
    return super.delete(key)
  }
  /** Drop the value but keep its id held (a tombstone sync counts as held). */
  drop(key: string): boolean {
    this.onChange(key, super.get(key))
    return super.delete(key)
  }
  override clear(): void {
    this.ids.clear()
    for (const [key, value] of this) this.onChange(key, value)
    super.clear()
  }
}

/** Envelope map that also indexes the op ids it holds (an op can sit in several rewrapped envelopes). */
class EnvelopeFactMap extends FactMap<StoredEncryptedEnvelope> {
  readonly #opIds = new Map<string, Set<string>>()
  holdsOp(opId: string): boolean { return this.#opIds.has(opId) }
  /** Digests of the envelopes holding `opId` (header op id), in insertion order. */
  digestsOf(opId: string): ReadonlySet<string> | undefined { return this.#opIds.get(opId) }
  override set(key: string, value: StoredEncryptedEnvelope): this {
    if (!this.has(key)) {
      const opId = value.head.opId
      let digests = this.#opIds.get(opId)
      if (digests === undefined) this.#opIds.set(opId, digests = new Set())
      digests.add(key)
    }
    return super.set(key, value)
  }
  override delete(key: string): boolean {
    const value = this.get(key)
    if (value !== undefined) {
      const opId = value.head.opId
      const digests = this.#opIds.get(opId)
      digests?.delete(key)
      if (digests?.size === 0) this.#opIds.delete(opId)
    }
    return super.delete(key)
  }
  override clear(): void {
    this.#opIds.clear()
    super.clear()
  }
}

/** Binary local-pending record: CBOR [1, signed op bytes, envelope digest, epoch, epoch-key commitment]. */
function encodeLocalPending(raw: Uint8Array, envelopeDigest: string, epoch: number, commitment: string): Uint8Array {
  return encodeCanonicalCbor([1n, raw, hexToBytes(envelopeDigest), BigInt(epoch), hexToBytes(commitment)])
}

function decodeLocalPending(bytes: Uint8Array): { readonly raw: Uint8Array; readonly envelopeDigest: string; readonly epoch: number; readonly commitment: string } {
  const value = decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  check(Array.isArray(value) && value.length === 5 && value[0] === 1n && value[1] instanceof Uint8Array &&
    value[2] instanceof Uint8Array && value[2].length === 32 && typeof value[3] === 'bigint' &&
    value[4] instanceof Uint8Array && value[4].length === 32, 'LOCAL_PENDING_INVALID')
  const [, raw, digest, epoch, commitment] = value as unknown as readonly [bigint, Uint8Array, Uint8Array, bigint, Uint8Array]
  return { raw, envelopeDigest: bytesToHex(digest), epoch: Number(epoch), commitment: bytesToHex(commitment) }
}

/** Store key (below `v2/<logId>/`) of the `fact-heads` record. */
export const FACT_HEADS_KEY = 'fact-heads'

/** Bytes per `fact-heads` record: envelope digest, op id, epoch (u32), key-group index (u16). */
const HEAD_BYTES = 70

/**
 * `fact-heads` record: the head (op id, key group, epoch) of every envelope this replica holds, so
 * a warm open can index envelopes from their store keys alone. A head is a pure function of the
 * envelope bytes its digest names, so the record never goes stale: digests it lacks are read.
 * CBOR [1, [group, ...], packed 70-byte records].
 */
export function encodeFactHeads(entries: Iterable<StoredEncryptedEnvelope>): Uint8Array {
  const groups: string[] = []
  const groupIndex = new Map<string, number>()
  const list = [...entries]
  const packed = new Uint8Array(list.length * HEAD_BYTES)
  const view = new DataView(packed.buffer)
  list.forEach((entry, i) => {
    let g = groupIndex.get(entry.head.group)
    if (g === undefined) { g = groups.length; groups.push(entry.head.group); groupIndex.set(entry.head.group, g) }
    const at = i * HEAD_BYTES
    packed.set(hexToBytes(entry.digest), at)
    packed.set(hexToBytes(entry.head.opId), at + 32)
    view.setUint32(at + 64, entry.head.epoch, false)
    view.setUint16(at + 68, g, false)
  })
  return encodeCanonicalCbor([1n, groups, packed])
}

export function decodeFactHeads(bytes: Uint8Array): Map<string, EnvelopeHead> {
  const value = decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  check(Array.isArray(value) && value.length === 3 && value[0] === 1n && Array.isArray(value[1]) &&
    value[1].every(g => typeof g === 'string') && value[2] instanceof Uint8Array && value[2].length % HEAD_BYTES === 0, 'FACT_HEADS_INVALID')
  const groups = value[1] as readonly string[]
  const packed = value[2]
  const view = new DataView(packed.buffer, packed.byteOffset, packed.byteLength)
  const out = new Map<string, EnvelopeHead>()
  for (let at = 0; at < packed.length; at += HEAD_BYTES) {
    const group = groups[view.getUint16(at + 68, false)]
    check(group !== undefined, 'FACT_HEADS_INVALID')
    out.set(bytesToHex(packed.subarray(at, at + 32)), { opId: bytesToHex(packed.subarray(at + 32, at + 64)), group, epoch: view.getUint32(at + 64, false) })
  }
  return out
}

function envelopeHead(envelope: EncryptedOperationEnvelope): EnvelopeHead {
  return { opId: bytesToHex(envelope.opId), group: envelope.group ?? DEFAULT_KEY_GROUP, epoch: envelope.epoch }
}

export interface FactStoreOptions {
  readonly store: BytesStore
  /** Store key prefix of the log (`v2/<logId>`). */
  readonly prefix: string
  readonly logId: string
  readonly applicationId: string
  readonly identity: SigningIdentity
  readonly storageId: string
  readonly maxOperations: number
  /** Ops per fact pack (default `FACT_PACK_OPS`). */
  readonly packOps?: number
  /**
   * Immutable genesis mode for private whole-log settlement: every encrypted envelope hydrated
   * from storage must authenticate its own original signature rather than inheriting trust from
   * a core-ID cache or unverified header.
   */
  readonly requireExactEnvelopeAuthentication?: boolean
}

export interface FactPackResult {
  /** Positions through the last complete published pack in the supplied archived op list. */
  readonly consumed: number
  /** Previously unseen sibling facts were adopted; materialize them and emit the fact delta. */
  readonly changed: boolean
}

/** Result of merging a batch of peer facts. */
export interface FactIngestResult {
  /** New ops or evidence: the replica must rematerialize. */
  readonly materialize: boolean
  /** Anything new (also retention receipts): listeners must hear about it. */
  readonly changed: boolean
  /** Own ops a remote member newly retained (candidates for `settleLocalPending`). */
  readonly retainedOpIds: readonly string[]
}

export class FactStore {
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #logId: string
  readonly #applicationId: string
  readonly #identity: SigningIdentity
  readonly #storageId: string
  readonly #maxOperations: number

  readonly #publicIds = new FactIdSet()
  readonly #privateIds = new FactIdSet()
  #pendingDelta: { partition: CasPartition; id: string; source?: string }[] = []
  readonly #publicOps = new FactMap<StoredPublicOp>(this.#publicIds, (id, source) => this.#recordDelta('public', id, source), opId => { this.#touch(opId) })
  readonly #envelopes = new EnvelopeFactMap(this.#privateIds, (id, source) => this.#recordDelta('private', id, source), (_digest, entry) => { if (entry !== undefined) this.#touch(entry.head.opId) })
  readonly #evidence = new FactMap<AdmissionEvidence>(this.#publicIds, (id, source) => this.#recordDelta('public', id, source))
  /** Digests of evidence a later verified record supersedes: ids stay held, bodies are gone. */
  readonly #supersededEvidence = new Set<string>()
  readonly #undecrypted = new Set<string>()
  /** Candidate key count last tried for an undecrypted envelope that failed decrypt/verify. */
  readonly #triedKeyCount = new Map<string, number>()
  /**
   * Envelopes re-read from this device's store whose ops the sealed local cache already folded:
   * digest -> the op's order fields (from the cache). They stay encrypted until a replay needs
   * them (`KernelOperationInput.load`), so a warm open neither decrypts nor decodes them.
   */
  readonly #deferred = new Map<string, KernelOperationOrder>()
  /** Stable deferred kernel inputs per op id. */
  readonly #deferredInputs = new Map<string, KernelOperationInput>()
  /** Op id -> operation id of every deferred op (from the cache outcomes). */
  readonly #deferredOperationIds = new Map<string, string>()
  /** Op id -> digest of a deferred envelope holding it. */
  readonly #deferredByOp = new Map<string, string>()
  /** Key candidates of the last `decryptPending` (what a deferred input decrypts with). */
  #candidates: ((group: string, epoch: number) => readonly Uint8Array[]) | null = null
  readonly #localPending = new Map<string, LocalPendingOp>()
  /** Envelope digests of own ops a host or peer stored (`noteDelivered`), not yet settled. RAM only. */
  readonly #delivered = new Set<string>()
  readonly #retentions = new Map<string, Map<string, RetentionEvidence>>()
  /**
   * Op ids this replica already verified (signature + id) before folding them into a sealed local
   * cache, plus ops it authored. Trust shortcut on cold open: an envelope re-read from the device's
   * own store whose decrypted op id is in this set skips ML-DSA-65 re-verification.
   */
  readonly #trustedOpIds = new Set<string>()
  /** Stable kernel input objects per op (lets the kernel memoize id/validation work by identity). */
  readonly #kernelInputs = new Map<string, KernelOperationInput>()
  /** All own originals for an unqualified request ID; no group may silently win inspection. */
  readonly #ownOperationIds = new Map<string, Map<RequestPartition, Set<string>>>()
  /** Canonical complete request key -> own fact ID (scoped submit idempotency). */
  readonly #ownOpsByIdempotencyKey = new Map<string, string>()
  readonly #listeners = new Set<(delta: FactsDelta) => void>()
  /**
   * `kernelInputs()` maintained incrementally: every change that can alter an op's input (a fact
   * added or removed, an envelope decrypted, a deferred op loaded, a stored body read) touches its
   * op id, and the next call recomputes only touched ops. Each call returns an immutable snapshot.
   */
  #inputMaps: { readonly pub: ReadonlyMap<string, KernelOperationInput>; readonly full: ReadonlyMap<string, KernelOperationInput> } | null = null
  readonly #touched = new Set<string>()
  /** Envelopes of folded settled ops moved into authoritative journal packs (see fact-packs.ts). */
  #packed = PackedFacts.empty()
  /** Packed digests currently also held in `#envelopes` (unpacked for a replay). */
  readonly #unpacked = new Set<string>()
  readonly #packCache = new Map<string, Map<string, Uint8Array>>()
  #lastPacked: { readonly opId: string; readonly ts: bigint; readonly author: Uint8Array } | null | undefined

  /** Ops per fact pack. */
  readonly packOps: number
  #requireExactEnvelopeAuthentication: boolean
  get requireExactEnvelopeAuthentication(): boolean { return this.#requireExactEnvelopeAuthentication }
  /** Monotonically disable warm-cache op-id shortcuts (e.g. when post-genesis log-scoped consensus activates). */
  enableExactEnvelopeAuthentication(): void {
    if (this.#requireExactEnvelopeAuthentication) return
    this.#requireExactEnvelopeAuthentication = true
    this.#trustedOpIds.clear()
  }

  constructor(options: FactStoreOptions) {
    this.packOps = Math.max(1, Math.min(4096, options.packOps ?? FACT_PACK_OPS))
    this.#requireExactEnvelopeAuthentication = options.requireExactEnvelopeAuthentication === true
    this.#store = options.store
    this.#prefix = options.prefix
    this.#logId = options.logId
    this.#applicationId = options.applicationId
    this.#identity = options.identity
    this.#storageId = options.storageId
    this.#maxOperations = options.maxOperations
  }

  // ---- delta feed ----

  #recordDelta(partition: CasPartition, id: string, source: string | undefined): void {
    this.#pendingDelta.push(source === undefined ? { partition, id } : { partition, id, source })
  }

  /** Forget additions recorded so far (facts loaded from local storage are not news to any peer). */
  clearDelta(): void { this.#pendingDelta = [] }

  /** Notify listeners of every fact added since the last notification. */
  emit(): void {
    const delta: FactsDelta = { items: this.#pendingDelta }
    this.#pendingDelta = []
    for (const listener of this.#listeners) {
      try { listener(delta) } catch { /* isolate observer */ }
    }
  }

  onFacts(listener: (delta: FactsDelta) => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  // ---- reads ----

  /** Reconciliation id set for a sync-v3 partition (live view; do not mutate). */
  ids(partition: CasPartition): FactIdSet {
    return partition === 'public' ? this.#publicIds : this.#privateIds
  }

  get publicOpCount(): number { return this.#publicOps.size }
  get envelopeCount(): number { return this.#envelopes.size + this.#packed.size - this.#unpacked.size }
  /** Envelopes held in fact packs (see `packFolded`). */
  get packedCount(): number { return this.#packed.size }
  get evidenceCount(): number { return this.#evidence.size }
  get localPendingCount(): number { return this.#localPending.size }
  get undecryptedCount(): number { return this.#undecrypted.size }
  /** Count undecrypted envelopes matching `(group, epoch, triedKeyCount)`. */
  countUndecrypted(predicate: (group: string, epoch: number, triedKeyCount: number) => boolean): number {
    if (this.#undecrypted.size === 0) return 0
    let count = 0
    for (const digest of this.#undecrypted) {
      const entry = this.#envelopes.get(digest)
      if (entry === undefined || entry.decrypted !== undefined) continue
      if (predicate(entry.head.group, entry.head.epoch, this.#triedKeyCount.get(digest) ?? 0)) count++
    }
    return count
  }
  /** Held envelopes left encrypted until a replay needs them (see `deferCovered`). */
  get deferredCount(): number { return this.#deferred.size }

  evidenceList(): AdmissionEvidence[] { return [...this.#evidence.values()] }

  /** Raw bytes of every held public op (reading not-yet-read ones from the store). */
  async publicOpsRaw(): Promise<Uint8Array[]> {
    const out: Uint8Array[] = []
    for (const [opId, entry] of this.#publicOps) {
      const body = await this.#stored(() => this.#publicBody(opId, entry))
      if (body !== null) out.push(body.raw.slice())
    }
    return out
  }

  /** The original verified signature, including encrypted operations this replica can read. */
  async signedOperation(opId: string): Promise<SignedOperation | null> {
    const pub = this.#publicOps.get(opId)
    if (pub !== undefined) {
      const signed = (await this.#publicBody(opId, pub)).signed
      return { coreBytes: signed.coreBytes.slice(), signature: signed.signature.slice() }
    }
    const pending = this.#localPending.get(opId)
    if (pending !== undefined) return { coreBytes: pending.signed.coreBytes.slice(), signature: pending.signed.signature.slice() }
    if (this.#packed.holdsOp(opId)) this.#unpack(opId)
    for (const digest of this.#envelopes.digestsOf(opId) ?? []) {
      const entry = this.#envelopes.get(digest)
      if (entry === undefined) continue
      if (entry.decrypted === undefined) {
        const keys = this.#candidates?.(entry.head.group, entry.head.epoch) ?? []
        if (keys.length > 0) await this.#decryptOne(digest, entry, entry.head.group, keys)
      }
      const signed = entry.decrypted?.signed
      if (signed !== undefined) return { coreBytes: signed.coreBytes.slice(), signature: signed.signature.slice() }
    }
    return null
  }

  /** Raw bytes of every held envelope (reading not-yet-read ones from the store). */
  async envelopesRaw(): Promise<Uint8Array[]> {
    const out: Uint8Array[] = []
    for (const entry of this.#envelopes.values()) {
      const body = await this.#stored(() => this.#envelopeBody(entry))
      if (body !== null) out.push(body.raw.slice())
    }
    for (let i = 0; i < this.#packed.size; i++) {
      const digest = this.#packed.digestAt(i)
      if (this.#envelopes.has(digest)) continue
      const raw = await this.#packedRaw(digest)
      if (raw !== null) out.push(raw.slice())
    }
    return out
  }

  /** The `fact-heads` record of every held envelope (see `encodeFactHeads`). */
  factHeads(): Uint8Array { return encodeFactHeads(this.#envelopes.values()) }

  /** A held fact's body, or null when its store entry has gone (a sibling tab dropped it). */
  async #stored<T>(read: () => Promise<T>): Promise<T | null> {
    try { return await read() } catch (err) {
      if (err instanceof Error && err.message === 'FACT_NOT_STORED') return null
      throw err
    }
  }

  /** Read a held public op's body from the store when a warm open left it unread. */
  async #publicBody(opId: string, entry: StoredPublicOp): Promise<PublicOpBody> {
    if (entry.body !== null) return entry.body
    const raw = await this.#store.get(`${this.#prefix}/public-op/${opId}`)
    check(raw !== null, 'FACT_NOT_STORED')
    const signed = decodeTrustedSignedOperation(raw)
    check(bytesToHex(operationIdDigest(signed.coreBytes)) === opId, 'FACT_STORE_CORRUPT')
    const core = decodeTrustedOperationCore(signed.coreBytes)
    const order = entry.held?.order
    check(order === undefined || (core.authorTimestampMs === order.authorTimestampMs && sameBytes(core.author, order.author) && sameBytes(core.logId, order.logId) && core.visibility === 'public'), 'FACT_STORE_CORRUPT')
    entry.body ??= { raw, signed, core }
    this.#touch(opId)
    return entry.body
  }

  /** Read a held envelope's bytes from the store when a warm open left them unread. */
  async #envelopeBody(entry: StoredEncryptedEnvelope): Promise<NonNullable<StoredEncryptedEnvelope['body']>> {
    if (entry.body !== null) return entry.body
    const raw = await this.#store.get(`${this.#prefix}/enc-env/${entry.digest}`) ?? await this.#packedRaw(entry.digest)
    check(raw !== null, 'FACT_NOT_STORED')
    check(bytesToHex(encryptedEnvelopeDigest(raw)) === entry.digest, 'FACT_STORE_CORRUPT')
    const envelope = decodeTrustedEncryptedEnvelope(raw)
    const head = envelopeHead(envelope)
    check(head.opId === entry.head.opId && head.group === entry.head.group && head.epoch === entry.head.epoch, 'FACT_STORE_CORRUPT')
    entry.body ??= { raw, envelope }
    return entry.body
  }

  retentionList(): RetentionEvidence[] {
    const out: RetentionEvidence[] = []
    for (const byPeer of this.#retentions.values()) for (const ev of byPeer.values()) out.push(ev)
    return out
  }

  /** Envelope digests this replica holds for each op of `opIds` (several when an op was rewrapped). */
  envelopeDigestsOf(opIds: Iterable<string>): string[] {
    const out = new Set<string>()
    for (const opId of opIds) {
      const digests = this.#envelopes.digestsOf(opId)
      if (digests !== undefined) for (const digest of digests) out.add(digest)
      if (this.#packed.size > 0) for (const i of this.#packed.recordsOf(opId)) out.add(this.#packed.digestAt(i))
    }
    return [...out].sort()
  }

  readonly #settlementProtections = new Map<string, { frontier: string; public: Set<string>; envelopes: Set<string>; missing: Map<string, SettlementInput>; unopened: Set<string> }>()
  #isProtectedPublic(opId: string): boolean {
    for (const p of this.#settlementProtections.values()) if (p.public.has(opId)) return true
    return false
  }
  #isProtectedEnvelope(digest: string): boolean {
    for (const p of this.#settlementProtections.values()) if (p.envelopes.has(digest)) return true
    return false
  }

  /** Protect certified representations and incrementally track availability per partition, only for opted-in logs. */
  bindSettlement(settlement: InputSettlement): void {
    const scopeKey = partitionKey(settlement.partition)
    const previous = this.#settlementProtections.get(scopeKey) ?? null
    if (previous?.frontier === settlement.frontier.id) return
    const continuing = previous !== null && settlement.extends(previous.frontier)
    const protection = continuing ? previous : { frontier: '', public: new Set<string>(), envelopes: new Set<string>(), missing: new Map<string, SettlementInput>(), unopened: new Set<string>() }
    for (const input of settlement.inputsSince(continuing ? previous.frontier : undefined)) {
      const selected = input.kind === 'operation' ? protection.public : protection.envelopes
      if (selected.has(input.id)) continue
      selected.add(input.id)
      if (!this.holdsSettlementInput(input)) protection.missing.set(input.kind + ':' + input.id, input)
      if (input.kind === 'envelope' && !this.#settlementEnvelopeOpened(input.id)) protection.unopened.add(input.id)
    }
    protection.frontier = settlement.frontier.id
    this.#settlementProtections.set(scopeKey, protection)
  }
  /** A certificate alone cannot make missing original inputs into a complete captured read. */
  #settlementEnvelopeOpened(digest: string): boolean {
    const entry = this.#envelopes.get(digest)
    return entry?.decrypted !== undefined || entry?.authenticatedInvalid === true || this.#deferred.has(digest) || this.#packed.holdsDigest(digest)
  }
  hasCompleteSettlement(settlement: InputSettlement, mode: 'inputs' | 'execution' = 'execution'): boolean {
    this.bindSettlement(settlement)
    const protection = this.#settlementProtections.get(partitionKey(settlement.partition))!
    for (const [key, input] of protection.missing) if (this.holdsSettlementInput(input)) protection.missing.delete(key)
    if (mode === 'inputs') return protection.missing.size === 0
    for (const digest of protection.unopened) if (this.#settlementEnvelopeOpened(digest)) protection.unopened.delete(digest)
    return protection.missing.size === 0 && protection.unopened.size === 0
  }

  /** Opaque settlement intake scoped to the active partition; no decryption or history replay. */
  settlementInputs(partition: Partition): readonly SettlementInput[] {
    if (partition === 'public') {
      return [...this.#publicOps.keys()].map(id => ({ kind: 'operation', id }))
    }
    if (partition === 'log') {
      const inputs: SettlementInput[] = [...this.#publicOps.keys()].map(id => ({ kind: 'operation', id }))
      const digests = new Set(this.#envelopes.keys())
      for (let index = 0; index < this.#packed.size; index++) digests.add(this.#packed.digestAt(index))
      for (const id of digests) inputs.push({ kind: 'envelope', id })
      return inputs
    }
    if (partition.kind === 'group') {
      const inputs: SettlementInput[] = [...this.#publicOps.keys()].map(id => ({ kind: 'operation', id }))
      const digests = new Set<string>()
      for (const [digest, entry] of this.#envelopes) if (entry.head.group === partition.group) digests.add(digest)
      for (let index = 0; index < this.#packed.size; index++) if (this.#packed.groupAt(index) === partition.group) digests.add(this.#packed.digestAt(index))
      for (const id of digests) inputs.push({ kind: 'envelope', id })
      return inputs
    }
    const topicSet = new Set(partition.topics)
    const inputs: SettlementInput[] = []
    for (const [id, entry] of this.#publicOps) {
      const updates = entry.body?.core.updates
      if (updates === undefined || updates.length === 0 || updates.some(u => u.topic.startsWith('$') || topicSet.has(u.topic))) {
        inputs.push({ kind: 'operation', id })
      }
    }
    return inputs
  }
  holdsSettlementInput(input: SettlementInput): boolean {
    return input.kind === 'operation' ? this.#publicOps.has(input.id) : this.#envelopes.has(input.id) || this.#packed.holdsDigest(input.id)
  }
  /** O(1) authenticated opId lookup for a stored envelope digest (held or packed). */
  opIdForEnvelopeDigest(digest: string): string | undefined {
    const entry = this.#envelopes.get(digest)
    if (entry !== undefined) {
      return entry.decrypted?.opId ?? (this.#deferred.has(digest) ? entry.head.opId : undefined)
    }
    const index = this.#packed.recordOfDigest(digest)
    return index >= 0 ? this.#packed.opIdAt(index) : undefined
  }

  /**
   * Single canonical resolver turning settled batches (across one or many scopes) into
   * `KernelSettlementBatch[]` with explicit `missingIds` (`envelope/<digest>`) whenever a non-blind
   * replica cannot yet map an encrypted envelope digest to its authenticated operation ID.
   */
  resolveSettlementBatches(
    settlements: ReadonlyMap<string, InputSettlement>,
    blindHostMode: boolean,
  ): readonly KernelSettlementBatch[] | undefined {
    const out: KernelSettlementBatch[] = []
    let hasAny = false
    for (const [scopeKey, settlement] of [...settlements.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (settlement.batchesSince === undefined) continue
      hasAny = true
      for (const batch of settlement.batchesSince()) {
        const opIds: string[] = []
        const missingIds: string[] = []
        for (const item of batch.inputs) {
          if (item.kind === 'operation') opIds.push(item.id)
          else if (!blindHostMode) {
            const mapped = this.opIdForEnvelopeDigest(item.id)
            if (mapped !== undefined) opIds.push(mapped)
            else missingIds.push(`envelope/${item.id}`)
          }
        }
        out.push({ partition: scopeKey, height: batch.height, opIds, ...(missingIds.length > 0 ? { missingIds } : {}) })
      }
    }
    return hasAny ? out : undefined
  }

  /** One bulk association pass, used only by explicitly enabled private input settlement. */
  settlementEnvelopes(): ReadonlyMap<string, readonly string[]> {
    const result = new Map<string, string[]>()
    const add = (op: string, digest: string) => { const entries = result.get(op) ?? []; entries.push(digest); result.set(op, entries) }
    for (const [digest, entry] of this.#envelopes) {
      // A receipt names ciphertext. Only authentication can bind that exact representation to
      // an operation; an opaque or invalid header cannot admit a later valid nonce wrapper.
      const opId = entry.decrypted?.opId ?? (this.#deferred.has(digest) ? entry.head.opId : undefined)
      if (opId !== undefined) add(opId, digest)
    }
    for (let index = 0; index < this.#packed.size; index++) if (!this.#envelopes.has(this.#packed.digestAt(index))) add(this.#packed.opIdAt(index), this.#packed.digestAt(index))
    return result
  }

  /** Accepted envelopes per `(group, epoch)` key `${group}\0${epoch}`. */
  envelopeEpochCounts(): Map<string, number> {
    const counts = new Map<string, number>()
    for (const entry of this.#envelopes.values()) {
      const key = `${entry.head.group}\0${entry.head.epoch}`
      counts.set(key, (counts.get(key) ?? 0) + 1)
    }
    for (let i = 0; i < this.#packed.size; i++) {
      if (this.#envelopes.has(this.#packed.digestAt(i))) continue
      const key = `${this.#packed.groupAt(i)}\0${this.#packed.epochAt(i)}`
      counts.set(key, (counts.get(key) ?? 0) + 1)
    }
    return counts
  }

  /** Earliest authoring time an op may take so it sorts after every referenced op this replica holds. */
  causalFloorMs(referencedOpIds: Iterable<string>): bigint {
    let floor = 0n
    for (const refId of referencedOpIds) {
      const pub = this.#publicOps.get(refId)
      const pubTs = pub === undefined ? undefined : pub.body?.core.authorTimestampMs ?? pub.held?.order.authorTimestampMs
      if (pubTs !== undefined && pubTs + 1n > floor) floor = pubTs + 1n
      const digests = this.#envelopes.digestsOf(refId)
      if (digests !== undefined) {
        for (const digest of digests) {
          const enc = this.#envelopes.get(digest)
          if (enc === undefined) continue
          const dec = enc.decrypted
          if (dec !== undefined && dec.opId === refId && dec.core.authorTimestampMs + 1n > floor) floor = dec.core.authorTimestampMs + 1n
          const order = dec === undefined ? this.#deferred.get(digest) : undefined
          if (order !== undefined && order.authorTimestampMs + 1n > floor) floor = order.authorTimestampMs + 1n
        }
      }
      for (const i of this.#packed.recordsOf(refId)) if (this.#packed.timestampAt(i) + 1n > floor) floor = this.#packed.timestampAt(i) + 1n
    }
    return floor
  }

  #requestKey(partition: RequestPartition, operationId: string): string {
    return commandRequestKey({ logId: this.#logId, topic: 'application', partition: partition, author: this.#identity.publicKey, commandId: operationId })
  }

  #rememberOwn(partition: RequestPartition, operationId: string, opId: string): void {
    this.#ownOpsByIdempotencyKey.set(this.#requestKey(partition, operationId), opId)
    const scopes = this.#ownOperationIds.get(operationId) ?? new Map<RequestPartition, Set<string>>()
    const matches = scopes.get(partition) ?? new Set<string>()
    matches.add(opId)
    scopes.set(partition, matches)
    this.#ownOperationIds.set(operationId, scopes)
  }

  #forgetOwn(partition: RequestPartition, operationId: string, opId: string): void {
    const key = this.#requestKey(partition, operationId)
    if (this.#ownOpsByIdempotencyKey.get(key) === opId) this.#ownOpsByIdempotencyKey.delete(key)
    const scopes = this.#ownOperationIds.get(operationId)
    const matches = scopes?.get(partition)
    matches?.delete(opId)
    if (matches?.size === 0) scopes?.delete(partition)
    if (scopes?.size === 0) this.#ownOperationIds.delete(operationId)
  }

  /** Own original for one exact request, including the authored encryption group. */
  ownOpId(partition: RequestPartition, operationId: string): string | undefined {
    return this.#ownOpsByIdempotencyKey.get(this.#requestKey(partition, operationId)) ??
      (partition !== 'public' && this.#packed.size > 0 ? this.#packed.ownOpId(this.#logId, this.#identity.publicKey, partition, operationId) : undefined)
  }

  ownOpIds(): readonly string[] {
    return [...new Set([...this.#ownOperationIds.values()].flatMap(scopes => [...scopes.values()].flatMap(ids => [...ids]))
      .concat([...this.#packed.ownOpIds(this.#logId, this.#identity.publicKey)]))]
  }

  /** Resolve exact fact IDs/envelope digests before attempting any request-ID alias. */
  lookupFact(id: string): {
    readonly opId: string
    readonly core: OperationCore | null
    readonly deferred?: { readonly order: KernelOperationOrder; readonly operationId: string }
  } | null {
    const pub = this.#publicOps.get(id)
    if (pub !== undefined) return this.#publicHit(id, pub)
    const known = this.#kernelInputs.get(id)
    if (known !== undefined) return { opId: id, core: known.core }
    const deferred = this.#lookupDeferred(id)
    if (deferred !== null) return deferred
    for (const digest of this.#envelopes.digestsOf(id) ?? []) {
      const entry = this.#envelopes.get(digest)
      if (entry?.decrypted?.opId === id) return { opId: id, core: entry.decrypted.core }
    }
    const byDigest = this.#envelopes.get(id)
    if (byDigest?.decrypted !== undefined) return { opId: byDigest.decrypted.opId, core: byDigest.decrypted.core }
    const pending = this.#localPending.get(id)
    if (pending !== undefined) return { opId: id, core: pending.core }
    return this.#lookupPacked(id)
  }

  /** Original attempts grouped by authored partition; the session resolves each settled request handle. */
  ownRequests(operationId: string): Map<RequestPartition, Set<string>> {
    const requests = new Map<RequestPartition, Set<string>>()
    const add = (partition: RequestPartition, opId: string): void => {
      const attempts = requests.get(partition) ?? new Set<string>()
      attempts.add(opId)
      requests.set(partition, attempts)
    }
    for (const [partition, attempts] of this.#ownOperationIds.get(operationId) ?? []) {
      for (const opId of attempts) add(partition, opId)
    }
    for (const id of this.#packed.ownOpIds(this.#logId, this.#identity.publicKey, operationId)) {
      const index = this.#packed.recordsOf(id)[0]!
      add(requestPartition('encrypted', this.#packed.groupAt(index)), id)
    }
    // Facts may arrive before materialization populates the own-operation index. Retain the
    // original author and signed-target checks, including unread public checkpoint bodies.
    const self = this.#identity.publicKey
    for (const [opId, entry] of this.#publicOps) {
      if ((entry.body?.core.operationId ?? entry.held?.operationId) !== operationId) continue
      const author = entry.body?.core.author ?? entry.held?.order.author
      const target = entry.body?.core.logId ?? entry.held?.order.logId
      if (author !== undefined && target !== undefined && bytesToHex(author) === self && bytesToHex(target) === this.#logId) add('public', opId)
    }
    for (const entry of this.#envelopes.values()) {
      const core = entry.decrypted?.core
      if (core?.operationId === operationId && bytesToHex(core.author) === self && bytesToHex(core.logId) === this.#logId) add(operationRequestIdentity(core).partition, entry.head.opId)
    }
    for (const [opId, entry] of this.#localPending) {
      if (entry.core.operationId === operationId && bytesToHex(entry.core.author) === self && bytesToHex(entry.core.logId) === this.#logId) add(operationRequestIdentity(entry.core).partition, opId)
    }
    return requests
  }

  /** A packed original by exact fact ID or envelope digest; its body remains unread. */
  #lookupPacked(id: string): { readonly opId: string; readonly core: null; readonly deferred: { readonly order: KernelOperationOrder; readonly operationId: string } } | null {
    if (this.#packed.size === 0) return null
    const i = this.#packed.recordsOf(id)[0] ?? this.#packed.recordOfDigest(id)
    if (i < 0) return null
    return { opId: this.#packed.opIdAt(i), core: null, deferred: { order: this.#packedOrder(i), operationId: this.#packed.operationIdAt(i) } }
  }

  #packedOrder(i: number): KernelOperationOrder {
    return { logId: this.#packed.logIdAt(i), authorTimestampMs: this.#packed.timestampAt(i), author: this.#packed.authorAt(i), visibility: 'encrypted' }
  }

  /** True when this replica durably holds the op (as a public op or inside an encrypted envelope). */
  holdsOp(opId: string): boolean {
    return this.#publicOps.has(opId) || this.#envelopes.holdsOp(opId) || this.#packed.holdsOp(opId)
  }

  /** Retention receipts other members signed for `opId` (this device's own excluded). */
  remoteRetentions(opId: string): RetentionEvidence[] {
    return [...(this.#retentions.get(opId)?.values() ?? [])]
      .filter(r => r.signer !== this.#identity.publicKey && r.payload.storageId !== this.#storageId)
  }

  isRetained(opId: string): boolean {
    const ret = this.#retentions.get(opId)
    return ret !== undefined && ret.size > 0
  }

  /** Raw facts for the given ids of one partition (unknown ids are skipped), in canonical order. */
  async exportById(partition: CasPartition, ids: readonly string[]): Promise<SessionFacts> {
    // Emit in canonical order (author timestamp first) so a receiver merging batch by batch appends
    // at its tip instead of replaying a suffix per batch. Undecryptable envelopes go last.
    const ops: { ts: bigint; raw: Uint8Array }[] = [], evidence: AdmissionEvidence[] = []
    const LAST = 1n << 62n
    for (const id of ids) {
      if (partition === 'private') {
        const env = this.#envelopes.get(id)
        const body = env === undefined ? null : await this.#stored(() => this.#envelopeBody(env))
        if (env !== undefined && body !== null) ops.push({ ts: env.decrypted?.core.authorTimestampMs ?? this.#deferred.get(id)?.authorTimestampMs ?? LAST, raw: body.raw })
        const packed = env === undefined ? this.#packed.recordOfDigest(id) : -1
        const raw = packed < 0 ? null : await this.#packedRaw(id)
        if (raw !== null) ops.push({ ts: this.#packed.timestampAt(packed), raw })
        continue
      }
      const op = this.#publicOps.get(id)
      if (op !== undefined) {
        const body = await this.#stored(() => this.#publicBody(id, op))
        if (body !== null) ops.push({ ts: body.core.authorTimestampMs, raw: body.raw })
        continue
      }
      const ev = this.#evidence.get(id)
      if (ev !== undefined) evidence.push(ev)
    }
    ops.sort((a, b) => a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0)
    const raws = ops.map(op => op.raw)
    return { publicOps: partition === 'public' ? raws : [], encryptedEnvelopes: partition === 'private' ? raws : [], casNodes: [], retentions: [], evidence }
  }

  /**
   * Op ids authored by `author` that this replica holds durably and has not signed its own
   * retention receipt for (used after reconciliation to attest ops received out-of-band).
   */
  unreceiptedOpIdsByAuthor(author: string, includePrivate: boolean): string[] {
    const self = this.#identity.publicKey
    const ids: string[] = []
    for (const [opId, op] of this.#publicOps) {
      const opAuthor = op.body?.core.author ?? op.held!.order.author
      if (bytesToHex(opAuthor) === author && this.#retentions.get(opId)?.get(self) === undefined) ids.push(opId)
    }
    if (includePrivate) {
      for (const env of this.#envelopes.values()) {
        const raw = env.decrypted?.core.author ?? env.body?.envelope.author ?? this.#deferred.get(env.digest)?.author
        if (raw === undefined || bytesToHex(raw) !== author) continue
        const opId = env.head.opId
        if (this.#retentions.get(opId)?.get(self) === undefined) ids.push(opId)
      }
      const seen = new Set<string>()
      for (let i = 0; i < this.#packed.size; i++) {
        if (this.#unpacked.has(this.#packed.digestAt(i)) || bytesToHex(this.#packed.authorAt(i)) !== author) continue
        const opId = this.#packed.opIdAt(i)
        if (!seen.has(opId) && this.#retentions.get(opId)?.get(self) === undefined) { seen.add(opId); ids.push(opId) }
      }
    }
    return ids
  }

  // ---- kernel inputs ----

  #kernelInput(opId: string, core: OperationCore): KernelOperationInput {
    let input = this.#kernelInputs.get(opId)
    const group = core.encryptionContext?.group
    const epoch = core.encryptionContext?.epoch
    if (input === undefined || input.core !== core || input.group !== group || input.epoch !== epoch) {
      input = { opId: hexToBytes(opId), core, verified: true, ...(core.encryptionContext === undefined ? {} : { ...core.encryptionContext }) }
      this.#kernelInputs.set(opId, input)
      if (bytesToHex(core.author) === this.#identity.publicKey && bytesToHex(core.logId) === this.#logId) {
        this.#rememberOwn(operationRequestIdentity(core).partition, core.operationId, opId)
      }
    }
    return input
  }

  /** A public op found by `lookup`: its core, or (still unread after a warm open) its cached order fields. */
  #publicHit(opId: string, pub: StoredPublicOp): { readonly opId: string; readonly core: OperationCore | null; readonly deferred?: { readonly order: KernelOperationOrder; readonly operationId: string } } {
    if (pub.body !== null) return { opId, core: pub.body.core }
    return { opId, core: null, deferred: pub.held! }
  }

  #lookupDeferred(idOrOperationId: string): { readonly opId: string; readonly core: OperationCore | null; readonly deferred: { readonly order: KernelOperationOrder; readonly operationId: string } } | null {
    const byDigest = this.#deferred.has(idOrOperationId) ? this.#envelopes.get(idOrOperationId) : undefined
    const opId = byDigest !== undefined ? byDigest.head.opId
      : this.#deferredByOp.has(idOrOperationId) ? idOrOperationId : undefined
    const digest = opId === undefined ? undefined : this.#deferredByOp.get(opId)
    const order = digest === undefined ? undefined : this.#deferred.get(digest)
    if (opId === undefined || order === undefined) return null
    const operationId = this.#deferredOperationIds.get(opId) ?? ''
    // Own pending op: its plaintext is held, so the core decodes synchronously.
    const pending = this.#localPending.get(opId)
    let core: OperationCore | null = null
    if (pending !== undefined) { try { core = pending.core } catch { /* corrupt record */ } }
    return { opId, core, deferred: { order, operationId } }
  }

  /** Kernel inputs of every public op, in insertion order. */
  publicInputs(): KernelOperationInput[] {
    const out: KernelOperationInput[] = []
    for (const [opId, entry] of this.#publicOps) out.push(this.#publicInput(opId, entry))
    return out
  }

  /** Live kernel inputs; folded packed facts are resolved only when a rewind needs them. */
  kernelInputs(publicOnly: boolean): ReadonlyMap<string, KernelOperationInput> {
    let maps = this.#inputMaps
    if (maps === null) {
      maps = { pub: this.#buildKernelInputs(true), full: this.#buildKernelInputs(false) }
      this.#touched.clear()
    } else if (this.#touched.size > 0) {
      let pub: Map<string, KernelOperationInput> | null = null
      const full = new Map(maps.full)
      for (const opId of this.#touched) {
        const p = this.#publicOps.get(opId)
        const pubInput = p === undefined ? undefined : this.#publicInput(opId, p)
        const hadPub = maps.pub.has(opId)
        if (pubInput !== undefined || hadPub) {
          pub ??= new Map(maps.pub)
          if (pubInput === undefined) pub.delete(opId)
          else pub.set(opId, pubInput)
        }
        const input = pubInput ?? this.#envelopeInput(opId)
        if (input === undefined) full.delete(opId)
        else full.set(opId, input)
      }
      this.#touched.clear()
      maps = { pub: pub ?? maps.pub, full }
    }
    this.#inputMaps = maps
    return publicOnly ? maps.pub : maps.full
  }

  /**
   * Exact held history for checkpoints, audit, history admission and explicit exports. Packed
   * inputs expose their immutable order without reading a pack or adding a live envelope entry;
   * only loading a requested body unpacks it. Normal suffix materialization uses kernelInputs.
   */
  allKernelInputs(publicOnly: boolean): ReadonlyMap<string, KernelOperationInput> {
    const held = this.kernelInputs(publicOnly)
    if (publicOnly || this.#packed.size === 0) return held
    const all = new Map(held)
    for (let i = 0; i < this.#packed.size; i++) {
      const opId = this.#packed.opIdAt(i)
      if (all.has(opId)) continue
      const order = this.#packedOrder(i), group = this.#packed.groupAt(i), epoch = this.#packed.epochAt(i)
      let loaded: KernelOperationInput | undefined
      all.set(opId, {
        opId: hexToBytes(opId), order, verified: true,
        get core(): OperationCore {
          if (loaded === undefined) throw new Error('KERNEL_INPUT_NOT_LOADED')
          return loaded.core
        },
        get group(): string { return loaded?.group ?? group },
        get epoch(): number { return loaded?.epoch ?? epoch },
        load: async () => {
          loaded ??= this.packedInput(opId)
          check(loaded !== undefined, 'FACT_NOT_STORED')
          await loaded.load?.()
        },
      })
    }
    return all
  }

  #touch(opId: string): void { if (this.#inputMaps !== null) this.#touched.add(opId) }

  /**
   * The kernel input of an op held only in envelopes: the decrypted (or deferred) envelope sealed
   * under the lowest transport epoch (first held among equals). Consensus uses the operation's
   * signed encryption context. Exactly what `#buildKernelInputs` picks for the op.
   */
  #envelopeInput(opId: string): KernelOperationInput | undefined {
    let chosen: StoredEncryptedEnvelope | undefined
    for (const digest of this.#envelopes.digestsOf(opId) ?? []) {
      const entry = this.#envelopes.get(digest)
      if (entry === undefined) continue
      const held = entry.decrypted?.opId ?? (this.#deferred.has(entry.digest) ? entry.head.opId : undefined)
      if (held !== opId) continue
      if (chosen === undefined || entry.head.epoch < chosen.head.epoch) chosen = entry
    }
    if (chosen === undefined) return undefined
    return chosen.decrypted !== undefined
      ? this.#kernelInput(opId, chosen.decrypted.core)
      : this.#deferredInput(opId, chosen, chosen.head.group, chosen.head.epoch)
  }

  #buildKernelInputs(publicOnly: boolean): Map<string, KernelOperationInput> {
    const byOpId = new Map<string, KernelOperationInput>()
    for (const [opId, entry] of this.#publicOps) byOpId.set(opId, this.#publicInput(opId, entry))
    if (publicOnly) return byOpId
    // Multiple transport envelopes still contain one immutable signed operation context.
    // Choosing a readable envelope cannot change its source group, epoch budget, or outcome.
    const chosen = new Map<string, { readonly entry: StoredEncryptedEnvelope; readonly group: string; readonly epoch: number }>()
    for (const entry of this.#envelopes.values()) {
      const opId = entry.decrypted?.opId ?? (this.#deferred.has(entry.digest) ? entry.head.opId : undefined)
      if (opId === undefined || byOpId.has(opId)) continue
      const prev = chosen.get(opId)
      if (prev === undefined || entry.head.epoch < prev.epoch) {
        chosen.set(opId, { entry, group: entry.head.group, epoch: entry.head.epoch })
      }
    }
    for (const [opId, c] of chosen) {
      byOpId.set(opId, c.entry.decrypted !== undefined
        ? this.#kernelInput(opId, c.entry.decrypted.core)
        : this.#deferredInput(opId, c.entry, c.group, c.epoch))
    }
    return byOpId
  }

  /** Kernel input of a held public op: its core, or (unread after a warm open) loaded on demand. */
  #publicInput(opId: string, entry: StoredPublicOp): KernelOperationInput {
    if (entry.body !== null) return this.#kernelInput(opId, entry.body.core)
    const known = this.#deferredInputs.get(opId)
    if (known !== undefined) return known
    const held = entry.held!
    const input: KernelOperationInput = {
      opId: hexToBytes(opId),
      get core(): OperationCore {
        if (entry.body === null) throw new Error('KERNEL_INPUT_NOT_LOADED')
        return entry.body.core
      },
      verified: true,
      order: held.order,
      load: async () => { await this.#publicBody(opId, entry) },
    }
    this.#deferredInputs.set(opId, input)
    return input
  }

  /**
   * Hold a public op this device's store has under `public-op/<opId>` without reading it (warm open):
   * the sealed local cache folded it, and `held` is the cache's order fields and operation id.
   */
  holdStoredPublicOp(opId: string, held: { readonly order: KernelOperationOrder; readonly operationId: string }): void {
    if (this.#publicOps.has(opId)) return
    this.#publicOps.set(opId, { body: null, held })
    this.#trustedOpIds.add(opId)
    if (bytesToHex(held.order.author) === this.#identity.publicKey && bytesToHex(held.order.logId) === this.#logId) {
      this.#rememberOwn('public', held.operationId, opId)
    }
  }

  /**
   * Hold an envelope this device's store has under `enc-env/<digest>` without reading it (warm
   * open): `head` comes from `fact-heads`, `held` from the sealed local cache that folded its op.
   * It stays deferred (encrypted, unread) until a replay needs it.
   */
  holdStoredEnvelope(digest: string, head: EnvelopeHead, held: { readonly order: KernelOperationOrder; readonly operationId: string }): void {
    if (this.#envelopes.has(digest)) return
    if (this.#packed.holdsDigest(digest)) this.#unpacked.add(digest)
    this.#envelopes.set(digest, { digest, head, body: null, fromStore: true })
    this.#deferred.set(digest, held.order)
    this.#touch(head.opId)
    this.#deferredOperationIds.set(head.opId, held.operationId)
    this.#deferredByOp.set(head.opId, digest)
    if (bytesToHex(held.order.author) === this.#identity.publicKey && bytesToHex(held.order.logId) === this.#logId) {
      this.#rememberOwn(requestPartition('encrypted', head.group), held.operationId, head.opId)
    }
  }

  /**
   * Leave the store-read envelopes of ops the sealed local cache folded encrypted until a replay
   * needs them. `byOpId` holds the cache's outcomes by op id: the order fields and operation id of every
   * suffix op, so own ops keep their operation-id idempotency without being decrypted. Envelopes
   * that hide their author are decrypted as before.
   */
  deferCovered(byOpId: ReadonlyMap<string, { readonly order: KernelOperationOrder; readonly operationId: string }>): void {
    if (this.requireExactEnvelopeAuthentication) return
    const self = this.#identity.publicKey
    for (const digest of [...this.#undecrypted]) {
      const entry = this.#envelopes.get(digest)
      if (entry === undefined || entry.fromStore !== true || entry.decrypted !== undefined || entry.body === null) continue
      const opId = entry.head.opId
      const known = byOpId.get(opId)
      if (known === undefined || known.order.visibility !== 'encrypted' || !sameBytes(entry.body.envelope.author, known.order.author)) continue
      this.#undecrypted.delete(digest)
      this.#triedKeyCount.delete(digest)
      this.#deferred.set(digest, known.order)
      this.#touch(opId)
      this.#deferredOperationIds.set(opId, known.operationId)
      this.#deferredByOp.set(opId, digest)
      if (bytesToHex(known.order.author) === self && bytesToHex(known.order.logId) === this.#logId) {
        this.#rememberOwn(requestPartition('encrypted', entry.head.group), known.operationId, opId)
      }
    }
  }

  /** A kernel input whose core is decrypted (and checked against `order`) on `load()`. */
  #deferredInput(opId: string, entry: StoredEncryptedEnvelope, group: string, epoch: number): KernelOperationInput {
    const known = this.#deferredInputs.get(opId)
    if (known !== undefined && known.group === group && known.epoch === epoch) return known
    const order = this.#deferred.get(entry.digest)!
    const operationId = this.#deferredOperationIds.get(opId)
    const input: KernelOperationInput = {
      opId: hexToBytes(opId),
      get core(): OperationCore {
        if (entry.decrypted === undefined) throw new Error('KERNEL_INPUT_NOT_LOADED')
        return entry.decrypted.core
      },
      verified: true,
      get group(): string { return entry.decrypted?.core.encryptionContext?.group ?? group },
      get epoch(): number { return entry.decrypted?.core.encryptionContext?.epoch ?? epoch },
      order,
      load: async () => {
        const pending = this.#localPending.get(opId)
        if (entry.decrypted === undefined && pending !== undefined && pending.currentEnvelopeDigest === entry.digest) {
          // Own pending op: the local-pending record holds the signed plaintext of this envelope.
          entry.decrypted = { opId, signed: pending.signed, core: pending.core }
          this.#touch(opId)
        }
        if (entry.decrypted === undefined) {
          const keys = this.#candidates?.(group, epoch) ?? []
          if (keys.length > 0) await this.#decryptOne(entry.digest, entry, group, keys)
        }
        const core = entry.decrypted?.core
        if (core === undefined) throw new Error('KERNEL_INPUT_UNAVAILABLE')
        // The cache's order fields must be the op's own (it is this device's sealed artifact).
        if (core.authorTimestampMs !== order.authorTimestampMs || !sameBytes(core.author, order.author) || !sameBytes(core.logId, order.logId) ||
          core.operationId !== operationId) throw new Error('KERNEL_INPUT_ORDER_MISMATCH')
        this.#deferred.delete(entry.digest)
        this.#touch(opId)
        if (this.#deferredByOp.get(opId) === entry.digest) this.#deferredByOp.delete(opId)
      },
    }
    this.#deferredInputs.set(opId, input)
    return input
  }

  // ---- fact packs ----

  /**
   * Adopt a monotonically growing journal index. Live adoption holds new facts as lazy inputs
   * before announcing them; a warm open defers that step until its sealed cache identifies coverage.
   */
  adoptPacks(bytes: Uint8Array, options: { readonly defer?: boolean; readonly source?: string } = {}): boolean {
    return this.#adoptPacked(PackedFacts.decode(bytes), options)
  }

  #adoptPacked(incoming: PackedFacts, options: { readonly defer?: boolean; readonly source?: string } = {}): boolean {
    const next = this.#packed.merge(incoming)
    if (next === this.#packed) return false
    const fresh: { readonly digest: string; readonly opId: string }[] = []
    for (let i = 0; i < next.size; i++) {
      const digest = next.digestAt(i)
      if (!this.#privateIds.has(digest)) fresh.push({ digest, opId: next.opIdAt(i) })
    }
    this.#packed = next
    this.#lastPacked = undefined
    this.#privateIds.setBase(next.size === 0 ? null : { size: next.size, has: d => next.holdsDigest(d), sorted: () => next.sortedDigests() })
    for (const digest of this.#envelopes.keys()) if (next.holdsDigest(digest)) this.#unpacked.add(digest)
    if (options.defer !== true) {
      for (const { digest, opId } of fresh) {
        this.#unpack(opId)
        this.#recordDelta('private', digest, options.source)
      }
    }
    return fresh.length > 0
  }

  /** Content hashes of authoritative journal packs; these are deliberately not CAS GC roots. */
  get packHashes(): readonly string[] { return this.#packed.packs }

  /** Warm-cache coverage can lag a sibling's index even when its latest packed op was covered. */
  unpackUncovered(isCovered: (opId: string) => boolean): void {
    for (let i = 0; i < this.#packed.size; i++) {
      const opId = this.#packed.opIdAt(i)
      if (!isCovered(opId)) this.#unpack(opId)
    }
  }

  /** True when a packed op is held unpacked again (an input of the next pass). */
  isUnpackedOp(opId: string): boolean {
    const recs = this.#packed.recordsOf(opId)
    return recs.length > 0 && recs.every(i => this.#unpacked.has(this.#packed.digestAt(i)))
  }

  /** True when the envelope `digest` is held in a fact pack. */
  isPackedDigest(digest: string): boolean { return this.#packed.holdsDigest(digest) }

  /** The packed op that sorts last (canonical order), or null without packs. */
  get lastPackedOpId(): string | null {
    if (this.#lastPacked === undefined) {
      let best: { opId: string; ts: bigint; author: Uint8Array } | null = null
      for (let i = 0; i < this.#packed.size; i++) {
        const ts = this.#packed.timestampAt(i)
        if (best !== null && ts < best.ts) continue
        const author = this.#packed.authorAt(i), opId = this.#packed.opIdAt(i)
        if (best === null || ts > best.ts) { best = { opId, ts, author }; continue }
        const c = compareAuthor(author, best.author)
        if (c > 0 || (c === 0 && opId > best.opId)) best = { opId, ts, author }
      }
      this.#lastPacked = best
    }
    return this.#lastPacked?.opId ?? null
  }

  /** Raw bytes of a packed envelope (re-reading the index once when a sibling tab packed it). */
  async #packedRaw(digest: string): Promise<Uint8Array | null> {
    let index = this.#packed, i = index.recordOfDigest(digest)
    if (i < 0) {
      const record = await this.#store.get(`${this.#prefix}/${FACT_PACKS_KEY}`)
      if (record === null) return null
      // A body read must not silently adopt unrelated sibling facts. The store feed (or index
      // publication) will adopt them, enqueue their lazy inputs and schedule materialization.
      index = PackedFacts.decode(record)
      i = index.recordOfDigest(digest)
      if (i < 0) return null
    }
    const hash = index.packAt(i)
    let pack = this.#packCache.get(hash)
    if (pack === undefined) {
      const bytes = await this.#store.get(`${FACT_PACK_PREFIX}${hash}`)
      check(bytes !== null, 'FACT_PACK_NOT_STORED')
      check(factPackHash(bytes) === hash, 'FACT_STORE_CORRUPT')
      pack = decodeFactPack(bytes)
      this.#packCache.set(hash, pack)
      while (this.#packCache.size > 4) this.#packCache.delete(this.#packCache.keys().next().value!)
    }
    const raw = pack.get(digest)
    check(raw !== undefined && bytesToHex(encryptedEnvelopeDigest(raw)) === digest, 'FACT_STORE_CORRUPT')
    return raw
  }

  /** Hold a packed op's envelopes as deferred entries again (a replay below the fold needs it). */
  #unpack(opId: string): void {
    for (const i of this.#packed.recordsOf(opId)) {
      const digest = this.#packed.digestAt(i)
      if (this.#envelopes.has(digest)) continue
      this.#unpacked.add(digest)
      this.#trustedOpIds.add(opId) // verified before it was folded and packed
      this.holdStoredEnvelope(digest, { opId, group: this.#packed.groupAt(i), epoch: this.#packed.epochAt(i) }, { order: this.#packedOrder(i), operationId: this.#packed.operationIdAt(i) })
    }
  }

  /** Kernel input of a packed op (its envelope decrypts on `load()`), or undefined. */
  packedInput(opId: string): KernelOperationInput | undefined {
    if (!this.#packed.holdsOp(opId)) return undefined
    this.#unpack(opId)
    for (const i of this.#packed.recordsOf(opId)) this.#restore.add(this.#packed.digestAt(i))
    return this.#envelopeInput(opId)
  }

  /** Packed envelopes a rewind put back into the suffix, to store under their own keys again. */
  readonly #restore = new Set<string>()

  /** Store the envelopes of packed ops back in the suffix under their own keys (see `packedInput`). */
  async storeUnpacked(): Promise<void> {
    const batch: BytesStoreEntry[] = []
    for (const digest of [...this.#restore]) {
      this.#restore.delete(digest)
      if (!this.#envelopes.has(digest)) continue
      const raw = await this.#packedRaw(digest)
      if (raw !== null) batch.push({ key: `${this.#prefix}/enc-env/${digest}`, value: raw })
    }
    for (let i = 0; i < batch.length; i += 128) await writeBytesMany(this.#store, batch.slice(i, i + 128), { durability: 'relaxed' })
  }

  /** Unpack every packed op, so `kernelInputs` holds every op (a full replay, history admission). */
  unpackAll(): void {
    if (this.#unpacked.size >= this.#packed.size) return
    for (let i = 0; i < this.#packed.size; i++) if (!this.#envelopes.has(this.#packed.digestAt(i))) this.#unpack(this.#packed.opIdAt(i))
  }

  /**
   * Move the envelopes of folded ops (`opIds`, in canonical order) into fact packs of
   * `FACT_PACK_OPS` ops: durable immutable journal bodies, then an atomic index union, then the per-envelope store keys
   * and in-memory entries are dropped. Only settled encrypted ops whose order fields are known
   * pack (own `local-pending` ops and public ops stay). Ops already packed and unpacked for a
   * replay are dropped from memory again. Without cross-writer compare-and-swap, original keys
   * remain. A failed publication never deletes a fact. Newly discovered sibling facts are lazy
   * inputs and must be materialized by the caller before it persists another local cache.
   */
  async packFolded(opIds: readonly string[]): Promise<FactPackResult> {
    if (this.#store.compareAndSwap === undefined) return { consumed: 0, changed: false }
    const ready: PackedEnvelope[][] = [], readyOps: string[][] = [], repacked: string[] = []
    let cur: PackedEnvelope[] = [], curOps: string[] = [], consumed = 0
    for (let at = 0; at < opIds.length; at++) {
      const opId = opIds[at]!
      if (this.#packed.holdsOp(opId)) { repacked.push(opId); if (curOps.length === 0) consumed = at + 1; continue }
      if (this.#publicOps.has(opId) || this.#localPending.has(opId)) continue
      const digests = [...this.#envelopes.digestsOf(opId) ?? []]
      if (digests.length === 0) continue
      const envs: PackedEnvelope[] = []
      for (const digest of digests) {
        const entry = this.#envelopes.get(digest)!
        const order = entry.decrypted?.core ?? this.#deferred.get(digest)
        const operationId = entry.decrypted?.core.operationId ?? this.#deferredOperationIds.get(opId)
        const body = order === undefined || operationId === undefined ? null : await this.#stored(() => this.#envelopeBody(entry))
        if (order === undefined || operationId === undefined || body === null) break
        envs.push({ opId, digest, logId: order.logId, authorTimestampMs: order.authorTimestampMs, author: order.author, group: entry.head.group, epoch: entry.head.epoch, operationId, raw: body.raw })
      }
      if (envs.length !== digests.length) continue
      cur.push(...envs); curOps.push(opId)
      if (curOps.length === this.packOps) { ready.push(cur); readyOps.push(curOps); cur = []; curOps = []; consumed = at + 1 }
    }
    let publishedIndex: PackedFacts | null = null
    if (ready.length > 0) {
      const hashes: string[] = []
      for (const pack of ready) {
        const bytes = encodeFactPack(pack), hash = factPackHash(bytes)
        await this.#store.put(`${FACT_PACK_PREFIX}${hash}`, bytes, { durability: 'strict' })
        hashes.push(hash)
      }
      const key = `${this.#prefix}/${FACT_PACKS_KEY}`
      let published = false
      for (let attempt = 0; attempt < 16; attempt++) {
        const expected = await this.#store.get(key)
        const current = expected === null ? PackedFacts.empty() : PackedFacts.decode(expected)
        const next = current.merge(this.#packed).with(hashes, ready)
        if (next !== current && !await this.#store.compareAndSwap(key, expected, next.encode(), { durability: 'strict' })) continue
        publishedIndex = next
        published = true
        break
      }
      if (!published) return { consumed: 0, changed: false }
    }
    const keys: string[] = [], dropped: string[] = []
    const published = publishedIndex ?? this.#packed
    for (const opId of [...readyOps.flat(), ...repacked]) {
      for (const digest of [...this.#envelopes.digestsOf(opId) ?? []]) {
        if (!published.holdsDigest(digest)) continue // a rewrapped envelope that arrived later stays held
        keys.push(`${this.#prefix}/enc-env/${digest}`)
        dropped.push(digest)
      }
    }
    if (keys.length > 0) {
      if (this.#store.deleteMany !== undefined) await this.#store.deleteMany(keys)
      else for (const key of keys) await this.#store.delete?.(key)
    }
    // If eviction throws, leave live adoption to the index change feed. Adopting earlier would
    // hide its new-fact signal from a later retry without ever returning changed to the caller.
    const changed = publishedIndex !== null && this.#adoptPacked(publishedIndex, { source: FACTS_SOURCE_STORE })
    for (const digest of dropped) this.#dropHeld(digest)
    return { consumed, changed }
  }

  /**
   * Packed ops held unpacked (a rewind replayed them) that the kernel has folded again
   * (`isFolded`) leave memory and their stored-back keys again.
   */
  async dropRefolded(isFolded: (opId: string) => boolean): Promise<void> {
    if (this.#store.compareAndSwap === undefined || this.#unpacked.size === 0) return
    const keys: string[] = []
    for (const digest of [...this.#unpacked]) {
      const opId = this.#envelopes.get(digest)?.head.opId
      if (opId === undefined) { this.#unpacked.delete(digest); continue }
      if (!isFolded(opId)) continue
      keys.push(`${this.#prefix}/enc-env/${digest}`)
      this.#restore.delete(digest)
      this.#dropHeld(digest)
    }
    if (keys.length === 0) return
    if (this.#store.deleteMany !== undefined) await this.#store.deleteMany(keys)
    else for (const key of keys) await this.#store.delete?.(key)
  }

  /** Drop the in-memory entry of an envelope held in a pack. */
  #dropHeld(digest: string): void {
    const entry = this.#envelopes.get(digest)
    if (entry === undefined) return
    const opId = entry.head.opId
    const operationId = entry.decrypted?.core.operationId ?? this.#deferredOperationIds.get(opId)
    this.#envelopes.delete(digest)
    this.#unpacked.delete(digest)
    this.#deferred.delete(digest)
    this.#undecrypted.delete(digest)
    this.#triedKeyCount.delete(digest)
    if (this.#deferredByOp.get(opId) === digest) this.#deferredByOp.delete(opId)
    if (this.#envelopes.holdsOp(opId)) return
    this.#deferredInputs.delete(opId)
    this.#kernelInputs.delete(opId)
    this.#deferredOperationIds.delete(opId)
    if (operationId !== undefined) this.#forgetOwn(requestPartition('encrypted', entry.head.group), operationId, opId)
  }

  /**
   * Compact held public operations already covered by a verified/pinned checkpoint frontier.
   * Deletes them from both memory (`#publicOps` / `#publicIds`) and durable storage (`public-op/*`).
   * Never drops an op still in `#localPending`. Returns the count of compacted ops.
   */
  async compactPublicOps(opIds: Iterable<string>): Promise<number> {
    const keys: string[] = []
    for (const opId of opIds) {
      if (this.#localPending.has(opId) || this.#isProtectedPublic(opId)) continue
      const entry = this.#publicOps.get(opId)
      if (entry === undefined) continue
      const operationId = entry.body?.core.operationId ?? entry.held?.operationId
      this.#publicOps.delete(opId)
      this.#kernelInputs.delete(opId)
      if (operationId !== undefined) this.#forgetOwn('public', operationId, opId)
      keys.push(`${this.#prefix}/public-op/${opId}`)
    }
    if (keys.length === 0) return 0
    if (this.#store.deleteMany !== undefined) await this.#store.deleteMany(keys)
    else for (const key of keys) await this.#store.delete?.(key)
    return keys.length
  }

  // ---- trusted op ids ----

  trust(opIds: Iterable<string>): void { for (const id of opIds) this.#trustedOpIds.add(id) }

  // ---- local authoring ----

  /** Durably store a public op this identity authored. */
  async addOwnPublicOp(opId: string, raw: Uint8Array, signed: SignedOperation, core: OperationCore): Promise<void> {
    await this.#store.put(`${this.#prefix}/public-op/${opId}`, raw, { durability: 'strict' })
    this.#publicOps.set(opId, { body: { raw, signed, core } })
    this.#rememberOwn(operationRequestIdentity(core).partition, core.operationId, opId)
  }

  /** Durably store an encrypted op this identity authored: its envelope plus its `local-pending` record. */
  async addOwnEncryptedOp(input: {
    readonly opId: string
    readonly raw: Uint8Array
    readonly signed: SignedOperation
    readonly core: OperationCore
    readonly envelope: EncryptedOperationEnvelope
    readonly envelopeBytes: Uint8Array
    readonly envelopeDigest: string
    readonly epoch: number
    readonly commitment: string
  }): Promise<void> {
    // One atomic multi-key write: the envelope and its pending record land together.
    await writeBytesMany(this.#store, [
      { key: `${this.#prefix}/enc-env/${input.envelopeDigest}`, value: input.envelopeBytes },
      { key: `${this.#prefix}/local-pending/${input.opId}`, value: encodeLocalPending(input.raw, input.envelopeDigest, input.epoch, input.commitment) },
    ], { durability: 'strict' })
    this.#rememberOwn(operationRequestIdentity(input.core).partition, input.core.operationId, input.opId)
    this.#envelopes.set(input.envelopeDigest, {
      digest: input.envelopeDigest,
      head: envelopeHead(input.envelope),
      body: { raw: input.envelopeBytes, envelope: input.envelope },
      decrypted: { opId: input.opId, signed: input.signed, core: input.core },
    })
    this.#localPending.set(input.opId, {
      raw: input.raw,
      signed: input.signed,
      core: input.core,
      currentEnvelopeDigest: input.envelopeDigest,
      currentEpoch: input.epoch,
      currentCommitment: input.commitment,
    })
  }

  /** Key group named by a held envelope's header, or null when the envelope is unknown. */
  envelopeGroup(digest: string): string | null {
    const entry = this.#envelopes.get(digest)
    if (entry !== undefined) return entry.head.group
    const i = this.#packed.recordOfDigest(digest)
    return i < 0 ? null : this.#packed.groupAt(i)
  }

  /** Own encrypted ops no remote member has retained yet. */
  pendingLocalOps(): IterableIterator<[string, Readonly<LocalPendingOp>]> {
    return this.#localPending.entries()
  }

  /**
   * Replace a pending op's envelope with one sealed under a newer epoch (reconnect rewrapping). The
   * superseded envelope is dropped unless a remote member already retained the op.
   */
  async rewrapPending(opId: string, next: {
    readonly envelope: EncryptedOperationEnvelope
    readonly envelopeBytes: Uint8Array
    readonly envelopeDigest: string
    readonly epoch: number
    readonly commitment: string
  }): Promise<void> {
    const pending = this.#localPending.get(opId)
    if (pending === undefined) return
    const oldRetentions = this.#retentions.get(opId)
    const oldRetainedRemotely = oldRetentions !== undefined && [...oldRetentions.values()].some(r => r.signer !== this.#identity.publicKey)
    if (!oldRetainedRemotely && !this.#isProtectedEnvelope(pending.currentEnvelopeDigest) && this.#envelopes.has(pending.currentEnvelopeDigest)) {
      this.#envelopes.delete(pending.currentEnvelopeDigest)
      await this.#store.delete?.(`${this.#prefix}/enc-env/${pending.currentEnvelopeDigest}`)
    }
    await this.#store.put(`${this.#prefix}/enc-env/${next.envelopeDigest}`, next.envelopeBytes)
    this.#envelopes.set(next.envelopeDigest, {
      digest: next.envelopeDigest,
      head: envelopeHead(next.envelope),
      body: { raw: next.envelopeBytes, envelope: next.envelope },
      decrypted: { opId, signed: pending.signed, core: pending.core },
    })
    pending.currentEpoch = next.epoch
    pending.currentEnvelopeDigest = next.envelopeDigest
    pending.currentCommitment = next.commitment
    await this.#store.put(`${this.#prefix}/local-pending/${opId}`, encodeLocalPending(pending.raw, next.envelopeDigest, next.epoch, next.commitment))
  }

  /**
   * Drop `local-pending` records of own ops that a remote member has retained: they are no longer
   * pending, so they are neither rewrapped on later rotations nor kept as a second plaintext copy.
   */
  async settleLocalPending(isMember: (publicKey: string) => boolean, opIds: Iterable<string> = this.#localPending.keys()): Promise<void> {
    const settled: string[] = []
    for (const opId of opIds) {
      if (!this.#localPending.has(opId)) continue
      const byPeer = this.#retentions.get(opId)
      if (byPeer === undefined) continue
      for (const signer of byPeer.keys()) {
        if (signer !== this.#identity.publicKey && isMember(signer)) { settled.push(opId); break }
      }
    }
    await this.#dropLocalPending(settled)
  }

  /**
   * Note envelopes (by digest) of own ops that a host or peer has stored. A sent envelope cannot
   * be recalled, so rewrapping it on a later rotation hides nothing from a removed member; it only
   * adds a second envelope of the same op for every reader to fetch. Noting is synchronous and
   * writes nothing: the records are dropped when a rotation would otherwise rewrap them
   * (`dropSettled`), or in bulk once many are noted (`settleDelivered`). Returns how many are noted.
   */
  noteDelivered(digests: Iterable<string>): number {
    for (const digest of digests) this.#delivered.add(digest)
    return this.#delivered.size
  }

  /** True when `noteDelivered` named this envelope digest and it is not settled yet. */
  isDelivered(envelopeDigest: string): boolean { return this.#delivered.has(envelopeDigest) }

  /** Drop the `local-pending` records of these delivered own ops (the rewrap pass found them settled). */
  async dropSettled(opIds: readonly string[]): Promise<void> {
    for (const opId of opIds) {
      const pending = this.#localPending.get(opId)
      if (pending !== undefined) this.#delivered.delete(pending.currentEnvelopeDigest)
    }
    await this.#dropLocalPending(opIds)
  }

  /**
   * Drop the `local-pending` records of every own op whose current envelope was noted delivered,
   * unless `keep` says otherwise, and forget the noted digests. Returns how many were settled.
   */
  async settleDelivered(keep: (pending: Readonly<LocalPendingOp>) => boolean): Promise<number> {
    const settled: string[] = []
    for (const [opId, pending] of this.#localPending) {
      if (this.#delivered.has(pending.currentEnvelopeDigest) && !keep(pending)) settled.push(opId)
    }
    this.#delivered.clear()
    await this.#dropLocalPending(settled)
    return settled.length
  }

  async #dropLocalPending(opIds: readonly string[]): Promise<void> {
    if (opIds.length === 0) return
    for (const opId of opIds) this.#localPending.delete(opId)
    const keys = opIds.map(opId => `${this.#prefix}/local-pending/${opId}`)
    if (this.#store.deleteMany !== undefined) await this.#store.deleteMany(keys)
    else for (const key of keys) await this.#store.delete?.(key)
  }

  // ---- evidence & retention ----

  /** Durably add admission evidence (created locally or supplied by the caller). */
  async addEvidence(evidence: AdmissionEvidence, extra: readonly BytesStoreEntry[] = []): Promise<string> {
    const key = await evidenceDigest(evidence)
    this.#evidence.set(key, evidence)
    await writeBytesMany(this.#store, [{ key: `${this.#prefix}/evidence/${key}`, value: encodeRecord(evidence) }, ...extra], { durability: 'strict' })
    return key
  }

  /**
   * Drop superseded admission evidence (`AdmissionDecision.supersededEvidence`): its body leaves
   * memory and the store, its digest stays a held fact id, so sync never pulls it back and a
   * reopen never re-evaluates it. Returns how many were dropped.
   */
  async supersedeEvidence(evidence: readonly AdmissionEvidence[]): Promise<number> {
    const keys: string[] = []
    for (const ev of evidence) {
      const key = await evidenceDigest(ev)
      if (this.#evidence.has(key) && !this.#supersededEvidence.has(key)) keys.push(key)
    }
    if (keys.length === 0) return 0
    // The tombstone lands first: a crash in between leaves a tombstone beside a body, which hydrate drops.
    await writeBytesMany(this.#store, keys.map(key => ({ key: `${this.#prefix}/superseded-evidence/${key}`, value: new Uint8Array(0) })), { durability: 'strict' })
    for (const key of keys) {
      this.#supersededEvidence.add(key)
      this.#evidence.drop(key)
    }
    const stale = keys.map(key => `${this.#prefix}/evidence/${key}`)
    if (this.#store.deleteMany !== undefined) await this.#store.deleteMany(stale)
    else for (const key of stale) await this.#store.delete?.(key)
    return keys.length
  }

  get supersededEvidenceCount(): number { return this.#supersededEvidence.size }

  /** Index a (batch) retention receipt under every op it covers; true if anything was new. */
  #indexRetention(ev: RetentionEvidence): boolean {
    let added = false
    for (const opId of ev.payload.items) {
      if (typeof opId !== 'string') continue
      let byPeer = this.#retentions.get(opId)
      if (byPeer === undefined) { byPeer = new Map(); this.#retentions.set(opId, byPeer) }
      if (!byPeer.has(ev.signer)) { byPeer.set(ev.signer, ev); added = true }
    }
    return added
  }

  /**
   * Sign ONE retention receipt covering every newly retained item (sync v3), instead of one
   * signature, store write and gossip fact per operation. Never signs for ops this replica does
   * not hold.
   */
  async retainMany(opIds: Iterable<string>): Promise<readonly RetentionEvidence[]> {
    const self = this.#identity.publicKey
    const held = [...new Set(opIds)].filter(opId => this.holdsOp(opId))
    const own = (): RetentionEvidence[] => [...new Set(held.map(opId => this.#retentions.get(opId)!.get(self)!))]
    if (held.length === 0) return []
    const fresh = held.filter(opId => this.#retentions.get(opId)?.get(self) === undefined)
    if (fresh.length === 0) return own()
    const evidence = await signRecord('operation-retention', {
      applicationId: this.#applicationId,
      peer: self,
      storageId: this.#storageId,
      items: fresh,
    }, this.#identity)
    for (const opId of fresh) {
      let byPeer = this.#retentions.get(opId)
      if (byPeer === undefined) { byPeer = new Map(); this.#retentions.set(opId, byPeer) }
      byPeer.set(self, evidence)
    }
    await this.#store.put(`${this.#prefix}/retention/${await recordDigest(evidence.payload)}`, encodeRecord(evidence), { durability: 'relaxed' })
    this.emit()
    return own()
  }

  // ---- peer ingest ----

  /**
   * Verify, persist and index a batch of peer facts (CAS nodes are the caller's). Ops are verified
   * (signature + id) before they count; envelopes are queued for decryption; retention receipts
   * from non-members are ignored; evidence is stored for the history policy to judge.
   */
  async ingest(facts: SessionFacts, source: string | undefined, isMember: (publicKey: string) => boolean, beforePersist?: () => void): Promise<FactIngestResult> {
    const storeBatch: BytesStoreEntry[] = []
    const stagedPublicOps: { readonly opId: string; readonly entry: StoredPublicOp }[] = []
    const seenNewPublic = new Set<string>()
    const stagedEnvelopes: { readonly digest: string; readonly entry: StoredEncryptedEnvelope }[] = []
    const seenNewEnv = new Set<string>()
    const stagedRetentions: RetentionEvidence[] = []
    const stagedEvidence: { readonly key: string; readonly ev: AdmissionEvidence }[] = []
    const seenNewEvidence = new Set<string>()
    let projectedOpCount = this.#publicOps.size + this.envelopeCount

    // Dedupe on the content-derived id before paying for signature verification, then verify
    // the batch concurrently (WebCrypto ML-DSA-65 where the platform has it). Order is unchanged.
    const candidates: { readonly raw: Uint8Array; readonly signed: SignedOperation }[] = []
    const candidateIds = new Set<string>()
    for (const raw of facts.publicOps ?? []) {
      const signed = decodeSignedOperation(raw)
      const id = bytesToHex(operationIdDigest(signed.coreBytes))
      if (this.#publicOps.has(id) || candidateIds.has(id)) continue
      candidateIds.add(id)
      candidates.push({ raw, signed })
    }
    const verifiedAll: (Awaited<ReturnType<typeof verifySignedOperation>> | Error)[] = []
    for (let i = 0; i < candidates.length; i += 256) {
      verifiedAll.push(...await Promise.all(candidates.slice(i, i + 256).map(c => verifySignedOperation(c.signed).catch((err: unknown) => err instanceof Error ? err : new Error(String(err))))))
    }
    for (let i = 0; i < candidates.length; i++) {
      const { raw, signed } = candidates[i]!
      const verified = verifiedAll[i]!
      // The first invalid op fails the batch, exactly as the sequential loop did.
      if (verified instanceof Error) throw verified
      if (verified.core.visibility !== 'public') continue
      const opId = bytesToHex(verified.opId)
      if (this.#publicOps.has(opId) || seenNewPublic.has(opId)) continue
      check(projectedOpCount < this.#maxOperations, 'SESSION_OPERATION_LIMIT')
      projectedOpCount++
      seenNewPublic.add(opId)
      const copy = raw.slice()
      storeBatch.push({ key: `${this.#prefix}/public-op/${opId}`, value: copy })
      stagedPublicOps.push({ opId, entry: { body: { raw: copy, signed, core: verified.core } } })
    }

    for (const raw of facts.encryptedEnvelopes ?? []) {
      const digest = bytesToHex(encryptedEnvelopeDigest(raw))
      if (this.#envelopes.has(digest) || seenNewEnv.has(digest) || this.#packed.holdsDigest(digest)) continue
      const envelope = decodeEncryptedEnvelope(raw)
      check(projectedOpCount < this.#maxOperations, 'SESSION_OPERATION_LIMIT')
      projectedOpCount++
      seenNewEnv.add(digest)
      const copy = raw.slice()
      storeBatch.push({ key: `${this.#prefix}/enc-env/${digest}`, value: copy })
      stagedEnvelopes.push({ digest, entry: { digest, head: envelopeHead(envelope), body: { raw: copy, envelope } } })
    }

    for (const ev of facts.retentions ?? []) {
      if (ev.payload.applicationId !== this.#applicationId || !Array.isArray(ev.payload.items)) continue
      if (ev.payload.items.length > MAX_RETENTION_ITEMS || ev.payload.peer !== ev.signer) continue
      // Receipts from non-members are spam: never verified, persisted or regossiped.
      if (!isMember(ev.signer)) continue
      // Verify once per batch receipt, and only if it says something new.
      if (ev.payload.items.every((opId: string) => this.#retentions.get(opId)?.has(ev.signer) === true)) continue
      await verifyRecord('operation-retention', ev, ev.signer)
      stagedRetentions.push(ev)
      storeBatch.push({ key: `${this.#prefix}/retention/${await recordDigest(ev.payload)}`, value: encodeRecord(ev) })
    }

    let projectedEvidenceCount = this.#evidence.size
    for (const ev of facts.evidence ?? []) {
      if (ev === null || typeof ev !== 'object' || typeof ev.kind !== 'string') continue
      const payloadLogId = (ev.payload as { readonly logId?: unknown } | null)?.logId
      if (typeof payloadLogId === 'string' && payloadLogId !== this.#logId) continue
      const key = await evidenceDigest(ev)
      if (this.#evidence.has(key) || this.#supersededEvidence.has(key) || seenNewEvidence.has(key)) continue
      check(projectedEvidenceCount < this.#maxOperations, 'SESSION_EVIDENCE_LIMIT')
      projectedEvidenceCount++
      seenNewEvidence.add(key)
      stagedEvidence.push({ key, ev })
      storeBatch.push({ key: `${this.#prefix}/evidence/${key}`, value: encodeRecord(ev) })
    }

    if (storeBatch.length > 0) beforePersist?.()
    for (let i = 0; i < storeBatch.length; i += 128) {
      await writeBytesMany(this.#store, storeBatch.slice(i, i + 128), { durability: 'relaxed' })
    }

    let materialize = false, changed = false
    const retainedOpIds: string[] = []
    for (const item of stagedPublicOps) {
      this.#publicOps.setFrom(item.opId, item.entry, source)
      materialize = changed = true
    }
    for (const item of stagedEnvelopes) {
      this.#envelopes.setFrom(item.digest, item.entry, source)
      this.#undecrypted.add(item.digest)
      materialize = changed = true
    }
    for (const ev of stagedRetentions) {
      if (!this.#indexRetention(ev)) continue
      changed = true
      if (ev.signer !== this.#identity.publicKey) {
        for (const opId of ev.payload.items) if (typeof opId === 'string') retainedOpIds.push(opId)
      }
    }
    for (const item of stagedEvidence) {
      this.#evidence.setFrom(item.key, item.ev, source)
      materialize = changed = true
    }
    return { materialize, changed, retainedOpIds }
  }

  // ---- store hydration (cold open and multi-tab sync) ----

  /**
   * Index one persisted fact entry (`rest` is the key below `v2/<logId>/`); `source` tags facts a
   * sibling tab wrote. Returns true when the entry was new. Keys this store does not own return false.
   */
  async ingestStoreEntry(rest: string, value: Uint8Array, source?: string): Promise<boolean> {
    if (rest.startsWith('public-op/')) {
      const opId = rest.slice('public-op/'.length)
      if (this.#publicOps.has(opId) || !HEX32.test(opId)) return false
      try {
        // Trust shortcut: public ops in this device's own store were ML-DSA-65-verified and keyed by
        // their verified op id at ingress, so cold open neither re-hashes nor re-verifies them.
        const signed = decodeTrustedSignedOperation(value)
        const core = decodeTrustedOperationCore(signed.coreBytes)
        if (core.visibility !== 'public') return false
        this.#publicOps.setFrom(opId, { body: { raw: value.slice(), signed, core } }, source)
        return true
      } catch { return false }
    }
    if (rest.startsWith('enc-env/')) {
      // The store key is the envelope digest this replica computed when it stored the bytes.
      const digest = rest.slice('enc-env/'.length)
      if (this.#envelopes.has(digest) || !HEX32.test(digest)) return false
      if (this.#packed.holdsDigest(digest)) this.#unpacked.add(digest) // stored back by `storeUnpacked`
      try {
        const envelope = decodeTrustedEncryptedEnvelope(value)
        this.#envelopes.setFrom(digest, { digest, head: envelopeHead(envelope), body: { raw: value, envelope }, fromStore: true }, source)
        this.#undecrypted.add(digest)
        return true
      } catch { return false }
    }
    if (rest === FACT_PACKS_KEY) {
      return this.adoptPacks(value, { ...(source === undefined ? {} : { source }) })
    }
    if (rest.startsWith('local-pending/')) {
      const opId = rest.slice('local-pending/'.length)
      if (!HEX32.test(opId) || this.#localPending.has(opId)) return false
      try {
        const rec = decodeLocalPending(value)
        this.#trustedOpIds.add(opId) // authored and signed by this device
        // The signed op and its core are decoded on first use: a warm open whose local cache
        // folded this op never needs them.
        let signed: SignedOperation | undefined
        let core: OperationCore | undefined
        this.#localPending.set(opId, {
          raw: rec.raw,
          get signed(): SignedOperation { return signed ??= decodeTrustedSignedOperation(rec.raw) },
          get core(): OperationCore { return core ??= decodeTrustedOperationCore(this.signed.coreBytes) },
          currentEnvelopeDigest: rec.envelopeDigest,
          currentEpoch: rec.epoch,
          currentCommitment: rec.commitment,
        })
        return true
      } catch { return false }
    }
    if (rest.startsWith('retention/')) {
      try {
        const ev = decodeRecord<RetentionEvidence>(value)
        return Array.isArray(ev.payload.items) && this.#indexRetention(ev)
      } catch { return false }
    }
    if (rest.startsWith('superseded-evidence/')) {
      const key = rest.slice('superseded-evidence/'.length)
      if (!HEX32.test(key) || this.#supersededEvidence.has(key)) return false
      this.#supersededEvidence.add(key)
      if (this.#evidence.has(key)) this.#evidence.drop(key)
      else this.#publicIds.add(key)
      return true
    }
    if (rest.startsWith('evidence/')) {
      if (this.#evidence.has(rest.slice('evidence/'.length))) return false
      try {
        const ev = decodeRecord<AdmissionEvidence>(value)
        const key = await evidenceDigest(ev)
        if (this.#evidence.has(key) || this.#supersededEvidence.has(key)) return false
        this.#evidence.setFrom(key, ev, source)
        return true
      } catch { return false }
    }
    return false
  }

  /** True when the fact a store key holds (below `v2/<logId>/`) is already in memory. */
  holdsStoreKey(rest: string): boolean {
    if (rest.startsWith('public-op/')) return this.#publicOps.has(rest.slice('public-op/'.length))
    if (rest.startsWith('enc-env/')) return this.#envelopes.has(rest.slice('enc-env/'.length)) || this.#packed.holdsDigest(rest.slice('enc-env/'.length))
    if (rest.startsWith('local-pending/')) return this.#localPending.has(rest.slice('local-pending/'.length))
    if (rest.startsWith('evidence/')) return this.#evidence.has(rest.slice('evidence/'.length))
    if (rest.startsWith('superseded-evidence/')) return this.#supersededEvidence.has(rest.slice('superseded-evidence/'.length))
    return false
  }

  // ---- decryption ----

  /**
   * Decrypt and verify queued envelopes. `candidates(group, epoch)` yields the held keys to try (the
   * on-log commitment first; AES-GCM authenticates the key, so trying several is safe).
   */
  async decryptPending(candidates: (group: string, epoch: number) => readonly Uint8Array[]): Promise<void> {
    this.#candidates = candidates
    if (this.#undecrypted.size === 0) return
    const work: Promise<void>[] = []
    for (const digest of [...this.#undecrypted]) {
      const entry = this.#envelopes.get(digest)
      if (entry === undefined || entry.decrypted !== undefined) {
        this.#undecrypted.delete(digest)
        this.#triedKeyCount.delete(digest)
        continue
      }
      const group = entry.head.group
      // Own pending ops: the local-pending record already holds the signed plaintext for exactly
      // this envelope, so there is nothing to decrypt or verify.
      const pending = this.#localPending.get(entry.head.opId)
      if (pending !== undefined && pending.currentEnvelopeDigest === digest) {
        entry.decrypted = { opId: entry.head.opId, signed: pending.signed, core: pending.core }
        this.#touch(entry.head.opId)
        this.#undecrypted.delete(digest)
        this.#triedKeyCount.delete(digest)
        continue
      }
      const keys = candidates(group, entry.head.epoch)
      if (keys.length === 0) continue
      if ((this.#triedKeyCount.get(digest) ?? 0) >= keys.length) continue
      // Decrypt + verify concurrently (WebCrypto runs these off the JS thread where available).
      work.push(this.#decryptOne(digest, entry, group, keys))
      if (work.length >= 64) await Promise.all(work.splice(0))
    }
    await Promise.all(work)
  }

  async #decryptOne(digest: string, entry: StoredEncryptedEnvelope, group: string, keys: readonly Uint8Array[]): Promise<void> {
    perfCount('envelope.decrypt')
    let envelope: EncryptedOperationEnvelope
    try {
      envelope = (await this.#envelopeBody(entry)).envelope
    } catch {
      return
    }
    let authenticated = false
    const rejectAuthenticated = (): void => {
      entry.authenticatedInvalid = true
      this.#undecrypted.delete(digest)
      this.#triedKeyCount.delete(digest)
    }
    try {
      const aad = envelopeAad(envelope.logId, envelope.opId, envelope.author, group)
      let plaintext: Uint8Array | undefined
      for (const epochKey of keys) {
        try {
          plaintext = await decryptEpochPayload(epochKey, {
            epoch: BigInt(envelope.epoch),
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext,
          }, aad)
          break
        } catch { /* next candidate */ }
      }
      if (plaintext === undefined) { this.#triedKeyCount.set(digest, keys.length); return }
      authenticated = true
      let verified: { readonly core: OperationCore; readonly opId: Uint8Array }
      let signed: SignedOperation
      const trustedId = this.requireExactEnvelopeAuthentication
        ? null
        : entry.fromStore === true ? entry.head.opId : null
      if (trustedId !== null && this.#trustedOpIds.has(trustedId)) {
        // Trust shortcut (cold open): this envelope came from our own store and its op id was
        // verified before. Binding the plaintext to that id (op id = hash of the core bytes)
        // is enough; the ML-DSA-65 signature over identical core bytes was already checked.
        signed = decodeTrustedSignedOperation(plaintext)
        const opId = operationIdDigest(signed.coreBytes)
        if (bytesToHex(opId) !== trustedId) { rejectAuthenticated(); return }
        verified = { core: decodeTrustedOperationCore(signed.coreBytes), opId }
      } else {
        signed = decodeSignedOperation(plaintext)
        verified = await verifySignedOperation(signed)
      }
      if (!sameBytes(verified.core.logId, envelope.logId) ||
          verified.core.visibility !== 'encrypted' ||
          !sameBytes(verified.opId, envelope.opId) ||
          (!sameBytes(envelope.author, ANONYMOUS_AUTHOR) && !sameBytes(verified.core.author, envelope.author))) {
        rejectAuthenticated()
        return
      }
      entry.decrypted = { opId: bytesToHex(verified.opId), signed, core: verified.core }
      this.#touch(entry.head.opId)
      this.#undecrypted.delete(digest)
      this.#triedKeyCount.delete(digest)
    } catch (error) {
      // Only deterministic validation of AEAD-authenticated bytes resolves a receipt as a
      // non-operation. Missing keys, storage and unexpected host failures remain unavailable.
      if (authenticated && (error instanceof ProtocolError || error instanceof CanonicalError)) {
        rejectAuthenticated()
        return
      }
      throw error
    }
  }
}
