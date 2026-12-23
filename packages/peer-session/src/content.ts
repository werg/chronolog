import { isSigningPublicKeyHex, isSignatureHex } from '@chronolog/protocol'
import {
  ContentAddressedStore,
  CasMissingNodeError,
  casRetentionOwner,
  blobDagIndex,
  computeBlobDagHash,
  computeCasHash,
  decodeEncBlobManifest,
  encodeEncBlobManifest,
  putBlobDag,
  readBlobDag,
  statBlobDag,
  verifyBlobDagIndex,
  type BlobDagLeaf,
  type BytesStore,
  type BytesStoreMutation,
  type CasPublication,
  type CasRetentionUpdate,
} from '@chronolog/records'
import { EPOCH_PAYLOAD_SALT_BYTES, encryptEpochPayload, decryptEpochPayload, type EncryptedEpochPayload } from '@chronolog/crypto'
import { bytesToHex, concatBytes, equalBytes, sha256, utf8, compareCodePoints } from '@chronolog/canonical'
import { check, decodeRecord, encodeRecord, equalRecord, signRecord, verifyRecord, type Signed, type SigningIdentity } from '@chronolog/authority'
import {
  ContentBrokenError, CONTENT_CHUNK_BYTES, MAX_BLOB_BYTES, MAX_CONTENT_BYTES,
  isPublicBlobReference, isPrivateContentReference,
  collectContentChunks, putContentBytes, putContentChunks, readContentBytes,
  type BlobGetOptions, type BlobInfo, type BlobPutOptions, type BlobReference,
  type ContentCacheStats, type ContentGetOptions, type ContentPruneResult,
  type ContentPutBytesOptions, type ContentPutOptions, type ContentReadBytesOptions,
  type ContentPutInput, type PublicBlobReference,
} from './content-bytes.js'
import { awaitOwnedTask } from './lifetime.js'
import { ChunkPuller, type ChunkSink, type RangeSource } from './content-pull.js'
export { ContentBrokenError, CONTENT_CHUNK_BYTES, MAX_BLOB_BYTES, MAX_BLOB_CHUNKS, isPublicBlobReference, isPrivateContentReference } from './content-bytes.js'
export type {
  BlobGetOptions, BlobInfo, BlobPutOptions, BlobReference,
  ContentCacheStats, ContentGetOptions, ContentPruneResult,
  ContentPutInput, ContentPutOptions, PublicBlobReference,
} from './content-bytes.js'

export interface ContentReadScope {
  /** Only keys originally granted in this source scope; never substitute the destination's keys. */
  epochKey(epoch: number): Uint8Array | null
}

export interface ContentAuthority {
  readonly applicationId: string
  isReader(publicKey: string): boolean
  /** Current epoch of `group` (64-hex key group id; the default group when omitted). */
  currentEpoch(group?: string): number
  epochKey(epoch: number, group?: string): Uint8Array | null
  /** Whether the log names `key` as the one of this epoch. One held before it does may be another. */
  isEpochKey?(key: Uint8Array, epoch: number, group?: string): boolean
  ensureReleaseEpoch?(group: string): Promise<void>
  releaseKey?(group: string, epoch: number, id: string): Promise<Uint8Array | null>
  /** Resolve an explicitly retained source application from immutable branch provenance. */
  inheritedScope?(applicationId: string): ContentReadScope | null
}

export const MAX_CONTENT_CHUNKS = MAX_CONTENT_BYTES / CONTENT_CHUNK_BYTES
/**
 * Binary encrypted chunk (stored and sent as-is): [format u8 = 1][epoch u64 BE][salt 24][AES-GCM ciphertext+tag].
 * Exactly `CONTENT_CHUNK_HEADER_BYTES + plaintext + CONTENT_CHUNK_OVERHEAD_BYTES` bytes (1-byte pad tag + 16-byte GCM tag); no hex, JSON or base64 anywhere.
 */
export const CONTENT_CHUNK_HEADER_BYTES = 1 + 8 + EPOCH_PAYLOAD_SALT_BYTES
const CONTENT_CHUNK_FORMAT = 1
export const CONTENT_CHUNK_OVERHEAD_BYTES = 1 + 16
export const MAX_CONTENT_ENCRYPTED_CHUNK_BYTES = CONTENT_CHUNK_BYTES + CONTENT_CHUNK_HEADER_BYTES + CONTENT_CHUNK_OVERHEAD_BYTES
export const MAX_CONTENT_MANIFEST_BYTES = 256 * 1024
/** Bytes a single lazy pull keeps in flight ahead of its consumer (sliding window over all sources). */
export const CONTENT_FETCH_WINDOW_BYTES = 4 * 1024 * 1024
/** `id` is the encrypted manifest's CAS root, whose links retain every ciphertext chunk. */
/** `group`: the key group (64-hex) whose epoch key encrypts it; absent for the default group. */
export interface ContentReference { readonly releaseKey?: string; readonly profile: 'authored-content-v1'; readonly applicationId: string; readonly id: string; readonly epoch: number; readonly bytes: number; readonly mediaType: string; readonly group?: string }
export interface ContentManifest { readonly stageId: string; readonly reference: Omit<ContentReference, 'id'>; readonly chunks: readonly { readonly hash: string; readonly bytes: number }[] }
export type ContentRetention = Signed<{ readonly reference: ContentReference; readonly peer: string; readonly storageId: string }>
export interface ContentOptions { readonly signal?: AbortSignal }
/** Interior nodes of a public blob DAG; enough to verify every leaf by its own hash. */
export interface BlobIndex { readonly hash: string; readonly bytes: number; readonly nodes: readonly Uint8Array[] }
export type { ChunkSink } from './content-pull.js'
export interface ContentSource {
  manifest(reference: ContentReference, options?: ContentOptions): Promise<ContentManifest | null>
  chunk(reference: ContentReference, index: number, options?: ContentOptions): Promise<Uint8Array | null>
  /** Stream chunks `start..start+count-1` in order to `onChunk` (null = not available here). */
  chunks?(reference: ContentReference, start: number, count: number, onChunk: ChunkSink, options?: ContentOptions): Promise<void>
  retained?(reference: ContentReference, options?: ContentOptions): Promise<ContentRetention>
  blobInfo?(hash: string, options?: ContentOptions): Promise<BlobInfo | null>
  blobChunk?(hash: string, index: number, options?: ContentOptions): Promise<Uint8Array | null>
  blobIndex?(hash: string, options?: ContentOptions): Promise<BlobIndex | null>
  /** Stream blob leaves `start..start+count-1` in order to `onChunk` (null = not available here). */
  blobChunks?(hash: string, start: number, count: number, onChunk: ChunkSink, options?: ContentOptions): Promise<void>
}
export interface ContentUpload {
  readonly id: string
  write(index: number, bytes: Uint8Array): Promise<void>
  progress(): Promise<{ readonly bytes: number; readonly storedBytes: number; readonly missingChunks: readonly number[] }>
  commit(): Promise<ContentReference>
  /** Release this upload's staging records; an already committed object remains independently retained. */
  discard(): Promise<void>
}
interface Stage { readonly stageId: string; readonly reference: Omit<ContentReference, 'id'>; readonly committed: ContentReference | null; readonly discarded: boolean }
const digest = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value)
const stageId = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(value)
function object(value: unknown, keys: readonly string[]): asserts value is Record<string, unknown> {
  check(value !== null && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)), 'CONTENT_SHAPE_INVALID')
}
const hasGroup = (value: unknown): boolean => value !== null && typeof value === 'object' && Object.hasOwn(value, 'group')
function assertReferenceBody(value: unknown): asserts value is Omit<ContentReference, 'id'> {
  object(value, ['profile', 'applicationId', 'epoch', 'bytes', 'mediaType', ...(hasGroup(value) ? ['group'] : []), ...(value && typeof value === 'object' && Object.hasOwn(value, 'releaseKey') ? ['releaseKey'] : [])])
  check(value.releaseKey === undefined || digest(value.releaseKey), 'CONTENT_REFERENCE_INVALID')
  check(!hasGroup(value) || digest(value.group), 'CONTENT_REFERENCE_INVALID')
  check(value.profile === 'authored-content-v1' && digest(value.applicationId) && Number.isSafeInteger(value.epoch) && Number(value.epoch) >= 0 &&
    Number.isSafeInteger(value.bytes) && Number(value.bytes) >= 0 && Number(value.bytes) <= MAX_CONTENT_BYTES &&
    typeof value.mediaType === 'string' && value.mediaType.length > 0 && value.mediaType.length <= 256 && /^[\x20-\x7e]+$/u.test(value.mediaType), 'CONTENT_REFERENCE_INVALID')
}
export function assertContentReference(value: unknown): asserts value is ContentReference {
  object(value, ['profile', 'applicationId', 'id', 'epoch', 'bytes', 'mediaType', ...(hasGroup(value) ? ['group'] : []), ...(value && typeof value === 'object' && Object.hasOwn(value, 'releaseKey') ? ['releaseKey'] : [])])
  check(digest(value.id), 'CONTENT_REFERENCE_INVALID')
  const { id: _id, ...body } = value
  assertReferenceBody(body)
}
export function assertContentManifest(value: unknown): asserts value is ContentManifest {
  object(value, ['stageId', 'reference', 'chunks'])
  check(stageId(value.stageId), 'CONTENT_MANIFEST_INVALID')
  assertReferenceBody(value.reference)
  check(Array.isArray(value.chunks) && value.chunks.length <= MAX_CONTENT_CHUNKS && value.chunks.length === Math.ceil(value.reference.bytes / CONTENT_CHUNK_BYTES), 'CONTENT_MANIFEST_INVALID')
  for (const chunk of value.chunks) {
    object(chunk, ['hash', 'bytes'])
    check(digest(chunk.hash) && Number.isSafeInteger(chunk.bytes) && Number(chunk.bytes) > 0 && Number(chunk.bytes) <= MAX_CONTENT_ENCRYPTED_CHUNK_BYTES, 'CONTENT_MANIFEST_INVALID')
  }
  check(encodeRecord(value).length <= MAX_CONTENT_MANIFEST_BYTES, 'CONTENT_MANIFEST_INVALID')
}
export function assertContentRetention(value: unknown): asserts value is ContentRetention {
  object(value, ['payload', 'signer', 'signature'])
  check(isSigningPublicKeyHex(value.signer) && typeof value.signature === 'string' && isSignatureHex(value.signature), 'CONTENT_RETENTION_INVALID')
  object(value.payload, ['reference', 'peer', 'storageId'])
  assertContentReference(value.payload.reference)
  check(value.payload.peer === value.signer && typeof value.payload.storageId === 'string' && value.payload.storageId.length > 0 && value.payload.storageId.length <= 256, 'CONTENT_RETENTION_INVALID')
}
export function assertBlobInfo(value: unknown): asserts value is BlobInfo {
  object(value, ['hash', 'bytes'])
  check(digest(value.hash) && Number.isSafeInteger(value.bytes) && Number(value.bytes) >= 0 && Number(value.bytes) <= MAX_BLOB_BYTES, 'CONTENT_BLOB_INVALID')
}
function body(reference: ContentReference): Omit<ContentReference, 'id'> { const { id: _id, ...rest } = reference; return rest }
function encodeChunk(payload: EncryptedEpochPayload): Uint8Array {
  check(payload.nonce.length === EPOCH_PAYLOAD_SALT_BYTES, 'CONTENT_CHUNK_INVALID')
  const out = new Uint8Array(CONTENT_CHUNK_HEADER_BYTES + payload.ciphertext.length)
  out[0] = CONTENT_CHUNK_FORMAT
  new DataView(out.buffer).setBigUint64(1, payload.epoch)
  out.set(payload.nonce, 9); out.set(payload.ciphertext, CONTENT_CHUNK_HEADER_BYTES)
  return out
}
/** What `check` finds in a reference, or in bytes whose hash is right. */
function intact<T>(check: () => T): T {
  try { return check() } catch (error) { throw new ContentBrokenError(error) }
}
/** Parse a binary encrypted chunk as zero-copy views; the exact length binds it to its plaintext size. */
function envelope(bytes: Uint8Array, epoch: number, plaintextBytes: number): EncryptedEpochPayload {
  check(bytes instanceof Uint8Array && bytes.length === CONTENT_CHUNK_HEADER_BYTES + plaintextBytes + CONTENT_CHUNK_OVERHEAD_BYTES && bytes[0] === CONTENT_CHUNK_FORMAT, 'CONTENT_CHUNK_INVALID')
  const value = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(1)
  check(value === BigInt(epoch), 'CONTENT_CHUNK_INVALID')
  return { epoch: value, nonce: bytes.subarray(9, CONTENT_CHUNK_HEADER_BYTES), ciphertext: bytes.subarray(CONTENT_CHUNK_HEADER_BYTES) }
}
const plainBytesAt = (reference: Omit<ContentReference, 'id'>, index: number): number => Math.min(CONTENT_CHUNK_BYTES, reference.bytes - index * CONTENT_CHUNK_BYTES)
function encodeContentManifest(manifest: ContentManifest): ReturnType<typeof encodeEncBlobManifest> {
  return encodeEncBlobManifest({
    format: 'chronolog-enc-blob/v1',
    applicationId: manifest.reference.applicationId,
    epoch: manifest.reference.epoch,
    bytes: manifest.reference.bytes,
    mediaType: manifest.reference.mediaType,
    stageId: manifest.stageId,
    ...(manifest.reference.releaseKey ? {releaseKey: manifest.reference.releaseKey} : {}),
    ...(manifest.reference.group === undefined ? {} : { group: manifest.reference.group }),
    chunks: manifest.chunks.map((chunk, index) => ({ ...chunk, plainBytes: plainBytesAt(manifest.reference, index) })),
  })
}
function contentManifestHash(manifest: ContentManifest): string {
  const encoded = encodeContentManifest(manifest)
  return computeCasHash(encoded.bytes, encoded.links)
}
/** A `chronolog-enc-blob/v1` manifest node's payload as a content manifest (shape-checked). */
export function decodeContentManifest(raw: Uint8Array): ContentManifest {
  check(raw.length <= MAX_CONTENT_MANIFEST_BYTES, 'CONTENT_MANIFEST_INVALID')
  const decoded = decodeEncBlobManifest(raw)
  check(typeof decoded.stageId === 'string', 'CONTENT_MANIFEST_INVALID')
  const reference: Omit<ContentReference, 'id'> = {
    profile: 'authored-content-v1', applicationId: decoded.applicationId,
    ...(decoded.releaseKey ? {releaseKey: decoded.releaseKey} : {}),
    epoch: decoded.epoch, bytes: decoded.bytes, mediaType: decoded.mediaType,
    ...(decoded.group === undefined ? {} : { group: decoded.group }),
  }
  const manifest: ContentManifest = {
    stageId: decoded.stageId,
    reference,
    chunks: decoded.chunks.map((chunk, index) => {
      check(chunk.plainBytes === plainBytesAt(reference, index), 'CONTENT_MANIFEST_INVALID')
      return { hash: chunk.hash, bytes: chunk.bytes }
    }),
  }
  assertContentManifest(manifest)
  return manifest
}
/** Adapt a source to streamed range fetches; single-chunk sources are called once per index. */
function rangeOf(
  ranged: ((start: number, count: number, onChunk: ChunkSink, signal: AbortSignal) => Promise<void>) | undefined,
  single: (index: number, signal: AbortSignal) => Promise<Uint8Array | null>,
): RangeSource {
  return {
    async fetch(start, count, onChunk, signal) {
      if (ranged !== undefined) { await awaitOwnedTask(signal, () => ranged(start, count, onChunk, signal)); return }
      for (let index = start; index < start + count; index++) await onChunk(index, await awaitOwnedTask(signal, () => single(index, signal)))
    },
  }
}

interface ChunkReader { next(index: number): Promise<Uint8Array>; close(): void }
interface CacheEntry {
  readonly kind: 'public' | 'private'
  readonly key: string
  readonly bytes: number
  lastAccessMs: number
  pinned: boolean
  readonly reference?: ContentReference
  readonly retentionOwner?: string
}
interface CacheLease { readonly kind: 'public' | 'private'; readonly key: string; readonly owner: string | null }

/** Durable unified CAS-backed content (public chronolog-blob/v1 + epoch-encrypted chronolog-enc-blob/v1). */
export class ApplicationContent {
  readonly #sources = new Map<string, ContentSource>()
  readonly #reads = new Map<string, Set<AbortController>>()
  readonly #readHolds = new Set<CasPublication>()
  readonly #lifetime = new AbortController()
  #retainAttachment: ((ref: ContentReference, id?: string) => Promise<void>) | undefined
  /** Install a platform's signed retention service for user-created private content. */
  attachRetention(retain: (ref: ContentReference, id?: string) => Promise<void>): () => void {
    this.#retainAttachment = retain
    return () => { if (this.#retainAttachment === retain) this.#retainAttachment = undefined }
  }
  async finishPut(ref: BlobReference, options: Pick<ContentPutOptions, 'durability' | 'attachmentId'>): Promise<BlobReference> {
    if (isPrivateContentReference(ref) && options.durability !== 'peer-only') {
      if (options.durability === 'mirrored') check(this.#retainAttachment !== undefined, 'CONTENT_MIRROR_UNAVAILABLE')
      await this.#retainAttachment?.(ref, options.attachmentId)
    }
    return ref
  }
  readonly #prefix: string
  readonly #cas: ContentAddressedStore
  readonly #options: {
    readonly store: BytesStore
    readonly cas?: ContentAddressedStore
    readonly authority: ContentAuthority
    readonly identity: SigningIdentity
    readonly storageId: string
    readonly maxCacheBytes?: number
  }
  /** Last validated manifest per id, keyed by its exact stored bytes so a changed record is revalidated. */
  readonly #manifests = new Map<string, { readonly raw: Uint8Array; readonly manifest: ContentManifest }>()
  #tail: Promise<unknown> = Promise.resolve()
  constructor(options: {
    readonly store: BytesStore
    readonly cas?: ContentAddressedStore
    readonly authority: ContentAuthority
    readonly identity: SigningIdentity
    readonly storageId: string
    readonly maxCacheBytes?: number
  }) {
    check(typeof options.storageId === 'string' && options.storageId.length > 0 && options.storageId.length <= 256, 'CONTENT_STORAGE_ID_INVALID')
    this.#options = options
    this.#cas = options.cas ?? new ContentAddressedStore({ store: options.store })
    this.#prefix = `content/${options.authority.applicationId}`
  }
  get cas(): ContentAddressedStore {
    return this.#cas
  }
  #cacheEntryKey(kind: 'public' | 'private', key: string): string {
    return `${this.#prefix}/cache-entry/${kind}/${key}`
  }
  #cacheSlotKey(kind: 'public' | 'private', key: string): string {
    return `${this.#prefix}/cache-owner/${kind}/${key}`
  }
  #slotOwner(raw: Uint8Array | null): string | null {
    if (raw === null || raw.length === 0) return null
    const slot = decodeRecord<{ readonly owner: string }>(raw)
    check(typeof slot.owner === 'string' && /^@[0-9a-f]{16}\//u.test(slot.owner), 'CONTENT_CACHE_INVALID')
    return slot.owner
  }
  /** A durable generation shared by this log's cache readers, retired atomically by discard. */
  async #cacheLease(kind: 'public' | 'private', key: string): Promise<CacheLease> {
    if (!this.#cas.retention.supported) return { kind, key, owner: null }
    // In the catalogue's lanes, so the CAS writes and holds of this store cannot win every round
    return this.#cas.retention.commitGuarded<CacheLease>(async revision => {
      this.#reader()
      const prior = this.#slotOwner(await this.#options.store.get(this.#cacheSlotKey(kind, key)))
      if (prior !== null) return { kind, key, owner: prior }
      const owner = casRetentionOwner(revision, `${this.#prefix}/${kind}/${key}`)
      const committed = await this.#cas.retention.tryCommit(revision, {
        owners: [{ owner, create: true, roots: [] }],
        writes: [{ key: this.#cacheSlotKey(kind, key), value: encodeRecord({ owner }) }],
      })
      return committed === null ? null : { kind, key, owner }
    })
  }
  /** Check the exact cache generation at the same catalogue revision as its publication. */
  async #commitCache(lease: CacheLease, prepare: () => Promise<readonly BytesStoreMutation[]>, publication?: CasPublication): Promise<void> {
    const buildUpdate = async (): Promise<CasRetentionUpdate> => {
      this.#reader()
      if (lease.owner !== null) {
        const current = this.#slotOwner(await this.#options.store.get(this.#cacheSlotKey(lease.kind, lease.key)))
        check(current === lease.owner, 'CONTENT_DISCARDED')
      }
      const writes = await prepare()
      return {
        writes,
        ...(lease.owner === null ? {} : {
          owners: [{ owner: lease.owner, roots: [lease.key] }], requireActive: [lease.owner],
        }),
      }
    }
    try {
      if (publication !== undefined) {
        await publication.finishGuarded(buildUpdate)
        return
      }
      if (this.#cas.retention.supported) {
        await this.#cas.retention.commitGuarded(async revision => {
          const update = await buildUpdate()
          return await this.#cas.retention.tryCommit(revision, update) === null ? null : true
        })
        return
      }
      const update = await buildUpdate()
      for (const write of update.writes ?? []) {
        if (write.value === null) await this.#remove(write.key)
        else await this.#options.store.put(write.key, write.value)
      }
    } catch (error) {
      if (error instanceof Error && error.message === 'CAS_RETENTION_CONTENTION') {
        throw new Error('CONTENT_CACHE_CONTENTION', { cause: error })
      }
      throw error
    }
  }
  async #cacheWrites(lease: CacheLease, bytes: number, reference?: ContentReference, pinned?: boolean): Promise<readonly BytesStoreMutation[]> {
    const key = this.#cacheEntryKey(lease.kind, lease.key)
    const raw = await this.#options.store.get(key)
    const prior = raw === null || raw.length === 0 ? undefined : decodeRecord<CacheEntry>(raw)
    const entry: CacheEntry = {
      kind: lease.kind, key: lease.key, bytes, lastAccessMs: Date.now(), pinned: pinned ?? prior?.pinned ?? false,
      ...(reference === undefined ? prior?.reference === undefined ? {} : { reference: prior.reference } : { reference }),
      ...(lease.owner === null ? {} : { retentionOwner: lease.owner }),
    }
    return [{ key, value: encodeRecord(entry) }]
  }
  async #loadCacheIndex(): Promise<Map<string, CacheEntry>> {
    const map = new Map<string, CacheEntry>()
    const entryPrefix = `${this.#prefix}/cache-entry/`
    const ingest = (entry: { readonly key: string; readonly value: Uint8Array }): void => {
      if (!entry.key.startsWith(entryPrefix) || entry.value.length === 0) return
      try {
        const item = decodeRecord<CacheEntry>(entry.value)
        if (item && typeof item.key === 'string' && (item.kind === 'public' || item.kind === 'private') && typeof item.bytes === 'number') {
          map.set(`${item.kind}:${item.key}`, { ...item, pinned: Boolean(item.pinned) })
        }
      } catch { /* ignore corrupt entry */ }
    }
    if (this.#options.store.iteratePrefix !== undefined) {
      for await (const entry of this.#options.store.iteratePrefix(entryPrefix)) ingest(entry)
    } else if (this.#options.store.iterateEntries !== undefined) {
      for await (const entry of this.#options.store.iterateEntries()) ingest(entry)
    } else if (this.#options.store.entries !== undefined) {
      for (const entry of await this.#options.store.entries()) ingest(entry)
    }
    return map
  }
  async #dropCacheEntry(kind: 'public' | 'private', key: string, writes: readonly BytesStoreMutation[] = [], options: { readonly onlyIfUncached?: boolean } = {}): Promise<void> {
    const changes = [...writes, { key: this.#cacheEntryKey(kind, key), value: null }, { key: this.#cacheSlotKey(kind, key), value: null }]
    if (!this.#cas.retention.supported) {
      if (options.onlyIfUncached === true && (await this.#options.store.get(this.#cacheEntryKey(kind, key)))?.length) return
      for (const change of changes) {
        if (change.value === null) await this.#remove(change.key)
        else await this.#options.store.put(change.key, change.value)
      }
      return
    }
    await this.#cas.retention.commitGuarded(async revision => {
      if (options.onlyIfUncached === true && (await this.#options.store.get(this.#cacheEntryKey(kind, key)))?.length) return true
      const owner = this.#slotOwner(await this.#options.store.get(this.#cacheSlotKey(kind, key)))
      return await this.#cas.retention.tryCommit(revision, {
        owners: owner === null ? [] : [{ owner, release: true }], writes: changes,
      }) === null ? null : true
    })
  }
  async #pruneEmptyCacheSlots(): Promise<void> {
    if (!this.#cas.retention.supported) return
    const prefix = `${this.#prefix}/cache-owner/`, keys: string[] = []
    if (this.#options.store.keys !== undefined) keys.push(...await this.#options.store.keys(prefix))
    else if (this.#options.store.iteratePrefix !== undefined) {
      for await (const entry of this.#options.store.iteratePrefix(prefix)) keys.push(entry.key)
    } else if (this.#options.store.entries !== undefined) {
      for (const entry of await this.#options.store.entries()) if (entry.key.startsWith(prefix)) keys.push(entry.key)
    }
    for (const slot of keys) {
      const [kind, key] = slot.slice(prefix.length).split('/')
      if ((kind === 'private' || kind === 'public') && digest(key)) await this.#dropCacheEntry(kind, key, [], { onlyIfUncached: true })
    }
  }
  #cacheIdOf(target: BlobReference | string): { readonly kind: 'public' | 'private'; readonly key: string } {
    if (typeof target === 'string') {
      check(digest(target), 'CONTENT_BLOB_INVALID')
      return { kind: 'public', key: target }
    }
    if (isPublicBlobReference(target)) {
      check(digest(target.hash), 'CONTENT_BLOB_INVALID')
      return { kind: 'public', key: target.hash }
    }
    if (isPrivateContentReference(target)) {
      const ref = this.#reference(target)
      return { kind: 'private', key: ref.id }
    }
    throw new Error('CONTENT_REFERENCE_INVALID')
  }
  #reader(): void { this.#lifetime.signal.throwIfAborted(); check(this.#options.authority.isReader(this.#options.identity.publicKey), 'CONTENT_READER_REQUIRED') }
  #reference(input: ContentReference): ContentReference {
    assertContentReference(input)
    check(input.applicationId === this.#options.authority.applicationId ||
      this.#options.authority.inheritedScope?.(input.applicationId) != null, 'CONTENT_SCOPE_INVALID')
    return { ...input }
  }
  async #readEpochKey(reference: ContentReference): Promise<Uint8Array | null> {
    const authority = this.#options.authority
    if (reference.releaseKey) {
      if (reference.applicationId !== authority.applicationId) return null
      return await authority.releaseKey?.(reference.group ?? 'default', reference.epoch, reference.releaseKey) ?? null
    }
    if (reference.applicationId === authority.applicationId) return authority.epochKey(reference.epoch, reference.group)
    if (reference.group !== undefined) return null
    const inherited = authority.inheritedScope?.(reference.applicationId)
    check(inherited != null, 'CONTENT_SCOPE_INVALID')
    return inherited.epochKey(reference.epoch)
  }
  #serial<T>(work: () => Promise<T>): Promise<T> {
    const task = this.#tail.then(() => { this.#lifetime.signal.throwIfAborted(); return work() })
    this.#tail = task.catch(() => undefined)
    return task
  }
  #scopeKey(key: string, options: ContentOptions): { signal: AbortSignal; release(): void } {
    this.#reader(); options.signal?.throwIfAborted()
    const controller = new AbortController()
    let reads = this.#reads.get(key)
    if (reads === undefined) { reads = new Set(); this.#reads.set(key, reads) }
    reads.add(controller)
    const signal = AbortSignal.any([this.#lifetime.signal, controller.signal, ...(options.signal === undefined ? [] : [options.signal])])
    signal.throwIfAborted()
    return { signal, release: () => { reads.delete(controller); if (reads.size === 0) this.#reads.delete(key) } }
  }
  async #retainedScope(key: string, root: string, options: ContentOptions): Promise<{ signal: AbortSignal; release(): Promise<void> }> {
    const scope = this.#scopeKey(key, options)
    let hold: CasPublication | undefined
    try {
      hold = await this.#cas.beginPublication([root])
      scope.signal.throwIfAborted()
      const retained = hold
      this.#readHolds.add(retained)
      return { signal: scope.signal, release: async () => { scope.release(); await retained.abort(); this.#readHolds.delete(retained) } }
    } catch (error) { scope.release(); await hold?.abort(); throw error }
  }
  #readScope(reference: ContentReference, options: ContentOptions): Promise<{ signal: AbortSignal; release(): Promise<void> }> {
    return this.#retainedScope(reference.id, reference.id, options)
  }
  #blobScope(hash: string, options: ContentOptions): Promise<{ signal: AbortSignal; release(): Promise<void> }> {
    return this.#retainedScope(`blob:${hash}`, hash, options)
  }
  attachSource(id: string, source: ContentSource): () => void {
    this.#lifetime.signal.throwIfAborted()
    check(typeof id === 'string' && id.length > 0 && id.length <= 256 && this.#sources.size < 8 && !this.#sources.has(id), 'CONTENT_SOURCE_LIMIT')
    this.#sources.set(id, source)
    let detached = false
    return () => { if (!detached) { detached = true; this.#sources.delete(id) } }
  }
  async stage(options: { readonly bytes: number; readonly mediaType?: string }): Promise<ContentUpload> {
    this.#reader()
    const id = crypto.randomUUID(), epoch = this.#options.authority.currentEpoch()
    const reference = { profile: 'authored-content-v1' as const, applicationId: this.#options.authority.applicationId, epoch, bytes: options.bytes, mediaType: options.mediaType ?? 'application/octet-stream' }
    assertReferenceBody(reference)
    check(this.#options.authority.epochKey(epoch) !== null, 'CONTENT_KEY_MISSING')
    await this.#serial(() => this.#options.store.put(`${this.#prefix}/stage/${id}`, encodeRecord({ stageId: id, reference, committed: null, discarded: false } satisfies Stage)))
    return this.resumeUpload(id)
  }
  async resumeUpload(id: string): Promise<ContentUpload> {
    this.#reader(); check(stageId(id), 'CONTENT_STAGE_INVALID')
    const key = `${this.#prefix}/stage/${id}`
    const readStage = async (): Promise<Stage> => {
      this.#reader()
      const raw = await this.#options.store.get(key); check(raw !== null, 'CONTENT_STAGE_MISSING')
      const stage = decodeRecord<Stage>(raw)
      object(stage, ['stageId', 'reference', 'committed', 'discarded']); assertReferenceBody(stage.reference)
      check(stage.stageId === id && stage.reference.applicationId === this.#options.authority.applicationId && typeof stage.discarded === 'boolean', 'CONTENT_STAGE_INVALID')
      if (stage.committed !== null) { assertContentReference(stage.committed); check(equalRecord(body(stage.committed), stage.reference), 'CONTENT_STAGE_INVALID') }
      check(!stage.discarded, 'CONTENT_STAGE_DISCARDED')
      return stage
    }
    const first = await readStage(), count = Math.ceil(first.reference.bytes / CONTENT_CHUNK_BYTES)
    return { id,
      write: (index, input) => {
        check(input instanceof Uint8Array && input.length <= CONTENT_CHUNK_BYTES, 'CONTENT_CHUNK_SIZE_INVALID')
        const bytes = input.slice()
        return this.#serial(async () => {
          const stage = await readStage()
          check(stage.committed === null && Number.isSafeInteger(index) && index >= 0 && index < count && bytes.length === Math.min(CONTENT_CHUNK_BYTES, stage.reference.bytes - index * CONTENT_CHUNK_BYTES), 'CONTENT_CHUNK_SIZE_INVALID')
          const epochKey = this.#options.authority.epochKey(stage.reference.epoch); check(epochKey !== null, 'CONTENT_KEY_MISSING')
          const aad = encodeRecord([this.#prefix, id, index]), existing = await this.#options.store.get(`${key}/chunk/${index}`)
          if (existing !== null) {
            const plaintext = await decryptEpochPayload(epochKey, envelope(existing, stage.reference.epoch, bytes.length), aad)
            check(equalBytes(plaintext, bytes), 'CONTENT_CHUNK_CONFLICT'); return
          }
          const encrypted = encodeChunk(await encryptEpochPayload(epochKey, BigInt(stage.reference.epoch), bytes, aad))
          await this.#options.store.put(`${key}/chunk/${index}`, encrypted)
        })
      },
      progress: () => this.#serial(async () => {
        const stage = await readStage(), missingChunks: number[] = []
        let storedBytes = 0
        for (let index = 0; index < count; index++) {
          const chunk = await this.#options.store.get(`${key}/chunk/${index}`)
          if (chunk === null) missingChunks.push(index)
          else { envelope(chunk, stage.reference.epoch, Math.min(CONTENT_CHUNK_BYTES, stage.reference.bytes - index * CONTENT_CHUNK_BYTES)); storedBytes += Math.min(CONTENT_CHUNK_BYTES, stage.reference.bytes - index * CONTENT_CHUNK_BYTES) }
        }
        return { bytes: stage.reference.bytes, storedBytes, missingChunks }
      }),
      commit: () => this.#serial(async () => {
        const stage = await readStage()
        if (stage.committed !== null) return structuredClone(stage.committed)
        const chunks: { hash: string; bytes: number }[] = []
        const epochKey = this.#options.authority.epochKey(stage.reference.epoch); check(epochKey !== null, 'CONTENT_KEY_MISSING')
        const publication = await this.#cas.beginPublication()
        try {
          for (let index = 0; index < count; index++) {
            const bytes = await this.#options.store.get(`${key}/chunk/${index}`); check(bytes !== null, 'CONTENT_INCOMPLETE')
            const plainBytes = Math.min(CONTENT_CHUNK_BYTES, stage.reference.bytes - index * CONTENT_CHUNK_BYTES)
            await decryptEpochPayload(epochKey, envelope(bytes, stage.reference.epoch, plainBytes), encodeRecord([this.#prefix, id, index]))
            const hash = await publication.cas.put(bytes, [], 'public', { cache: false })
            chunks.push({ hash, bytes: bytes.length })
          }
          const manifest: ContentManifest = { stageId: id, reference: stage.reference, chunks }
          const encCas = encodeContentManifest(manifest)
          const reference: ContentReference = { ...stage.reference, id: await publication.cas.put(encCas.bytes, encCas.links, 'public') }
          const lease = await this.#cacheLease('private', reference.id)
          await this.#commitCache(lease, async () => {
            const latest = await readStage()
            check(latest.committed === null || equalRecord(latest.committed, reference), 'CONTENT_STAGE_INVALID')
            return [...await this.#cacheWrites(lease, reference.bytes, reference),
              { key: `${this.#prefix}/manifest/${reference.id}`, value: encodeRecord(manifest) },
              { key, value: encodeRecord({ ...latest, committed: reference }) }]
          }, publication)
          return reference
        } finally { await publication.abort() }
      }),
      discard: () => this.#serial(async () => {
        const raw = await this.#options.store.get(key)
        if (raw === null) return
        const stage = decodeRecord<Stage>(raw)
        // Persist the fence first, even on stores without a delete capability.
        const value = encodeRecord({ ...stage, discarded: true })
        if (this.#cas.retention.supported) await this.#cas.retention.commit({ writes: [{ key, value }] })
        else await this.#options.store.put(key, value)
        for (let index = 0; index < count; index++) await this.#remove(`${key}/chunk/${index}`)
      }),
    }
  }
  async #remove(key: string): Promise<void> {
    if (this.#options.store.delete !== undefined) await this.#options.store.delete(key)
    else await this.#options.store.put(key, new Uint8Array())
  }
  async #validateManifest(manifest: ContentManifest, reference: ContentReference): Promise<void> {
    assertContentManifest(manifest)
    // Another manifest than the one named is the fault of where it came from
    check(contentManifestHash(manifest) === reference.id, 'CONTENT_MANIFEST_INVALID')
    intact(() => { check(equalRecord(manifest.reference, body(reference)), 'CONTENT_MANIFEST_INVALID') })
  }
  #rememberManifest(id: string, raw: Uint8Array, manifest: ContentManifest): void {
    this.#manifests.delete(id); this.#manifests.set(id, { raw, manifest })
    while (this.#manifests.size > 64) this.#manifests.delete(this.#manifests.keys().next().value!)
  }
  async #manifest(reference: ContentReference, signal: AbortSignal, localOnly = false, lease?: CacheLease): Promise<ContentManifest | null> {
    signal.throwIfAborted(); this.#reader()
    const raw = await awaitOwnedTask(signal, () => this.#options.store.get(`${this.#prefix}/manifest/${reference.id}`))
    if (raw !== null && raw.length > 0) {
      check(raw.length <= MAX_CONTENT_MANIFEST_BYTES, 'CONTENT_MANIFEST_INVALID')
      // Serving issues one manifest lookup per range request: skip re-validation of identical bytes.
      const known = this.#manifests.get(reference.id)
      if (known !== undefined && equalBytes(known.raw, raw)) {
        intact(() => { check(equalRecord(known.manifest.reference, body(reference)), 'CONTENT_MANIFEST_INVALID') })
        signal.throwIfAborted(); return known.manifest
      }
      const manifest = decodeRecord<ContentManifest>(raw); await this.#validateManifest(manifest, reference); signal.throwIfAborted()
      this.#rememberManifest(reference.id, raw, manifest)
      return manifest
    }
    this.#manifests.delete(reference.id)
    // Branches and history transfers carry the CAS closure, not local store metadata.
    // An empty local record is a durable discard fence, including stores without deletion.
    const node = raw?.length === 0 ? null : await awaitOwnedTask(signal, () => this.#cas.get(reference.id, 'public'))
    if (node !== null) {
      // The store checked the bytes against `reference.id`
      const manifest = intact(() => {
        const decoded = decodeContentManifest(node.bytes)
        assertContentManifest(decoded)
        const encoded = encodeContentManifest(decoded)
        check(equalRecord(decoded.reference, body(reference)) && equalBytes(node.bytes, encoded.bytes) && equalRecord(node.links, encoded.links), 'CONTENT_MANIFEST_INVALID')
        return decoded
      })
      signal.throwIfAborted()
      return manifest
    }
    if (localOnly) return null
    let failure: unknown
    for (const source of [...this.#sources.values()]) {
      try {
        const candidate = await awaitOwnedTask(signal, () => source.manifest(reference, { signal }))
        if (candidate === null) continue
        assertContentManifest(candidate)
        const manifest = structuredClone(candidate)
        await this.#validateManifest(manifest, reference)
        await this.#serial(async () => {
          signal.throwIfAborted(); this.#reader()
          check(lease !== undefined, 'CONTENT_CACHE_INVALID')
          const encoded = encodeContentManifest(manifest)
          const publication = await this.#cas.beginPublication()
          try {
            await publication.cas.putVerified(reference.id, encoded.bytes, encoded.links, 'public')
            await this.#commitCache(lease, async () => {
              signal.throwIfAborted()
              return [...await this.#cacheWrites(lease, reference.bytes, reference),
                { key: `${this.#prefix}/manifest/${reference.id}`, value: encodeRecord(manifest) }]
            }, publication)
          } finally { await publication.abort() }
        })
        return manifest
      } catch (error) {
        signal.throwIfAborted()
        if (error instanceof ContentBrokenError) throw error
        failure = error
      }
    }
    if (failure !== undefined) throw failure instanceof Error ? failure : new Error('CONTENT_SOURCE_FAILED', { cause: failure })
    throw new Error('CONTENT_MANIFEST_MISSING')
  }
  /** A locally stored chunk. CAS is keyed by hash and verifies bytes loaded from the store, so no rehash here. */
  async #localChunk(reference: ContentReference, manifest: ContentManifest, index: number, signal: AbortSignal): Promise<Uint8Array | null> {
    signal.throwIfAborted(); this.#reader()
    const descriptor = manifest.chunks[index]; check(descriptor !== undefined, 'CONTENT_CHUNK_INDEX_INVALID')
    const storedNode = await awaitOwnedTask(signal, () => this.#cas.get(descriptor.hash, 'public', { cache: false }))
    if (storedNode === null || storedNode.bytes.length === 0) return null
    intact(() => {
      check(storedNode.bytes.length === descriptor.bytes, 'CONTENT_CHUNK_INVALID')
      envelope(storedNode.bytes, reference.epoch, plainBytesAt(reference, index))
    })
    signal.throwIfAborted()
    return storedNode.bytes
  }
  /** Verify a remote chunk exactly once (envelope shape, then one hash inside the CAS write) and persist it. */
  async #acceptChunk(reference: ContentReference, manifest: ContentManifest, index: number, bytes: Uint8Array, signal: AbortSignal, lease: CacheLease): Promise<Uint8Array> {
    const descriptor = manifest.chunks[index]; check(descriptor !== undefined, 'CONTENT_CHUNK_INDEX_INVALID')
    check(bytes instanceof Uint8Array, 'CONTENT_CHUNK_INVALID')
    const verify = (): void => {
      check(bytes.length === descriptor.bytes, 'CONTENT_CHUNK_INVALID')
      envelope(bytes, reference.epoch, plainBytesAt(reference, index))
    }
    // Another source may have the right bytes, unless these are the ones the manifest names
    try { verify() } catch (error) { throw computeCasHash(bytes, []) === descriptor.hash ? new ContentBrokenError(error) : error }
    await this.#serial(async () => {
      signal.throwIfAborted(); this.#reader()
      const publication = await this.#cas.beginPublication()
      try {
        await publication.cas.putVerified(descriptor.hash, bytes, [], 'public', { cache: false })
        await this.#commitCache(lease, async () => { signal.throwIfAborted(); return [] }, publication)
      } catch (error) { throw error instanceof Error && error.message === 'CAS_HASH_MISMATCH' ? new Error('CONTENT_CHUNK_INVALID') : error }
      finally { await publication.abort() }
    })
    return bytes
  }
  /** In-order chunk reader: local chunks directly, remote ones through one windowed multi-source puller. */
  #chunkReader(reference: ContentReference, manifest: ContentManifest, signal: AbortSignal, lease: CacheLease, eager = false, localOnly = false): ChunkReader {
    let puller: ChunkPuller | undefined
    return {
      next: async index => {
        if (puller === undefined) {
          const local = await this.#localChunk(reference, manifest, index, signal)
          if (local !== null) return local
          if (localOnly) throw new Error('CONTENT_CHUNK_MISSING')
          const sources = [...this.#sources.values()].map(source => rangeOf(
            source.chunks === undefined ? undefined : (start, count, sink, s) => source.chunks!(reference, start, count, sink, { signal: s }),
            (i, s) => source.chunk(reference, i, { signal: s })))
          if (sources.length === 0) throw new Error('CONTENT_CHUNK_MISSING')
          puller = new ChunkPuller({
            count: manifest.chunks.length, start: index, sources, signal, missing: 'CONTENT_CHUNK_MISSING',
            local: (i, s) => this.#localChunk(reference, manifest, i, s),
            accept: (i, bytes, s) => this.#acceptChunk(reference, manifest, i, bytes, s, lease),
            windowChunks: CONTENT_FETCH_WINDOW_BYTES / CONTENT_CHUNK_BYTES,
            // Streaming reads slow-start so an early stop pulls about what was read; retention wants it all.
            ...(eager ? { initialWindow: CONTENT_FETCH_WINDOW_BYTES / CONTENT_CHUNK_BYTES } : {}),
          })
        }
        return puller.take(index)
      },
      close: () => puller?.close(),
    }
  }
  async *#read(input: ContentReference, options: ContentOptions = {}, localOnly = false): AsyncIterable<Uint8Array> {
    const reference = intact(() => this.#reference(input)), scope = await this.#readScope(reference, options)
    let chunks: ChunkReader | undefined
    try {
      const lease = await this.#cacheLease('private', reference.id)
      const manifest = await this.#manifest(reference, scope.signal, localOnly, lease); check(manifest !== null, 'CONTENT_MANIFEST_MISSING')
      const key = await this.#readEpochKey(reference); check(key !== null, 'CONTENT_KEY_MISSING')
      await this.#commitCache(lease, () => this.#cacheWrites(lease, reference.bytes, reference))
      chunks = this.#chunkReader(reference, manifest, scope.signal, lease, false, localOnly)
      for (let index = 0; index < manifest.chunks.length; index++) {
        const bytes = await chunks.next(index)
        const plaintext = await decryptEpochPayload(key, envelope(bytes, reference.epoch, plainBytesAt(reference, index)), encodeRecord([`content/${reference.applicationId}`, manifest.stageId, index]))
          .catch((error: unknown) => { throw this.#options.authority.isEpochKey?.(key, reference.epoch, reference.group) === true ? new ContentBrokenError(error) : error })
        scope.signal.throwIfAborted(); this.#reader(); yield plaintext
      }
    } finally { chunks?.close(); await scope.release() }
  }
  async #receipt(reference: ContentReference, signal: AbortSignal): Promise<ContentRetention> {
    const receipt = await signRecord('content-retention', { reference, peer: this.#options.identity.publicKey, storageId: this.#options.storageId }, this.#options.identity)
    signal.throwIfAborted(); this.#reader(); return receipt
  }
  /** Transfer/check the entire encrypted object before claiming local retention. */
  async retain(input: ContentReference, options: ContentOptions = {}): Promise<ContentRetention> {
    const reference = this.#reference(input), scope = await this.#readScope(reference, options)
    try {
      const lease = await this.#cacheLease('private', reference.id)
      const manifest = await this.#manifest(reference, scope.signal, false, lease); check(manifest !== null, 'CONTENT_MANIFEST_MISSING')
      await this.#commitCache(lease, () => this.#cacheWrites(lease, reference.bytes, reference))
      const chunks = this.#chunkReader(reference, manifest, scope.signal, lease, true)
      try { for (let index = 0; index < manifest.chunks.length; index++) await chunks.next(index) } finally { chunks.close() }
      return await this.#receipt(reference, scope.signal)
    } finally { await scope.release() }
  }
  async verifyRetention(input: ContentReference, receipt: ContentRetention, expectedPeer?: string): Promise<void> {
    const reference = this.#reference(input)
    assertContentRetention(receipt)
    check(equalRecord(receipt.payload.reference, reference) && (expectedPeer === undefined || receipt.signer === expectedPeer) && this.#options.authority.isReader(receipt.signer), 'CONTENT_RETENTION_INVALID')
    await verifyRecord('content-retention', receipt, expectedPeer)
  }
  /** Ask attached sources to retain the object; these signed availability facts are not finality. */
  async retention(input: ContentReference, options: ContentOptions = {}): Promise<readonly ContentRetention[]> {
    const reference = this.#reference(input), scope = await this.#readScope(reference, options)
    try {
      const receipts = new Map((await this.retained(reference)).map(receipt => [receipt.signer, receipt]))
      for (const source of [...this.#sources.values()]) {
        if (source.retained === undefined) continue
        const receipt = await awaitOwnedTask(scope.signal, () => source.retained!(reference, { signal: scope.signal }))
        await this.verifyRetention(reference, receipt)
        if (receipt.signer === this.#options.identity.publicKey || receipt.payload.storageId === this.#options.storageId) continue
        check(receipts.size < 8 || receipts.has(receipt.signer), 'CONTENT_RETENTION_LIMIT')
        receipts.set(receipt.signer, structuredClone(receipt))
        await this.#serial(async () => {
          scope.signal.throwIfAborted()
          const stored = new Map((await this.retained(reference)).map(value => [value.signer, value]))
          check(stored.size < 8 || stored.has(receipt.signer), 'CONTENT_RETENTION_LIMIT')
          stored.set(receipt.signer, structuredClone(receipt))
          await this.#options.store.put(`${this.#prefix}/retentions/${reference.id}`, encodeRecord([...stored.values()]))
        })
      }
      scope.signal.throwIfAborted()
      return await this.retained(reference)
    } finally { await scope.release() }
  }
  async retained(input: ContentReference): Promise<readonly ContentRetention[]> {
    this.#reader(); const reference = this.#reference(input)
    const raw = await this.#options.store.get(`${this.#prefix}/retentions/${reference.id}`)
    if (raw === null || raw.length === 0) return []
    check(raw.length <= 16 * 1024, 'CONTENT_RETENTION_LIMIT')
    const receipts = decodeRecord<ContentRetention[]>(raw)
    check(Array.isArray(receipts) && receipts.length <= 8, 'CONTENT_RETENTION_LIMIT')
    for (const receipt of receipts) await this.verifyRetention(reference, receipt)
    return receipts.filter(receipt => receipt.signer !== this.#options.identity.publicKey && receipt.payload.storageId !== this.#options.storageId)
  }
  /** Drop local content (public blob by hash or reference, or private content) and abort its reads. */
  async discard(target: BlobReference | string): Promise<void> {
    if (!isPrivateContentReference(target)) return this.#deleteBlob(typeof target === 'string' ? target : isPublicBlobReference(target) ? target.hash : '')
    this.#reader(); const reference = this.#reference(target)
    for (const read of this.#reads.get(reference.id) ?? []) read.abort(new Error('CONTENT_DISCARDED'))
    await this.#serial(async () => {
      const manifest = await this.#manifest(reference, this.#lifetime.signal, true)
      const hashes = [reference.id, ...(manifest?.chunks ?? []).map(c => c.hash)]
      // A reopened standalone content instance may not have indexed this cached manifest yet.
      await this.#cas.get(reference.id, 'public', { cache: false })
      await this.#dropCacheEntry('private', reference.id, [
        { key: `${this.#prefix}/manifest/${reference.id}`, value: new Uint8Array() },
        { key: `${this.#prefix}/retentions/${reference.id}`, value: null },
      ])
      await this.#cas.deleteNodes(hashes, 'public')
    })
  }
  async #localBlobInfo(hash: string, signal: AbortSignal): Promise<BlobInfo | null> {
    signal.throwIfAborted(); this.#reader()
    const st = await awaitOwnedTask(signal, () => statBlobDag(this.#cas, hash, 'public'))
    if (st === null) return null
    signal.throwIfAborted()
    return { hash, bytes: st.bytes }
  }
  /** Verified leaf list of a local blob, or null when it is not (fully indexed) here. */
  async #localBlobIndex(hash: string, signal: AbortSignal): Promise<BlobIndex & { readonly leaves: readonly BlobDagLeaf[] } | null> {
    signal.throwIfAborted(); this.#reader()
    try { return await awaitOwnedTask(signal, () => blobDagIndex(this.#cas, hash, 'public')) }
    catch (error) { signal.throwIfAborted(); if (error instanceof Error && error.message.startsWith('CAS_BLOB_')) return null; throw error }
  }
  /** Pull every leaf of a verified blob index through the windowed puller; leaves are hashed once on arrival. */
  async #pullBlob(hash: string, bytes: number, leaves: readonly BlobDagLeaf[], interior: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }[],
    first: ContentSource, lease: CacheLease | undefined, signal: AbortSignal): Promise<Uint8Array> {
    const ordered = [first, ...[...this.#sources.values()].filter(source => source !== first)]
    const sources = ordered.filter(source => source.blobChunks !== undefined || source.blobChunk !== undefined)
      .map(source => rangeOf(
        source.blobChunks === undefined ? undefined : (start, count, sink, s) => source.blobChunks!(hash, start, count, sink, { signal: s }),
        async (i, s) => source.blobChunk === undefined ? null : source.blobChunk(hash, i, { signal: s })))
    const assembled = new Uint8Array(bytes)
    const publication = lease === undefined ? undefined : await this.#cas.beginPublication()
    const puller = new ChunkPuller({
      count: leaves.length, sources, signal, missing: 'CONTENT_BLOB_MISSING',
      windowChunks: CONTENT_FETCH_WINDOW_BYTES / CONTENT_CHUNK_BYTES, initialWindow: CONTENT_FETCH_WINDOW_BYTES / CONTENT_CHUNK_BYTES,
      local: async (i, s) => {
        const node = await awaitOwnedTask(s, () => this.#cas.get(leaves[i]!.hash, 'public', { cache: false }))
        if (node === null || node.links.length !== 0 || node.bytes.length !== leaves[i]!.bytes) return null
        if (publication !== undefined) await this.#serial(async () => {
          s.throwIfAborted(); this.#reader()
          await publication.cas.putVerified(leaves[i]!.hash, node.bytes, [], 'public', { cache: false })
        })
        return node.bytes
      },
      accept: async (i, chunk, s) => {
        const leaf = leaves[i]!
        check(chunk instanceof Uint8Array && chunk.byteLength === leaf.bytes, 'CONTENT_BLOB_INVALID')
        if (publication === undefined) { check(computeCasHash(chunk, []) === leaf.hash, 'CONTENT_BLOB_INVALID'); return chunk }
        await this.#serial(async () => {
          s.throwIfAborted(); this.#reader()
          try { await publication.cas.putVerified(leaf.hash, chunk, [], 'public', { cache: false }) }
          catch (error) { throw error instanceof Error && error.message === 'CAS_HASH_MISMATCH' ? new Error('CONTENT_BLOB_INVALID') : error }
        })
        return chunk
      },
    })
    try {
      for (let index = 0; index < leaves.length; index++) assembled.set(await puller.take(index), index * CONTENT_CHUNK_BYTES)
      signal.throwIfAborted()
      if (publication !== undefined && lease !== undefined) {
        await this.#serial(async () => {
          signal.throwIfAborted(); this.#reader()
          // Intermediate nodes remain held until the complete graph and cache record are published.
          for (let index = interior.length - 1; index >= 0; index--) await publication.cas.putVerified(interior[index]!.hash, interior[index]!.bytes, interior[index]!.links, 'public')
          await this.#commitCache(lease, async () => { signal.throwIfAborted(); return this.#cacheWrites(lease, bytes) }, publication)
        })
      }
      return assembled
    } finally { puller.close(); await publication?.abort() }
  }
  async #storeLocalBlob(bytes: Uint8Array, signal: AbortSignal, lease?: CacheLease): Promise<BlobInfo> {
    let info!: BlobInfo
    await this.#serial(async () => {
      signal.throwIfAborted(); this.#reader()
      const publication = await this.#cas.beginPublication()
      try {
        const stored = await putBlobDag(publication.cas, bytes, 'public')
        info = { hash: stored.hash, bytes: stored.bytes }
        const current = lease ?? await this.#cacheLease('public', info.hash)
        await this.#commitCache(current, async () => { signal.throwIfAborted(); return this.#cacheWrites(current, info.bytes) }, publication)
      } finally { await publication.abort() }
    })
    return info
  }
  /** Store bytes into unified Merkle-DAG CAS (chronolog-blob/v1) so peers and reducers share one hash space. */
  async #putBlob(input: Uint8Array, options: BlobPutOptions = {}): Promise<BlobInfo> {
    this.#reader()
    check(input instanceof Uint8Array && input.byteLength <= MAX_BLOB_BYTES, 'CONTENT_RANGE_INVALID')
    const signal = options.signal === undefined ? this.#lifetime.signal : AbortSignal.any([this.#lifetime.signal, options.signal])
    signal.throwIfAborted()
    const bytes = input.slice()
    return this.#storeLocalBlob(bytes, signal)
  }
  async #hasBlob(hash: string): Promise<boolean> {
    this.#reader(); check(digest(hash), 'CONTENT_BLOB_INVALID')
    try {
      const data = await readBlobDag(this.#cas, hash, 'public', { maxBytes: MAX_BLOB_BYTES })
      return data !== null
    } catch (error) {
      if (error instanceof CasMissingNodeError) return false
      throw error
    }
  }
  /** Retrieve a CAS chronolog-blob/v1 locally, falling back to connected peers and verifying the CAS root hash. */
  async #getBlob(hash: string, options: BlobGetOptions = {}): Promise<Uint8Array | null> {
    check(digest(hash), 'CONTENT_BLOB_INVALID')
    const maxBytes = options.maxBytes ?? MAX_BLOB_BYTES
    check(Number.isSafeInteger(maxBytes) && maxBytes >= 0 && maxBytes <= MAX_BLOB_BYTES, 'CONTENT_READ_LIMIT_INVALID')
    if (options.expectedBytes !== undefined) {
      check(Number.isSafeInteger(options.expectedBytes) && options.expectedBytes >= 0 && options.expectedBytes <= MAX_BLOB_BYTES, 'CONTENT_BLOB_INVALID')
      check(options.expectedBytes <= maxBytes, 'CONTENT_READ_LIMIT_EXCEEDED')
    }
    const scope = await this.#blobScope(hash, options)
    try {
      const lease = options.cache === false ? undefined : await this.#cacheLease('public', hash)
      const localInfo = await this.#localBlobInfo(hash, scope.signal)
      if (localInfo !== null) {
        if (options.expectedBytes !== undefined) check(localInfo.bytes === options.expectedBytes, 'CONTENT_BLOB_INVALID')
        check(localInfo.bytes <= maxBytes, 'CONTENT_READ_LIMIT_EXCEEDED')
        // CAS nodes are addressed by hash and verified when loaded from the store: no whole-blob rehash.
        const assembled = await awaitOwnedTask(scope.signal, () => readBlobDag(this.#cas, hash, 'public', { maxBytes })).catch(error => {
          scope.signal.throwIfAborted()
          if (error instanceof CasMissingNodeError) return null
          throw error
        })
        if (assembled !== null) {
          scope.signal.throwIfAborted()
          if (lease !== undefined) await this.#commitCache(lease, () => this.#cacheWrites(lease, assembled.length))
          return assembled
        }
      }
      if (options.localOnly === true) return null
      let failure: unknown
      for (const source of [...this.#sources.values()]) {
        try {
          if (source.blobIndex !== undefined) {
            const index = await awaitOwnedTask(scope.signal, () => source.blobIndex!(hash, { signal: scope.signal }))
            if (index === null) continue
            check(index !== null && typeof index === 'object' && index.hash === hash && Array.isArray(index.nodes) && index.nodes.length <= 64, 'CONTENT_BLOB_INVALID')
            assertBlobInfo({ hash: index.hash, bytes: index.bytes })
            if (options.expectedBytes !== undefined) check(index.bytes === options.expectedBytes, 'CONTENT_BLOB_INVALID')
            check(index.bytes <= maxBytes, 'CONTENT_READ_LIMIT_EXCEEDED')
            let verified: ReturnType<typeof verifyBlobDagIndex>
            try { verified = verifyBlobDagIndex(hash, index.bytes, index.nodes) } catch { throw new Error('CONTENT_BLOB_INVALID') }
            return await this.#pullBlob(hash, index.bytes, verified.leaves, verified.interior, source, lease, scope.signal)
          }
          if (source.blobInfo === undefined || source.blobChunk === undefined) continue
          // Sources without an index: whole-blob verification after assembly.
          const info = await awaitOwnedTask(scope.signal, () => source.blobInfo!(hash, { signal: scope.signal }))
          if (info === null) continue
          assertBlobInfo(info)
          check(info.hash === hash, 'CONTENT_BLOB_INVALID')
          if (options.expectedBytes !== undefined) check(info.bytes === options.expectedBytes, 'CONTENT_BLOB_INVALID')
          check(info.bytes <= maxBytes, 'CONTENT_READ_LIMIT_EXCEEDED')
          const count = Math.ceil(info.bytes / CONTENT_CHUNK_BYTES)
          const assembled = new Uint8Array(info.bytes)
          for (let index = 0; index < count; index++) {
            const expectedLen = Math.min(CONTENT_CHUNK_BYTES, info.bytes - index * CONTENT_CHUNK_BYTES)
            const chunk = await awaitOwnedTask(scope.signal, () => source.blobChunk!(hash, index, { signal: scope.signal }))
            check(chunk instanceof Uint8Array && chunk.byteLength === expectedLen, 'CONTENT_BLOB_INVALID')
            assembled.set(chunk, index * CONTENT_CHUNK_BYTES)
          }
          check(computeBlobDagHash(assembled) === hash, 'CONTENT_BLOB_INVALID')
          scope.signal.throwIfAborted()
          if (lease !== undefined) await this.#storeLocalBlob(assembled, scope.signal, lease)
          return assembled
        } catch (error) { scope.signal.throwIfAborted(); failure = error }
      }
      if (failure !== undefined) throw failure instanceof Error ? failure : new Error('CONTENT_SOURCE_FAILED', { cause: failure })
      return null
    } finally { await scope.release() }
  }
  async #deleteBlob(hash: string): Promise<void> {
    this.#reader(); check(digest(hash), 'CONTENT_BLOB_INVALID')
    for (const read of this.#reads.get(`blob:${hash}`) ?? []) read.abort(new Error('CONTENT_DISCARDED'))
    await this.#serial(async () => {
      const nodes = await this.#cas.reachable([hash])
      await this.#dropCacheEntry('public', hash)
      if (nodes.size > 0) await this.#cas.deleteNodes(nodes, 'public')
    })
  }
  /** Serve only verified local bytes. Serving never recursively consults remote sources. */
  source(): ContentSource {
    const range = (count: number, start: number, length: number): void => {
      check(Number.isSafeInteger(start) && Number.isSafeInteger(length) && start >= 0 && length > 0 && start + length <= count, 'CONTENT_CHUNK_INDEX_INVALID')
    }
    const chunks = async (input: ContentReference, start: number, count: number, onChunk: ChunkSink, options: ContentOptions = {}): Promise<void> => {
      const reference = this.#reference(input), scope = await this.#readScope(reference, options)
      try {
        range(Math.ceil(reference.bytes / CONTENT_CHUNK_BYTES), start, count)
        const manifest = await this.#manifest(reference, scope.signal, true)
        for (let index = start; index < start + count; index++) await onChunk(index, manifest === null ? null : await this.#localChunk(reference, manifest, index, scope.signal))
      } finally { await scope.release() }
    }
    const blobChunks = async (hash: string, start: number, count: number, onChunk: ChunkSink, options: ContentOptions = {}): Promise<void> => {
      check(digest(hash), 'CONTENT_BLOB_INVALID')
      const scope = await this.#blobScope(hash, options)
      try {
        check(Number.isSafeInteger(start) && Number.isSafeInteger(count) && start >= 0 && count > 0 && start + count <= MAX_BLOB_BYTES / CONTENT_CHUNK_BYTES, 'CONTENT_CHUNK_INDEX_INVALID')
        const index = await this.#localBlobIndex(hash, scope.signal)
        for (let i = start; i < start + count; i++) {
          const leaf = index?.leaves[i]
          const node = leaf === undefined ? null : await awaitOwnedTask(scope.signal, () => this.#cas.get(leaf.hash, 'public', { cache: false }))
          await onChunk(i, node === null || node.links.length !== 0 ? null : node.bytes)
        }
      } finally { await scope.release() }
    }
    const one = async (run: (sink: ChunkSink) => Promise<void>): Promise<Uint8Array | null> => {
      let value: Uint8Array | null = null
      await run((_index, bytes) => { value = bytes })
      return value
    }
    return {
      manifest: async (input, options = {}) => {
        const reference = this.#reference(input), scope = await this.#readScope(reference, options)
        try { return await this.#manifest(reference, scope.signal, true) } finally { await scope.release() }
      },
      chunk: (input, index, options = {}) => one(sink => chunks(input, index, 1, sink, options)),
      chunks,
      retained: async (input, options = {}) => {
        const reference = this.#reference(input), scope = await this.#readScope(reference, options)
        try {
          const manifest = await this.#manifest(reference, scope.signal, true); check(manifest !== null, 'CONTENT_MANIFEST_MISSING')
          for (let index = 0; index < manifest.chunks.length; index++) check(await this.#localChunk(reference, manifest, index, scope.signal) !== null, 'CONTENT_INCOMPLETE')
          return await this.#receipt(reference, scope.signal)
        } finally { await scope.release() }
      },
      blobInfo: async (hash, options = {}) => {
        check(digest(hash), 'CONTENT_BLOB_INVALID')
        const scope = await this.#blobScope(hash, options)
        try { return await this.#localBlobInfo(hash, scope.signal) } finally { await scope.release() }
      },
      blobIndex: async (hash, options = {}) => {
        check(digest(hash), 'CONTENT_BLOB_INVALID')
        const scope = await this.#blobScope(hash, options)
        try {
          const index = await this.#localBlobIndex(hash, scope.signal)
          return index === null ? null : { hash, bytes: index.bytes, nodes: index.nodes }
        } finally { await scope.release() }
      },
      blobChunk: (hash, index, options = {}) => one(sink => blobChunks(hash, index, 1, sink, options)),
      blobChunks,
    }
  }
  #putBytes(bytes: Uint8Array, options?: ContentPutBytesOptions): Promise<ContentReference> { return putContentBytes(this, bytes, options) }
  #readBytes(reference: ContentReference, options: ContentReadBytesOptions, localOnly = false): Promise<Uint8Array> {
    return readContentBytes({ read: (ref, opts) => this.#read(ref, opts, localOnly) }, reference, options)
  }
  /**
   * Keyed-convergent deterministic encryption under the current epoch key:
   * identical plaintext uploaded by different readers in the same epoch produces
   * the exact same `ContentReference` and chunk hashes, while remaining opaque
   * to any party without the epoch key.
   */
  async #putPrivateConvergent(input: Uint8Array, options: ContentPutBytesOptions = {}): Promise<ContentReference> {
    this.#reader()
    check(input instanceof Uint8Array && input.byteLength <= MAX_CONTENT_BYTES, 'CONTENT_RANGE_INVALID')
    const signal = options.signal === undefined ? this.#lifetime.signal : AbortSignal.any([this.#lifetime.signal, options.signal])
    signal.throwIfAborted()
    const bytes = input.slice()
    const group = options.group
    if (options.releaseKey) await this.#options.authority.ensureReleaseEpoch?.(group ?? 'default')
    const epoch = options.epoch ?? this.#options.authority.currentEpoch(group)
    check(Number.isSafeInteger(epoch) && epoch >= 0, 'CONTENT_EPOCH_INVALID')
    const mediaType = options.mediaType ?? 'application/octet-stream'
    const refBody: Omit<ContentReference, 'id'> = {
      profile: 'authored-content-v1',
      applicationId: this.#options.authority.applicationId,
      ...(options.releaseKey ? {releaseKey: options.releaseKey} : {}),
      epoch,
      bytes: bytes.byteLength,
      mediaType,
      ...(group === undefined ? {} : { group }),
    }
    assertReferenceBody(refBody)
    const epochKey = options.releaseKey ? await this.#options.authority.releaseKey?.(group ?? 'default', epoch, options.releaseKey) ?? null : this.#options.authority.epochKey(epoch, group)
    check(epochKey !== null, 'CONTENT_KEY_MISSING')
    const plainDigest = await awaitOwnedTask(signal, () => sha256(bytes))
    const stageBytes = await awaitOwnedTask(signal, () =>
      sha256(concatBytes(utf8('chronolog/convergent-stage/v2:'), epochKey, utf8(this.#prefix), utf8(mediaType), plainDigest)),
    )
    const uuidHex = bytesToHex(stageBytes.subarray(0, 16))
    const id = `${uuidHex.slice(0, 8)}-${uuidHex.slice(8, 12)}-4${uuidHex.slice(13, 16)}-8${uuidHex.slice(17, 20)}-${uuidHex.slice(20, 32)}`
    const count = Math.ceil(bytes.byteLength / CONTENT_CHUNK_BYTES)
    const encryptedChunks: { hash: string; bytes: Uint8Array }[] = []
    for (let index = 0; index < count; index++) {
      signal.throwIfAborted()
      const plainChunk = bytes.subarray(index * CONTENT_CHUNK_BYTES, Math.min(bytes.byteLength, (index + 1) * CONTENT_CHUNK_BYTES))
      const nonceDigest = await awaitOwnedTask(signal, () =>
        sha256(concatBytes(utf8('chronolog/convergent-nonce/v2:'), epochKey, utf8(this.#prefix), plainDigest, utf8(`:${index}`))),
      )
      const encrypted = encodeChunk(await awaitOwnedTask(signal, () =>
        encryptEpochPayload(epochKey, BigInt(epoch), plainChunk, encodeRecord([this.#prefix, id, index]), nonceDigest.subarray(0, EPOCH_PAYLOAD_SALT_BYTES)),
      ))
      const hash = computeCasHash(encrypted, [])
      encryptedChunks.push({ hash, bytes: encrypted })
    }
    const manifest: ContentManifest = {
      stageId: id,
      reference: refBody,
      chunks: encryptedChunks.map(c => ({ hash: c.hash, bytes: c.bytes.length })),
    }
    const encCas = encodeContentManifest(manifest)
    const reference: ContentReference = { ...refBody, id: computeCasHash(encCas.bytes, encCas.links) }
    await this.#serial(async () => {
      signal.throwIfAborted(); this.#reader()
      const lease = await this.#cacheLease('private', reference.id)
      const publication = await this.#cas.beginPublication()
      try {
        for (let index = 0; index < encryptedChunks.length; index++) {
          const chunk = encryptedChunks[index]!
          await publication.cas.put(chunk.bytes, [], 'public', { cache: false })
        }
        await publication.cas.put(encCas.bytes, encCas.links, 'public')
        await this.#commitCache(lease, async () => {
          signal.throwIfAborted()
          return [...await this.#cacheWrites(lease, reference.bytes, reference),
            { key: `${this.#prefix}/manifest/${reference.id}`, value: encodeRecord(manifest) }]
        }, publication)
      } finally { await publication.abort() }
    })
    return reference
  }
  /** Stream an async iterable of Uint8Array chunks into private or public lazy-pull content without holding the entire file in memory. */
  async #putStream(chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, options: ContentPutOptions = {}): Promise<BlobReference> {
    const visibility = options.visibility ?? 'private'
    check(options.releaseKey === undefined || (digest(options.releaseKey) && visibility === 'private' && options.deduplicate === true), 'CONTENT_RELEASE_KEY_INVALID')
    const mediaType = options.mediaType ?? 'application/octet-stream'
    const signal = options.signal === undefined ? this.#lifetime.signal : AbortSignal.any([this.#lifetime.signal, options.signal])
    signal.throwIfAborted()
    if (visibility === 'private' && options.totalBytes !== undefined) {
      this.#reader()
      return putContentChunks(this, chunks, options.totalBytes, { mediaType, signal })
    }
    const assembled = await collectContentChunks(chunks, visibility === 'public' ? MAX_BLOB_BYTES : MAX_CONTENT_BYTES, signal)
    return this.#putBuffer(assembled, { visibility, mediaType, ...(options.signal === undefined ? {} : { signal: options.signal }) })
  }
  /** Stream verified chunks for either a private ContentReference or a public PublicBlobReference / SHA-256 hash. */
  async *#readStream(target: BlobReference | string, options: ContentGetOptions = {}): AsyncIterable<Uint8Array> {
    if (isPrivateContentReference(target)) {
      const ref = this.#reference(target)
      if (options.maxBytes !== undefined) check(ref.bytes <= options.maxBytes, 'CONTENT_READ_LIMIT_EXCEEDED')
      for await (const chunk of this.#read(ref, options.signal === undefined ? {} : { signal: options.signal }, options.localOnly)) {
        yield chunk
      }
      return
    }
    const hash = typeof target === 'string' ? target : isPublicBlobReference(target) ? target.hash : ''
    check(digest(hash), 'CONTENT_REFERENCE_INVALID')
    const expectedBytes = options.expectedBytes ?? (isPublicBlobReference(target) ? target.bytes : undefined)
    const bytes = await this.#getBlob(hash, { ...options, ...(expectedBytes === undefined ? {} : { expectedBytes }) })
    if (bytes === null) throw new Error('CONTENT_BLOB_MISSING')
    for (let offset = 0; offset < bytes.byteLength; offset += CONTENT_CHUNK_BYTES) {
      yield bytes.subarray(offset, Math.min(bytes.byteLength, offset + CONTENT_CHUNK_BYTES))
    }
  }
  /** Pin a cached blob or private content item so `pruneCache()` will never evict it. */
  async pin(target: BlobReference | string): Promise<void> {
    this.#reader()
    const { kind, key } = this.#cacheIdOf(target)
    await this.#serial(async () => {
      const lease = await this.#cacheLease(kind, key)
      await this.#commitCache(lease, async () => {
        const raw = await this.#options.store.get(this.#cacheEntryKey(kind, key))
        const existing = raw === null || raw.length === 0 ? undefined : decodeRecord<CacheEntry>(raw)
        return this.#cacheWrites(lease, existing?.bytes ?? (typeof target === 'string' ? 0 : target.bytes),
          isPrivateContentReference(target) ? this.#reference(target) : undefined, true)
      })
    })
  }
  async unpin(target: BlobReference | string): Promise<void> {
    this.#reader()
    const { kind, key } = this.#cacheIdOf(target)
    await this.#serial(async () => {
      const raw = await this.#options.store.get(this.#cacheEntryKey(kind, key))
      if (raw === null || raw.length === 0) return
      const lease = await this.#cacheLease(kind, key)
      await this.#commitCache(lease, async () => {
        const current = await this.#options.store.get(this.#cacheEntryKey(kind, key))
        check(current !== null && current.length > 0, 'CONTENT_DISCARDED')
        const entry = decodeRecord<CacheEntry>(current)
        return this.#cacheWrites(lease, entry.bytes, entry.reference, false)
      })
    })
  }
  async isPinned(target: BlobReference | string): Promise<boolean> {
    this.#reader()
    const { kind, key } = this.#cacheIdOf(target)
    const map = await this.#loadCacheIndex()
    return map.get(`${kind}:${key}`)?.pinned === true
  }
  async stats(): Promise<ContentCacheStats> {
    this.#reader()
    const map = await this.#loadCacheIndex()
    let publicBlobs = 0
    let privateItems = 0
    let totalBytes = 0
    let pinnedCount = 0
    for (const entry of map.values()) {
      if (entry.kind === 'public') publicBlobs++
      else privateItems++
      totalBytes += entry.bytes
      if (entry.pinned) pinnedCount++
    }
    return {
      publicBlobs,
      privateItems,
      totalBytes,
      pinnedCount,
      maxCacheBytes: this.#options.maxCacheBytes ?? null,
    }
  }
  /** Evict oldest unpinned locally cached blobs/items down to `maxBytes` (LRU). */
  async pruneCache(options: { readonly maxBytes?: number } = {}): Promise<ContentPruneResult> {
    this.#reader()
    const limit = options.maxBytes ?? this.#options.maxCacheBytes
    check(limit !== undefined && Number.isSafeInteger(limit) && limit >= 0, 'CONTENT_CACHE_LIMIT_INVALID')
    await this.#serial(() => this.#pruneEmptyCacheSlots())
    const map = await this.#loadCacheIndex()
    let totalBytes = 0
    for (const entry of map.values()) totalBytes += entry.bytes
    if (totalBytes <= limit) {
      return { evictedCount: 0, evictedBytes: 0, remainingBytes: totalBytes }
    }
    const candidates = [...map.values()]
      .filter(e => !e.pinned)
      .sort((a, b) => a.lastAccessMs - b.lastAccessMs || compareCodePoints(a.key, b.key))
    let evictedCount = 0
    let evictedBytes = 0
    for (const entry of candidates) {
      if (totalBytes - evictedBytes <= limit) break
      if (entry.kind === 'public') {
        await this.#deleteBlob(entry.key)
      } else if (entry.reference !== undefined) {
        await this.discard(entry.reference)
      } else {
        await this.#serial(() => this.#dropCacheEntry(entry.kind, entry.key))
      }
      evictedCount++
      evictedBytes += entry.bytes
    }
    return {
      evictedCount,
      evictedBytes,
      remainingBytes: Math.max(0, totalBytes - evictedBytes),
    }
  }
  /**
   * Store content: a public `chronolog-blob/v1` DAG (`visibility: 'public'`, addressed by its hash)
   * or private epoch-encrypted content (default; `deduplicate: true` for convergent encryption).
   * `input` is the bytes, or an (async) iterable of chunks streamed without holding the whole
   * object when private with `totalBytes`.
   */
  put(input: ContentPutInput, options: ContentPutOptions & { readonly visibility: 'public' }): Promise<PublicBlobReference>
  put(input: ContentPutInput, options?: ContentPutOptions & { readonly visibility?: 'private' }): Promise<ContentReference>
  put(input: ContentPutInput, options?: ContentPutOptions): Promise<BlobReference>
  put(input: ContentPutInput, options: ContentPutOptions = {}): Promise<BlobReference> {
    if (input instanceof Uint8Array) return this.#putBuffer(input, options).then(ref => this.finishPut(ref, options))
    check(options.deduplicate !== true || options.visibility === 'public', 'CONTENT_DEDUPLICATE_REQUIRES_BYTES')
    check(options.group === undefined || options.group === 'default', 'CONTENT_GROUP_REQUIRES_DEDUPLICATE')
    return this.#putStream(input, options).then(ref => this.finishPut(ref, options))
  }
  async #putBuffer(bytes: Uint8Array, options: ContentPutOptions): Promise<BlobReference> {
    const visibility = options.visibility ?? 'private'
    check(options.releaseKey === undefined || (digest(options.releaseKey) && visibility === 'private' && options.deduplicate === true), 'CONTENT_RELEASE_KEY_INVALID')
    const mediaType = options.mediaType ?? 'application/octet-stream'
    if (visibility === 'public') {
      check(typeof mediaType === 'string' && mediaType.length > 0 && mediaType.length <= 256 && /^[\x20-\x7e]+$/u.test(mediaType), 'CONTENT_REFERENCE_INVALID')
      const info = await this.#putBlob(bytes, options.signal === undefined ? {} : { signal: options.signal })
      return { profile: 'chronolog-blob-v2', visibility: 'public', hash: info.hash, bytes: info.bytes, mediaType }
    }
    // A key group other than the default: convergent content only (its id commits to the group).
    const group = options.group === 'default' ? undefined : options.group
    check(group === undefined || (options.deduplicate === true && /^[0-9a-f]{64}$/u.test(group)), 'CONTENT_GROUP_REQUIRES_DEDUPLICATE')
    const putOpts: ContentPutBytesOptions = {
      mediaType,
      ...(options.releaseKey ? {releaseKey: options.releaseKey} : {}),
      ...(group === undefined ? {} : { group }),
      ...(options.epoch === undefined ? {} : { epoch: options.epoch }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    }
    return options.deduplicate === true ? this.#putPrivateConvergent(bytes, putOpts) : this.#putBytes(bytes, putOpts)
  }
  /**
   * Read content by raw SHA-256 blob hash, `PublicBlobReference` or private `ContentReference`,
   * locally or lazily from attached sources (verified). Resolves null when no source holds it;
   * with `stream: true`, returns the verified chunks instead (and throws when missing).
   */
  get(target: BlobReference | string, options: ContentGetOptions & { readonly stream: true }): AsyncIterable<Uint8Array>
  get(target: BlobReference | string, options?: ContentGetOptions & { readonly stream?: false }): Promise<Uint8Array | null>
  get(target: BlobReference | string, options: ContentGetOptions & { readonly stream?: boolean } = {}): Promise<Uint8Array | null> | AsyncIterable<Uint8Array> {
    const { stream, ...rest } = options
    if (stream === true) return this.#readStream(target, rest)
    return this.#getBuffer(target, rest)
  }
  async #getBuffer(target: BlobReference | string, options: ContentGetOptions): Promise<Uint8Array | null> {
    if (typeof target === 'string') {
      return this.#getBlob(target, options)
    }
    if (isPublicBlobReference(target)) {
      return this.#getBlob(target.hash, {
        ...options,
        expectedBytes: options.expectedBytes ?? target.bytes,
      })
    }
    if (isPrivateContentReference(target)) {
      try {
        return await this.#readBytes(target, {
          maxBytes: options.maxBytes ?? target.bytes,
          ...(options.signal === undefined ? {} : { signal: options.signal }),
        }, options.localOnly)
      } catch (error) {
        if (error instanceof Error && (error.message === 'CONTENT_MANIFEST_MISSING' || error.message === 'CONTENT_CHUNK_MISSING')) {
          return null
        }
        throw error
      }
    }
    throw new Error('CONTENT_REFERENCE_INVALID')
  }
  /** True when the public blob (or private content manifest) is held locally. */
  async has(target: BlobReference | string): Promise<boolean> {
    if (isPrivateContentReference(target)) {
      return await this.source().manifest(this.#reference(target)) !== null
    }
    return this.#hasBlob(typeof target === 'string' ? target : isPublicBlobReference(target) ? target.hash : '')
  }
  async close(): Promise<void> {
    this.#lifetime.abort(new Error('CONTENT_CLOSED')); this.#sources.clear(); await this.#tail
    await Promise.all([...this.#readHolds].map(hold => hold.abort()))
    this.#readHolds.clear()
  }
}
