import type { ContentReference, ContentUpload } from './content.js'
import { awaitOwnedTask } from './lifetime.js'

export const CONTENT_CHUNK_BYTES = 65_536
export const MAX_CONTENT_BYTES = 128 * 1024 * 1024
export const MAX_BLOB_BYTES = 16 * 1024 * 1024
export const MAX_BLOB_CHUNKS = MAX_BLOB_BYTES / CONTENT_CHUNK_BYTES
export interface ContentPutBytesOptions { readonly releaseKey?: string; readonly mediaType?: string; readonly signal?: AbortSignal; readonly group?: string; readonly epoch?: string }
export interface ContentReadBytesOptions { readonly maxBytes: number; readonly signal?: AbortSignal }
export interface BlobInfo { readonly hash: string; readonly bytes: number }
export interface BlobPutOptions { readonly signal?: AbortSignal }
export interface BlobGetOptions {
  readonly expectedBytes?: number
  readonly maxBytes?: number
  readonly localOnly?: boolean
  readonly cache?: boolean
  readonly signal?: AbortSignal
}
export interface PublicBlobReference {
  readonly profile: 'chronolog-blob-v2'
  readonly visibility: 'public'
  readonly hash: string
  readonly bytes: number
  readonly mediaType: string
}
export type BlobReference = PublicBlobReference | ContentReference
/** Bytes, or chunks streamed in order (`totalBytes` lets private content stream without buffering). */
export type ContentPutInput = Uint8Array | Iterable<Uint8Array> | AsyncIterable<Uint8Array>
export interface ContentPutOptions {
  /** Per-release data key identifier, scoped to this group and its original epoch. */
  readonly releaseKey?: string
  /** A host adapter can retain encrypted attachments. Peer-only content uses local and P2P storage. */
  readonly durability?: 'mirrored' | 'peer-only'
  /** Optional independent lifetime for this use of the ciphertext. */
  readonly attachmentId?: string
  readonly visibility?: 'public' | 'private'
  readonly mediaType?: string
  /** Private content only: convergent encryption (identical bytes in one epoch, one reference). Requires bytes. */
  readonly deduplicate?: boolean
  /** Private convergent content only: pin encryption to an exact historical epoch (deterministic replay across rotations). */
  readonly epoch?: string
  /** Streamed input: total length, so private content is written chunk by chunk. */
  readonly totalBytes?: number
  /**
   * Private content only: the key group (64-hex id) whose current epoch key encrypts it (default:
   * the default group). Readers need that group's epoch key.
   */
  readonly group?: string
  /**
   * When to upload the stored content to the log service:
   * - `'sync'` (default): wait for `publishContent` before `content.put` resolves.
   * - `'background'`: store locally and start uploading asynchronously so local UI & `submit`
   *   proceed immediately (with in-flight deduplication and automatic retry on sync/push).
   */
  readonly publish?: 'sync' | 'background'
  readonly signal?: AbortSignal
}
export interface ContentGetOptions {
  readonly expectedBytes?: number
  readonly maxBytes?: number
  readonly localOnly?: boolean
  readonly cache?: boolean
  readonly signal?: AbortSignal
}
export interface ContentCacheStats {
  readonly publicBlobs: number
  readonly privateItems: number
  readonly totalBytes: number
  readonly pinnedCount: number
  readonly maxCacheBytes: number | null
}
export interface ContentPruneResult {
  readonly evictedCount: number
  readonly evictedBytes: number
  readonly remainingBytes: number
}
export function isPublicBlobReference(value: unknown): value is PublicBlobReference {
  return value !== null && typeof value === 'object' && (value as { profile?: unknown }).profile === 'chronolog-blob-v2' &&
    (value as { visibility?: unknown }).visibility === 'public'
}
/**
 * Private content whose bytes are the ones its reference names, and that contradicts itself: its
 * manifest says something else than the reference, a chunk is no ciphertext of its epoch, or it does
 * not decrypt with the key the log names. The same on every device that holds the key, unlike content
 * that did not arrive, or that this device cannot decrypt yet.
 */
export class ContentBrokenError extends Error {
  readonly code = 'CONTENT_BROKEN' as const
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : 'CONTENT_BROKEN', { cause })
    this.name = 'ContentBrokenError'
  }
}
/** The hash that names the content: what a log's service stores it under. */
export const contentRootOf = (ref: BlobReference): string => isPrivateContentReference(ref) ? ref.id : ref.hash

export function isPrivateContentReference(value: unknown): value is ContentReference {
  return value !== null && typeof value === 'object' && (value as { profile?: unknown }).profile === 'authored-content-v1'
}
interface ByteContent {
  stage(options: { readonly bytes: number; readonly mediaType?: string; readonly group?: string }): Promise<ContentUpload>
  read(reference: ContentReference, options?: { readonly signal?: AbortSignal }): AsyncIterable<Uint8Array>
}

/** Shared by the native owner and the page facade; Worker messages stay one chunk each. */
export async function putContentBytes(content: Pick<ByteContent, 'stage'>, bytes: Uint8Array, options: ContentPutBytesOptions = {}): Promise<ContentReference> {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_CONTENT_BYTES) throw new Error('CONTENT_RANGE_INVALID')
  const signal = options.signal ?? new AbortController().signal
  signal.throwIfAborted()
  // The caller owns the input until settlement. Copy only the next bounded chunk.
  const staging = content.stage({ bytes: bytes.byteLength, ...(options.mediaType === undefined ? {} : { mediaType: options.mediaType }), ...(options.group === undefined ? {} : { group: options.group }) })
  let upload: ContentUpload | undefined
  try {
    upload = await awaitOwnedTask(signal, () => staging)
    for (let offset = 0; offset < bytes.byteLength; offset += CONTENT_CHUNK_BYTES) {
      signal.throwIfAborted()
      const chunk = Uint8Array.from(bytes.subarray(offset, offset + CONTENT_CHUNK_BYTES))
      await awaitOwnedTask(signal, () => upload!.write(offset / CONTENT_CHUNK_BYTES, chunk))
    }
    const reference = await awaitOwnedTask(signal, () => upload!.commit())
    signal.throwIfAborted()
    return reference
  } catch (error) {
    // Cancellation releases the caller immediately. The owner serializes discard
    // after any already-started write/commit; late completions cannot escape cleanup.
    void staging.then(value => value.discard()).catch(() => undefined)
    throw error
  }
}

/** Allocate once, before fetching, under the caller's explicit byte ceiling. */
export async function readContentBytes(content: Pick<ByteContent, 'read'>, reference: ContentReference, options: ContentReadBytesOptions): Promise<Uint8Array> {
  if (!Number.isSafeInteger(options?.maxBytes) || options.maxBytes < 0 || options.maxBytes > MAX_CONTENT_BYTES) throw new Error('CONTENT_READ_LIMIT_INVALID')
  if (reference === null || typeof reference !== 'object' || !Number.isSafeInteger(reference.bytes) || reference.bytes < 0 || reference.bytes > MAX_CONTENT_BYTES) throw new Error('CONTENT_REFERENCE_INVALID')
  if (reference.bytes > options.maxBytes) throw new Error('CONTENT_READ_LIMIT_EXCEEDED')
  options.signal?.throwIfAborted()
  const result = new Uint8Array(reference.bytes)
  const signal = options.signal ?? new AbortController().signal
  const iterator = content.read({ ...reference }, { signal })[Symbol.asyncIterator]()
  let offset = 0, chunks = 0
  try {
    for (;;) {
      const next = await awaitOwnedTask(signal, () => iterator.next())
      if (next.done) break
      const chunk = next.value
      signal.throwIfAborted()
      if (!(chunk instanceof Uint8Array) || chunk.byteLength === 0 || chunk.byteLength > CONTENT_CHUNK_BYTES ||
          ++chunks > MAX_CONTENT_BYTES / CONTENT_CHUNK_BYTES || offset + chunk.byteLength > result.byteLength) throw new Error('CONTENT_CHUNK_SIZE_INVALID')
      result.set(chunk, offset); offset += chunk.byteLength
    }
    signal.throwIfAborted()
    if (offset !== result.byteLength) throw new Error('CONTENT_INCOMPLETE')
    return result
  } finally {
    // A source ignoring abort cannot retain the caller or create an unhandled
    // late rejection. Its pending next() is already observed by awaitOwnedTask.
    void iterator.return?.().catch(() => undefined)
  }
}

/** Concatenate streamed chunks (bounded by `maxBytes`) for paths that need the whole object. */
export async function collectContentChunks(chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>, maxBytes: number, signal?: AbortSignal): Promise<Uint8Array> {
  const parts: Uint8Array[] = []
  let total = 0
  for await (const part of chunks) {
    signal?.throwIfAborted()
    if (!(part instanceof Uint8Array)) throw new Error('CONTENT_CHUNK_SIZE_INVALID')
    total += part.byteLength
    if (total > maxBytes) throw new Error('CONTENT_RANGE_INVALID')
    if (part.byteLength > 0) parts.push(part.slice())
  }
  const out = new Uint8Array(total)
  let offset = 0
  for (const part of parts) { out.set(part, offset); offset += part.byteLength }
  return out
}

/** Stream private content of a declared length through a staged upload, one bounded chunk at a time. */
export async function putContentChunks(
  content: Pick<ByteContent, 'stage'>,
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>,
  totalBytes: number,
  options: ContentPutBytesOptions = {},
): Promise<ContentReference> {
  if (!Number.isSafeInteger(totalBytes) || totalBytes < 0 || totalBytes > MAX_CONTENT_BYTES) throw new Error('CONTENT_RANGE_INVALID')
  const signal = options.signal ?? new AbortController().signal
  const upload = await content.stage({ bytes: totalBytes, ...(options.mediaType === undefined ? {} : { mediaType: options.mediaType }), ...(options.group === undefined ? {} : { group: options.group }) })
  let written = 0, index = 0
  let buffer: Uint8Array = new Uint8Array(0)
  const flush = async (slice: Uint8Array): Promise<void> => { await upload.write(index++, Uint8Array.from(slice)); written += slice.byteLength }
  try {
    for await (const part of chunks) {
      signal.throwIfAborted()
      if (!(part instanceof Uint8Array)) throw new Error('CONTENT_CHUNK_SIZE_INVALID')
      if (part.byteLength === 0) continue
      const joined = new Uint8Array(buffer.byteLength + part.byteLength)
      joined.set(buffer); joined.set(part, buffer.byteLength)
      buffer = joined
      while (buffer.byteLength >= CONTENT_CHUNK_BYTES) {
        await flush(buffer.subarray(0, CONTENT_CHUNK_BYTES))
        buffer = buffer.subarray(CONTENT_CHUNK_BYTES)
      }
    }
    if (buffer.byteLength > 0) await flush(buffer)
    if (written !== totalBytes) throw new Error('CONTENT_INCOMPLETE')
    return await upload.commit()
  } catch (error) {
    await upload.discard().catch(() => undefined)
    throw error
  }
}
