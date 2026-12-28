import { deflateSync, inflateSync } from 'fflate'
import { perfCount } from '@chronolog/canonical'

/**
 * `chunkSize`: how much `node:zlib` allocates for its output at a time, 16 KiB when not told. A node is often smaller, and what it
 * inflates to is a view of that allocation: a kept 4 KiB node would keep 16. Its length is known, so it gets as much as it takes.
 */
interface ZlibSizes { readonly chunkSize: number }
const MIN_CHUNK = 64

type NativeZlib = {
  deflateRawSync(buf: Uint8Array, options?: ZlibSizes & { readonly level?: number }): Uint8Array
  readonly deflateRaw?: (buf: Uint8Array, options: ZlibSizes & { readonly level?: number }, done: (error: Error | null, compressed: Uint8Array) => void) => void
  inflateRawSync(buf: Uint8Array, options?: ZlibSizes & { readonly maxOutputLength?: number }): Uint8Array
  readonly inflateRaw?: (buf: Uint8Array, options: ZlibSizes & { readonly maxOutputLength?: number }, done: (error: Error | null, plain: Uint8Array) => void) => void
}

/**
 * Node's native zlib raw deflate/inflate (5–10x faster than pure-JS fflate), resolved synchronously
 * via `process.getBuiltinModule` so browser/Worker bundles never import `node:zlib` and fall back
 * to `fflate`. Both produce RFC 1951 streams; hashes cover plain canonical bytes only.
 *
 * Excluded on Cloudflare Workers (`workerd` with `nodejs_compat`): workerd exposes `node:zlib`,
 * but its `inflateRawSync` enforces a tight internal memory cap and throws `RangeError: Memory
 * limit exceeded` on normal CAS modules and pages (~64 KiB+).
 */
const nativeZlib: NativeZlib | null = (() => {
  try {
    if ((globalThis as { navigator?: { userAgent?: string } }).navigator?.userAgent === 'Cloudflare-Workers') return null
    const proc = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process
    const mod = proc?.getBuiltinModule?.('node:zlib') as NativeZlib | undefined
    return mod && typeof mod.deflateRawSync === 'function' && typeof mod.inflateRawSync === 'function' ? mod : null
  } catch {
    return null
  }
})()

/**
 * The platform's native raw inflate where it has no `node:zlib` (browsers, Workers):
 * `DecompressionStream('deflate-raw')`, or null where it lacks one (then `fflate`). It is
 * asynchronous, so only `decodeCasBodyAsync` uses it.
 */
const nativeInflateStream: boolean = (() => {
  try {
    const Stream = (globalThis as { DecompressionStream?: new (format: string) => unknown }).DecompressionStream
    if (typeof Stream !== 'function') return false
    new Stream('deflate-raw')
    return true
  } catch {
    return false
  }
})()

/**
 * How a CAS node's canonical bytes are held at rest or carried in transfer. Only the plain
 * canonical bytes are ever hashed, signed or handed to a reader: the encoding is physical
 * framing, like the private envelope, and two replicas holding a node in different encodings
 * hold the same node.
 *
 * - `identity`: the canonical node itself (a two-element CBOR array, first byte 0x82).
 * - `deflate-raw`: `CZB1` magic, the plain length as a big-endian u32, then RFC 1951 raw
 *   deflate of the canonical node.
 *
 * The first byte tells them apart.
 */
export type CasBodyEncoding = 'identity' | 'deflate-raw'

/** `CasOptions.compression` and transfer settings: `deflate-raw` (default) or `none`. */
export type CasCompression = 'deflate-raw' | 'none'

const MAGIC = [0x43, 0x5a, 0x42, 0x01] as const
const HEADER_BYTES = 8
/** Bodies shorter than this are kept plain: deflate's fixed cost outweighs what they could save. */
export const CAS_COMPRESSION_MIN_BYTES = 512
/** Bodies of this plain length or more deflate and inflate on Node's thread pool where the caller can wait: several at a time, beside the event loop. */
const POOLED_MIN_BYTES = 32 * 1024
/** Plain length at or above which `encodeCasBodyAsync` already runs on Node's native thread pool (`Infinity` in browsers/Workers). */
export const NATIVE_POOLED_DEFLATE_MIN_BYTES = nativeZlib?.deflateRaw !== undefined ? POOLED_MIN_BYTES : Infinity
/** Hard ceiling on a compressed body's declared plain length, whatever the caller allows. */
export const CAS_COMPRESSED_MAX_PLAIN_BYTES = 256 * 1024 * 1024
/**
 * Most bytes one transfer batch (`putManyVerified`, a mirror bundle, a sync reply) may inflate from
 * compressed bodies, whatever its per-node limits: a batch of small frames cannot expand past this.
 */
export const CAS_TRANSFER_MAX_INFLATED_BYTES = 64 * 1024 * 1024
/** Bytes of a body whose byte histogram decides whether deflate is tried at all. */
const SAMPLE_BYTES = 4 * 1024
/**
 * Order-0 entropy (bits per byte) above which deflate is not tried: Huffman coding alone cannot
 * then save the required 1/8, so only long repeats could, which ciphertext and packed media lack.
 */
const MAX_ENTROPY_BITS = 7
/**
 * How hard deflate looks. A program's memory pages are small nodes, made anew with each saved step: level 3 takes two thirds of level
 * 6's time for about 1 % of their size more. A larger node is mostly a program or a file, written once and sent often.
 */
const levelOf = (plain: Uint8Array): 3 | 6 => plain.byteLength < POOLED_MIN_BYTES ? 3 : 6

/** Deterministic RFC 1951 raw deflate (identical output bytes across Node, browsers, and Workers). */
export function deflateRawDeterministic(plain: Uint8Array, level: 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 = 6): Uint8Array {
  return deflateSync(plain, { level })
}

/**
 * Most plain bytes one compressed byte can describe in RFC 1951: a length-258 match whose length
 * and distance codes are one bit each (no extra bits) yields 258 bytes per 2 bits.
 */
const DEFLATE_MAX_RATIO = 1032

/**
 * Bounded RFC 1951 raw inflate whose result is the same on every host, for guest-visible
 * (deterministic) use such as the `chronolog_proc.inflate_raw` host import.
 *
 * It always runs the pure `fflate` decoder, never native `node:zlib`: the two disagree on
 * malformed streams (zlib rejects an empty stream and a stored block whose NLEN is not the one's
 * complement of LEN, both of which fflate accepts), so choosing by host would let Node and
 * browser/Workers replicas see different results for the same call. The output buffer is
 * allocated once at `min(maxBytes, 1032 * input) + 1` bytes and never grows; a stream that fills
 * the spare byte exceeds `maxBytes` and throws `INFLATE_MAX_BYTES_EXCEEDED`. An empty input throws.
 *
 * fflate copies a stored block into the fixed buffer in one `set`, which throws its own
 * `RangeError` when the block does not fit; that is the same overflow and also throws
 * `INFLATE_MAX_BYTES_EXCEEDED`. fflate's corrupt-stream errors carry a numeric `code` and pass
 * through unchanged.
 */
export function inflateRawBounded(compressed: Uint8Array, maxBytes: number): Uint8Array {
  if (compressed.byteLength === 0) throw new RangeError('INFLATE_EMPTY_INPUT')
  const limit = Math.max(0, Math.min(Math.floor(maxBytes), compressed.byteLength * DEFLATE_MAX_RATIO))
  let out: Uint8Array
  try {
    out = inflateSync(compressed, { out: new Uint8Array(limit + 1) })
  } catch (error) {
    if (error instanceof RangeError && typeof (error as { code?: unknown }).code !== 'number') {
      throw new RangeError('INFLATE_MAX_BYTES_EXCEEDED', { cause: error })
    }
    throw error
  }
  if (out.byteLength > limit) throw new RangeError('INFLATE_MAX_BYTES_EXCEEDED')
  return out
}

/** True when `bytes` is a `deflate-raw` framed body (not a plain canonical node). */
export function isCompressedCasBody(bytes: Uint8Array): boolean {
  return bytes.byteLength >= HEADER_BYTES && bytes[0] === MAGIC[0] && bytes[1] === MAGIC[1] && bytes[2] === MAGIC[2] && bytes[3] === MAGIC[3]
}

/** The plain length a compressed body declares (unchecked until it is inflated), or null for any other body. */
export function compressedCasBodyPlainLength(bytes: Uint8Array): number | null {
  return isCompressedCasBody(bytes) ? new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(4) : null
}

/**
 * `items` in their order, in batches that `putManyVerified` takes: for what this device's own workers stored, which is as
 * much as a run writes.
 */
export function* casTransferBatches<T extends { readonly bytes: Uint8Array }>(items: readonly T[], maxBytes = CAS_TRANSFER_MAX_INFLATED_BYTES): Generator<readonly T[]> {
  let from = 0, bytes = 0
  for (const [at, item] of items.entries()) {
    const plain = compressedCasBodyPlainLength(item.bytes) ?? item.bytes.byteLength
    if (at > from && bytes + plain > maxBytes) {
      yield items.slice(from, at)
      from = at
      bytes = 0
    }
    bytes += plain
  }
  if (from < items.length) yield items.slice(from)
}

/** The encoding a stored or received body uses, or null when it is neither form. */
export function casBodyEncoding(bytes: Uint8Array): CasBodyEncoding | null {
  if (bytes.byteLength > 0 && bytes[0] === 0x82) return 'identity'
  return isCompressedCasBody(bytes) ? 'deflate-raw' : null
}

const counts = new Uint32Array(256)
/** Order-0 entropy in bits per byte of `bytes` (its middle 4 KiB when longer): about 20x cheaper than deflate. */
function byteEntropy(bytes: Uint8Array): number {
  const from = bytes.byteLength <= SAMPLE_BYTES ? 0 : (bytes.byteLength - SAMPLE_BYTES) >>> 1
  const to = Math.min(bytes.byteLength, from + SAMPLE_BYTES), n = to - from
  counts.fill(0)
  for (let i = from; i < to; i++) counts[bytes[i]!]!++
  let sum = 0
  for (let i = 0; i < 256; i++) { const c = counts[i]!; if (c > 1) sum += c * Math.log2(c) }
  return Math.log2(n) - sum / n
}

/** Saves at least 1/8 of the plain length, header included. */
function saves(compressedBytes: number, plainBytes: number): boolean {
  return HEADER_BYTES + compressedBytes <= plainBytes - (plainBytes >>> 3)
}

/**
 * Frame canonical node bytes for storage or transfer: `deflate-raw` when it saves at least
 * 12.5% (bodies of 512 B or more whose byte entropy, over at most a 4 KiB sample, leaves room
 * for that), otherwise the input itself. The result may alias `plain`; callers that keep it copy as they would `plain`.
 */
export function encodeCasBody(plain: Uint8Array, compression: CasCompression = 'deflate-raw'): Uint8Array {
  if (!worthDeflating(plain, compression)) return plain
  countDeflate(plain.byteLength)
  return frameDeflated(plain, nativeZlib !== null ? nativeZlib.deflateRawSync(plain, deflateOptions(plain)) : deflateSync(plain, { level: levelOf(plain) }))
}

/** Raw deflate of so much gives no more than this (stored blocks and their heads), so all of it comes in one piece. */
const deflateOptions = (plain: Uint8Array): ZlibSizes & { readonly level: number } => ({ level: levelOf(plain), chunkSize: Math.max(MIN_CHUNK, plain.byteLength + (plain.byteLength >>> 8) + 64) })
/** One spare byte, as `decodeCasBody` says; and no more than so many compressed bytes can give, whatever length they declare. */
const inflateOptions = (declared: number, compressed: number): ZlibSizes & { readonly maxOutputLength: number } =>
  ({ maxOutputLength: declared + 1, chunkSize: Math.max(MIN_CHUNK, Math.min(declared + 1, compressed * DEFLATE_MAX_RATIO)) })

function worthDeflating(plain: Uint8Array, compression: CasCompression): boolean {
  return compression !== 'none' && plain.byteLength >= CAS_COMPRESSION_MIN_BYTES && plain.byteLength <= CAS_COMPRESSED_MAX_PLAIN_BYTES &&
    byteEntropy(plain) <= MAX_ENTROPY_BITS
}

/** Each CAS body deflate that runs (`cas.deflate`, and the plain bytes, `cas.deflate.bytes`): no node that came compressed, or lies here compressed, should cost one. */
function countDeflate(bytes: number): void {
  perfCount('cas.deflate')
  perfCount('cas.deflate.bytes', bytes)
}

/** `plain`'s frame around its deflate stream, or `plain` when that saves too little. */
function frameDeflated(plain: Uint8Array, compressed: Uint8Array): Uint8Array {
  if (!saves(compressed.byteLength, plain.byteLength)) return plain
  const framed = new Uint8Array(HEADER_BYTES + compressed.byteLength)
  framed.set(MAGIC)
  new DataView(framed.buffer).setUint32(4, plain.byteLength)
  framed.set(compressed, HEADER_BYTES)
  return framed
}

/** Smaller nodes than this deflate and inflate sooner with `fflate` than a compression stream takes to set up: a page of a memory (4 KiB) in a third of the time. */
export const NATIVE_STREAM_MIN_BYTES = 8 * 1024
const nativeDeflateStream: boolean = (() => {
  try {
    const Stream = (globalThis as { CompressionStream?: new (format: string) => unknown }).CompressionStream
    if (typeof Stream !== 'function') return false
    new Stream('deflate-raw')
    return true
  } catch {
    return false
  }
})()

/**
 * `encodeCasBody` for a caller that can wait: where the host has no `node:zlib` but has
 * `CompressionStream('deflate-raw')` (browsers), nodes of 8 KiB or more deflate there, off this
 * thread. The stream may differ from `fflate`'s byte for byte; what it inflates to does not, and
 * only that is hashed. In Node a large node deflates on the thread pool, to the same bytes as here:
 * a program's nodes take several cores, and the event loop goes on.
 */
export async function encodeCasBodyAsync(plain: Uint8Array, compression: CasCompression = 'deflate-raw'): Promise<Uint8Array> {
  const deflateRaw = nativeZlib?.deflateRaw
  if (deflateRaw !== undefined && plain.byteLength >= POOLED_MIN_BYTES && worthDeflating(plain, compression)) {
    countDeflate(plain.byteLength)
    return frameDeflated(plain, await new Promise<Uint8Array>((resolve, reject) => {
      deflateRaw(plain, deflateOptions(plain), (error, compressed) => { if (error === null) resolve(compressed); else reject(error) })
    }))
  }
  if (nativeZlib !== null || !nativeDeflateStream || plain.byteLength < NATIVE_STREAM_MIN_BYTES || !worthDeflating(plain, compression)) return encodeCasBody(plain, compression)
  countDeflate(plain.byteLength)
  const stream = new CompressionStream('deflate-raw')
  const writer = stream.writable.getWriter()
  const [compressed] = await Promise.all([new Response(stream.readable).arrayBuffer(), writer.write(plain as Uint8Array<ArrayBuffer>).then(() => writer.close())])
  return frameDeflated(plain, new Uint8Array(compressed))
}

/**
 * The canonical node bytes a framed body holds. A plain body is returned as is (it may alias the
 * input). A compressed body declaring more than `maxPlainBytes` (or 256 MiB), or whose stream
 * does not inflate to exactly its declared length, throws `CAS_BODY_INVALID` before or without
 * allocating past the bound. The caller still verifies the hash of the result.
 */
export function decodeCasBody(body: Uint8Array, maxPlainBytes: number): Uint8Array {
  if (body.byteLength > 0 && body[0] === 0x82) return body
  const declared = declaredPlainLength(body, maxPlainBytes)
  // One spare byte: a stream that inflates past its declared length fills it and is rejected,
  // where an exact-size buffer would silently truncate.
  countInflate(declared)
  let plain: Uint8Array
  try {
    if (nativeZlib !== null) {
      plain = plainBytes(nativeZlib.inflateRawSync(body.subarray(HEADER_BYTES), inflateOptions(declared, body.byteLength)))
    } else {
      plain = inflateSync(body.subarray(HEADER_BYTES), { out: new Uint8Array(declared + 1) })
    }
  } catch (err) { throw inflateRefusal(err) }
  return checkedPlain(plain, declared)
}

function plainBytes(raw: Uint8Array): Uint8Array {
  return raw.constructor === Uint8Array ? raw : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
}

function inflateRefusal(err: unknown): Error {
  const tooLong = err !== null && typeof err === 'object' && (err as { code?: unknown }).code === 'ERR_BUFFER_TOO_LARGE'
  return new Error(tooLong ? 'CAS_BODY_INVALID: length mismatch' : 'CAS_BODY_INVALID: corrupt deflate stream', { cause: err })
}

/**
 * `decodeCasBody`, the same function, for a caller that can wait: where the host has no
 * `node:zlib` but has `DecompressionStream('deflate-raw')` (browsers), the platform's native
 * inflate runs instead of `fflate`, 5-10x faster on the nodes a cold start fetches, and in Node a
 * large body inflates on the thread pool, so a batch of them takes several cores. On a stream
 * the native inflate rejects (one that `fflate` tolerates, such as trailing bytes) it decodes with
 * `fflate`, so it accepts exactly what `decodeCasBody` does and gives the same bytes: an RFC 1951
 * stream has one decoding, and every caller hash-checks the result.
 */
export async function decodeCasBodyAsync(body: Uint8Array, maxPlainBytes: number): Promise<Uint8Array> {
  if (body.byteLength > 0 && body[0] === 0x82) return body
  if (nativeZlib?.inflateRaw !== undefined && declaredPlainLength(body, maxPlainBytes) >= POOLED_MIN_BYTES) return inflatePooled(nativeZlib.inflateRaw, body, maxPlainBytes)
  if (nativeZlib !== null || !nativeInflateStream) return decodeCasBody(body, maxPlainBytes)
  const declared = declaredPlainLength(body, maxPlainBytes)
  if (declared < NATIVE_STREAM_MIN_BYTES) return decodeCasBody(body, maxPlainBytes)
  countInflate(declared)
  const plain = await inflateRawStream(body.subarray(HEADER_BYTES), declared + 1)
  return plain === null ? decodeCasBody(body, maxPlainBytes) : checkedPlain(plain, declared)
}

async function inflatePooled(inflateRaw: NonNullable<NativeZlib['inflateRaw']>, body: Uint8Array, maxPlainBytes: number): Promise<Uint8Array> {
  const declared = declaredPlainLength(body, maxPlainBytes)
  countInflate(declared)
  const raw = await new Promise<Uint8Array>((resolve, reject) => {
    inflateRaw(body.subarray(HEADER_BYTES), inflateOptions(declared, body.byteLength), (error, plain) => { if (error === null) resolve(plain); else reject(inflateRefusal(error)) })
  })
  return checkedPlain(plainBytes(raw), declared)
}

/** Each CAS body inflate (`cas.inflate`, and the plain bytes it declares, `cas.inflate.bytes`): what a node costs to read from a compressed body. */
function countInflate(declared: number): void {
  perfCount('cas.inflate')
  perfCount('cas.inflate.bytes', declared)
}

/** The plain length a compressed body declares, within bounds, or `CAS_BODY_INVALID`. */
function declaredPlainLength(body: Uint8Array, maxPlainBytes: number): number {
  if (!isCompressedCasBody(body)) throw new Error('CAS_BODY_INVALID: unknown encoding')
  const declared = new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(4)
  if (declared === 0 || declared > Math.min(maxPlainBytes, CAS_COMPRESSED_MAX_PLAIN_BYTES)) throw new Error('CAS_BODY_INVALID: declared length out of bounds')
  return declared
}

function checkedPlain(plain: Uint8Array, declared: number): Uint8Array {
  if (plain.byteLength !== declared || plain[0] !== 0x82) throw new Error('CAS_BODY_INVALID: length mismatch')
  return plain
}

/**
 * Raw inflate of `compressed` with `DecompressionStream`, stopping once it has `limit` bytes (the
 * caller's bound plus one spare, as `decodeCasBody` allocates): what it inflates to, cut at
 * `limit`, or null when the platform rejects the stream.
 */
async function inflateRawStream(compressed: Uint8Array, limit: number): Promise<Uint8Array | null> {
  const stream = new DecompressionStream('deflate-raw')
  const writer = stream.writable.getWriter()
  const reader = stream.readable.getReader()
  // Settled through the reader: a corrupt stream rejects both
  writer.write(compressed as Uint8Array<ArrayBuffer>).catch(() => {})
  writer.close().catch(() => {})
  const out = new Uint8Array(limit)
  let at = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) return out.subarray(0, at)
      const take = Math.min(value.byteLength, limit - at)
      out.set(value.subarray(0, take), at)
      at += take
      if (at === limit) {
        reader.cancel().catch(() => {})
        return out
      }
    }
  } catch {
    return null
  }
}
