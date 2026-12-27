import { compressedCasBodyPlainLength } from './cas-body-encoding.js'
import { decodeCasNode, hashCasNodes, inflateCasTransferFrames } from './cas.js'

/** Wire MIME type for streamed Chronolog CAS subgraph packs (`GET /getBlob?...&t=pack`). */
export const CAS_PACK_MEDIA_TYPE = 'application/vnd.chronolog-pack'
/** Explicit payload-compression header negotiated via `&e=gzip` on `GET /getBlob`. */
export const CAS_BLOB_ENCODING_HEADER = 'x-chronolog-encoding'

/** 5-byte magic header: ASCII `"CLPK"` + version `0x01`. */
export const CAS_PACK_MAGIC = Uint8Array.of(0x43, 0x4c, 0x50, 0x4b, 0x01)
/** Frame-length sentinel signaling the entire transitive subgraph of `rootHash` was emitted. */
export const CAS_PACK_END_COMPLETE = 0
/** Frame-length sentinel signaling the pack stopped at its byte/node budget (client finishes frontier via `getContent`). */
export const CAS_PACK_END_PARTIAL = 0xffffffff

const VERIFY_BATCH_FRAMES = 256
const VERIFY_BATCH_BYTES = 4 * 1024 * 1024

/**
 * Encode one CAS node frame: 4-byte u32le length + the node's transfer body, its canonical bytes or
 * the compressed body a store keeps of them (`encodeCasBody`), which the receiver keeps as it came.
 */
export function encodeCasPackFrame(encoded: Uint8Array): Uint8Array {
  const len = encoded.byteLength
  if (len === 0 || len >= CAS_PACK_END_PARTIAL) throw new Error('CAS_PACK_FRAME_LENGTH_INVALID')
  const out = new Uint8Array(4 + len)
  const dv = new DataView(out.buffer, out.byteOffset, 4)
  dv.setUint32(0, len, true)
  out.set(encoded, 4)
  return out
}

/** Encode the 4-byte end-of-pack sentinel (`PACK_COMPLETE` or `PACK_PARTIAL`). */
export function encodeCasPackEnd(complete: boolean): Uint8Array {
  const out = new Uint8Array(4)
  new DataView(out.buffer, out.byteOffset, 4).setUint32(0, complete ? CAS_PACK_END_COMPLETE : CAS_PACK_END_PARTIAL, true)
  return out
}

export interface VerifiedPackNode {
  readonly hash: string
  readonly encoded: Uint8Array
  readonly payloadBytes: number
  readonly links: readonly string[]
}

export interface StreamDecodeCasPackOptions {
  readonly rootHash: string
  /** Of all nodes together, by their canonical bytes. */
  readonly maxBytes: number
  readonly maxNodes: number
  readonly maxNodeBytes: number
  readonly signal?: AbortSignal
  /** One call after the other. The next nodes are read and checked while it works on these, so at most two batches are held. */
  readonly onBatch: (nodes: readonly VerifiedPackNode[]) => Promise<void>
}

export interface StreamDecodeCasPackResult {
  readonly complete: boolean
  readonly nodeCount: number
  readonly totalBytes: number
  readonly allHashes: readonly string[]
  /** Unreceived hashes linked by emitted nodes when `complete === false`. */
  readonly frontier: readonly string[]
}

/**
 * Incrementally parse, cryptographically hash (parallel WebCrypto SHA-256 via `hashCasNodes`),
 * and BFS-reachability-verify a `CLPK` v1 streaming CAS subgraph pack.
 *
 * A frame is a transfer body: a compressed one is inflated and only its canonical bytes are hashed;
 * `putManyVerified` of what `onBatch` gets then stores the body as it came. Its declared length
 * counts toward every bound before it is inflated.
 *
 * Every emitted node must be canonical, unique, and reachable from `rootHash` in topological order
 * (root first, each child only after a parent naming it). When the stream ends with `PACK_COMPLETE`,
 * every linked hash must have been emitted, proving completeness of the entire transitive closure.
 */
export async function streamDecodeCasPack(
  stream: ReadableStream<Uint8Array>,
  options: StreamDecodeCasPackOptions,
): Promise<StreamDecodeCasPackResult> {
  const { rootHash, maxBytes, maxNodes, maxNodeBytes, signal, onBatch } = options
  const reader = stream.getReader()
  const allowed = new Set<string>([rootHash])
  const received = new Set<string>()
  const allHashes: string[] = []
  let nodeCount = 0
  let totalBytes = 0

  let pendingFrames: Uint8Array[] = []
  let pendingBytes = 0
  /** What `onBatch` is at. */
  let taking: Promise<void> = Promise.resolve()

  const flushPending = async (): Promise<void> => {
    if (pendingFrames.length === 0) return
    const batch = pendingFrames
    pendingFrames = []
    pendingBytes = 0
    const plains = await inflateCasTransferFrames(batch, maxNodeBytes).catch((cause: unknown) => { throw new Error('CAS_PACK_INVALID:body', { cause }) })
    const hashes = await hashCasNodes(plains)
    const verified: VerifiedPackNode[] = []
    for (let i = 0; i < batch.length; i++) {
      const encoded = plains[i]!
      const hash = hashes[i]!
      if (!allowed.has(hash) || received.has(hash)) {
        throw new Error(`CAS_PACK_INVALID:${hash}`)
      }
      const decoded = decodeCasNode(encoded)
      if (decoded.links.some((link, idx) => idx > 0 && link <= decoded.links[idx - 1]!)) {
        throw new Error(`CAS_PACK_INVALID:${hash}`)
      }
      received.add(hash)
      allHashes.push(hash)
      for (const link of decoded.links) allowed.add(link)
      verified.push({ hash, encoded, payloadBytes: decoded.bytes.byteLength, links: decoded.links })
    }
    await taking
    signal?.throwIfAborted()
    taking = onBatch(verified)
    // Heard by whoever awaits it next
    taking.catch(() => undefined)
  }

  let carry: Uint8Array = new Uint8Array(0)
  let headerChecked = false
  let ended: 'complete' | 'partial' | null = null

  const appendCarry = (chunk: Uint8Array): void => {
    if (chunk.byteLength === 0) return
    if (carry.byteLength === 0) {
      carry = chunk
      return
    }
    const merged = new Uint8Array(carry.byteLength + chunk.byteLength)
    merged.set(carry, 0)
    merged.set(chunk, carry.byteLength)
    carry = merged
  }

  try {
    for (;;) {
      signal?.throwIfAborted()
      const { done, value } = await reader.read()
      if (done) break
      if (value === undefined || value.byteLength === 0) continue
      if (ended !== null) throw new Error('CAS_PACK_INVALID:trailing_bytes')
      appendCarry(value)

      let offset = 0
      if (!headerChecked) {
        if (carry.byteLength < CAS_PACK_MAGIC.byteLength) continue
        for (let i = 0; i < CAS_PACK_MAGIC.byteLength; i++) {
          if (carry[i] !== CAS_PACK_MAGIC[i]) throw new Error('CAS_PACK_INVALID:bad_magic')
        }
        offset = CAS_PACK_MAGIC.byteLength
        headerChecked = true
      }

      while (carry.byteLength - offset >= 4) {
        const dv = new DataView(carry.buffer, carry.byteOffset + offset, 4)
        const frameLen = dv.getUint32(0, true)
        if (frameLen === CAS_PACK_END_COMPLETE) {
          offset += 4
          ended = 'complete'
          break
        }
        if (frameLen === CAS_PACK_END_PARTIAL) {
          offset += 4
          ended = 'partial'
          break
        }
        if (frameLen > maxNodeBytes) throw new Error('CAS_PACK_LIMIT_EXCEEDED:node')
        if (carry.byteLength - offset < 4 + frameLen) break
        nodeCount++
        if (nodeCount > maxNodes) throw new Error('CAS_PACK_LIMIT_EXCEEDED:nodes')
        // Copy out an owned slice so we never retain an oversized parent transport chunk buffer.
        const encoded = carry.slice(offset + 4, offset + 4 + frameLen)
        offset += 4 + frameLen
        const plainLength = compressedCasBodyPlainLength(encoded) ?? frameLen
        if (plainLength > maxNodeBytes) throw new Error('CAS_PACK_LIMIT_EXCEEDED:node')
        if (plainLength > maxBytes - totalBytes) throw new Error('CAS_PACK_LIMIT_EXCEEDED:bytes')
        totalBytes += plainLength
        pendingFrames.push(encoded)
        pendingBytes += plainLength
        if (pendingFrames.length >= VERIFY_BATCH_FRAMES || pendingBytes >= VERIFY_BATCH_BYTES) {
          await flushPending()
        }
      }

      if (offset > 0) {
        carry = offset === carry.byteLength ? new Uint8Array(0) : carry.subarray(offset)
      }
      if (ended !== null && carry.byteLength > 0) {
        throw new Error('CAS_PACK_INVALID:trailing_bytes')
      }
    }

    if (ended === null) throw new Error('CAS_PACK_TRUNCATED')
    await flushPending()
    await taking
    if (!received.has(rootHash)) throw new Error('CAS_PACK_INCOMPLETE:missing_root')
    const frontier: string[] = []
    for (const hash of allowed) {
      if (!received.has(hash)) frontier.push(hash)
    }
    if (ended === 'complete' && frontier.length > 0) {
      throw new Error(`CAS_PACK_INCOMPLETE:${frontier[0]}`)
    }
    return {
      complete: ended === 'complete',
      nodeCount,
      totalBytes,
      allHashes,
      frontier,
    }
  } catch (err) {
    // Nobody works on a batch any more once this has failed
    await taking.catch(() => undefined)
    try { await reader.cancel() } catch { /* ignore cancel errors */ }
    throw err
  } finally {
    reader.releaseLock()
  }
}
