/** How a log's calls look on the wire: the type of their bodies, and the queries that ask for content by its hash. */
import { bytesToBase64, bytesToHex, hexToBytes } from '@chronolog/canonical'

/** Max SHA-256 hashes per compact GET `/getContent` request (~2.9 KiB URL, 100% cacheable at edge & browser). */
export const CONTENT_GET_MAX_HASHES = 64
const HEX32_RE = /^[0-9a-f]{64}$/u
const B64U32_RE = /^[A-Za-z0-9_-]{43}$/u

function hexToB64u(hex: string): string {
  return bytesToBase64(hexToBytes(hex)).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
}

function b64uToHex(b64u: string): string | null {
  if (!B64U32_RE.test(b64u)) return null
  const raw = atob(`${b64u.replace(/-/gu, '+').replace(/_/gu, '/')}=`)
  if (raw.length !== 32) return null
  const bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) bytes[i] = raw.charCodeAt(i)
  return bytesToHex(bytes)
}

/**
 * Encode compact `GET /getContent` query string (`[l=<logId>&]h=<b64u1>,<b64u2>[&e=deflate-raw][&c=1]`).
 * Base64url 43-char hashes fit ~64 hashes in < 3 KiB, staying 100% GET-cacheable at browser + CDN.
 */
export function encodeCompactContentQuery(
  logId: string | null,
  hashes: readonly string[],
  options?: { readonly encodings?: readonly string[]; readonly closure?: boolean; readonly maxBytes?: number },
): string {
  const params = new URLSearchParams()
  if (logId !== null) params.set('l', logId)
  if (hashes.length > 0) {
    params.set('h', hashes.map(h => (HEX32_RE.test(h) ? hexToB64u(h) : h)).join(','))
  }
  if (options?.encodings !== undefined && options.encodings.length > 0) {
    params.set('e', options.encodings.join(','))
  }
  if (options?.closure === true) params.set('c', '1')
  if (options?.maxBytes !== undefined && Number.isFinite(options.maxBytes) && options.maxBytes > 0) {
    params.set('b', String(Math.floor(options.maxBytes)))
  }
  return params.toString()
}

/** Decode compact `GET /getContent` query string into `getContent(logId, hashes, options?)` arguments. */
export function decodeCompactContentQuery(
  url: URL,
): [string | null, string[]] | [string | null, string[], { readonly encodings?: string[]; readonly closure?: boolean; readonly maxBytes?: number }] | null {
  for (const key of url.searchParams.keys()) {
    if (key !== 'l' && key !== 'h' && key !== 'e' && key !== 'c' && key !== 'b' && key !== 'protocol') return null
  }
  const logId = url.searchParams.get('l')
  if (logId !== null && (logId.length === 0 || logId.length > 256)) return null
  const rawH = url.searchParams.get('h')
  if (logId === null && rawH === null) return null
  const hashes: string[] = []
  if (rawH !== null && rawH.length > 0) {
    const parts = rawH.split(',')
    if (parts.length > 256) return null
    for (const part of parts) {
      const hex = b64uToHex(part)
      if (hex !== null) hashes.push(hex)
      else if (part.length > 0 && part.length <= 128) hashes.push(part)
      else return null
    }
  }
  const rawE = url.searchParams.get('e')
  const rawC = url.searchParams.get('c')
  const rawB = url.searchParams.get('b')
  if (rawC !== null && rawC !== '1' && rawC !== '0') return null
  let maxBytes: number | undefined
  if (rawB !== null) {
    if (!/^[1-9]\d{0,8}$/u.test(rawB)) return null
    maxBytes = Number(rawB)
  }
  const options: { encodings?: string[]; closure?: boolean; maxBytes?: number } = {}
  if (rawE !== null && rawE.length > 0) options.encodings = rawE.split(',')
  if (rawC === '1') options.closure = true
  if (maxBytes !== undefined) options.maxBytes = maxBytes
  return Object.keys(options).length > 0 ? [logId, hashes, options] : [logId, hashes]
}

export type CompactBlobMediaType = 'wasm' | 'octet-stream' | 'pack'
export type CompactBlobEncoding = 'gzip'

/**
 * Encode compact `GET /getBlob` query string (`[l=<logId>&]h=<b64uRootHash>[&t=wasm|pack][&e=gzip]`).
 * Streams a public CAS leaf, `chronolog-blob/v1` DAG, `MerklePageFile` image, or `CLPK` v1 CAS
 * subgraph pack as one immutable HTTP response.
 */
export function encodeCompactBlobQuery(
  logId: string | null,
  rootHash: string,
  options?: { readonly mediaType?: CompactBlobMediaType; readonly encoding?: CompactBlobEncoding },
): string {
  const params = new URLSearchParams()
  if (logId !== null) params.set('l', logId)
  params.set('h', HEX32_RE.test(rootHash) ? hexToB64u(rootHash) : rootHash)
  if (options?.mediaType === 'wasm' || options?.mediaType === 'pack') params.set('t', options.mediaType)
  if (options?.encoding === 'gzip') params.set('e', 'gzip')
  return params.toString()
}

/** Decode compact `GET /getBlob` query string into `{ logId, hash, mediaType, encoding }`. */
export function decodeCompactBlobQuery(
  url: URL,
): {
  readonly logId: string | null
  readonly hash: string
  readonly mediaType: CompactBlobMediaType
  readonly encoding?: CompactBlobEncoding
} | null {
  for (const key of url.searchParams.keys()) {
    if (key !== 'l' && key !== 'h' && key !== 't' && key !== 'e' && key !== 'protocol') return null
  }
  const logId = url.searchParams.get('l')
  if (logId !== null && (logId.length === 0 || logId.length > 256)) return null
  const rawH = url.searchParams.get('h')
  if (rawH === null || rawH.length === 0) return null
  const hash = b64uToHex(rawH) ?? (HEX32_RE.test(rawH) ? rawH : null)
  if (hash === null) return null
  const rawT = url.searchParams.get('t')
  if (rawT !== null && rawT !== 'wasm' && rawT !== 'octet-stream' && rawT !== 'pack') return null
  const rawE = url.searchParams.get('e')
  if (rawE !== null && rawE !== 'gzip') return null
  const mediaType: CompactBlobMediaType = rawT === 'wasm' ? 'wasm' : rawT === 'pack' ? 'pack' : 'octet-stream'
  return rawE === 'gzip' ? { logId, hash, mediaType, encoding: 'gzip' } : { logId, hash, mediaType }
}

/** What every body of a call and its answer is: `encodeLogValue`, so entries and content cross as the bytes they are. */
export const LOG_WIRE_TYPE = 'application/x-chronolog'
