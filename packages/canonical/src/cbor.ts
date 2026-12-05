import { JSON_VALUE_LIMITS } from './json-limits.js'
import { bytesToHex, compareBytes, concatBytes, decodeUtf8, equalBytes, hexToBytes, utf8 } from './bytes.js'
import { CanonicalError, canonicalInvariant } from './errors.js'
import { perfCount } from './perf.js'

export type CborMapKey = bigint | string | Uint8Array
export type CborValue = null | boolean | bigint | string | Uint8Array | readonly CborValue[] | ReadonlyMap<CborMapKey, CborValue>

export interface DecodeLimits {
  readonly maxBytes: number
  readonly maxDepth: number
  readonly maxArrayItems: number
  readonly maxMapItems: number
  readonly maxTextBytes: number
  readonly maxBlobBytes: number
  readonly maxBignumBytes?: number
}

export const DEFAULT_DECODE_LIMITS: Readonly<DecodeLimits> = Object.freeze({
  maxBytes: JSON_VALUE_LIMITS.maxBytes,
  maxDepth: 64,
  maxArrayItems: JSON_VALUE_LIMITS.maxNodes,
  maxMapItems: 100_000,
  maxTextBytes: 4 * 1024 * 1024,
  maxBlobBytes: JSON_VALUE_LIMITS.maxBytes,
  maxBignumBytes: 1024,
})

const DEFAULT_MAX_BIGNUM_BYTES = 1024
const MAX_ENCODE_DEPTH = 256
const MAX_UINT64 = (1n << 64n) - 1n
const POSITIVE_BIGNUM_TAG = 2n
const NEGATIVE_BIGNUM_TAG = 3n

function concatByteList(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (let i = 0; i < parts.length; i++) total += parts[i]!.length
  const out = new Uint8Array(total)
  let offset = 0
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!
    out.set(part, offset)
    offset += part.length
  }
  return out
}

/** `encodeHead(major, BigInt(n))` for a non-negative safe integer length or count. */
function encodeLengthHead(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n)
  if (n <= 0xff) return Uint8Array.of((major << 5) | 24, n)
  if (n <= 0xffff) return Uint8Array.of((major << 5) | 25, n >>> 8, n & 0xff)
  return encodeHead(major, BigInt(n))
}

/** One CBOR head + payload item (a text or byte string) without intermediate parts. */
function encodeStringItem(major: number, bytes: Uint8Array): Uint8Array {
  const n = bytes.length
  if (n > 0xffff) return concatBytes(encodeHead(major, BigInt(n)), bytes)
  const head = n < 24 ? 1 : n <= 0xff ? 2 : 3
  const out = new Uint8Array(head + n)
  if (head === 1) out[0] = (major << 5) | n
  else if (head === 2) { out[0] = (major << 5) | 24; out[1] = n }
  else { out[0] = (major << 5) | 25; out[1] = n >>> 8; out[2] = n & 0xff }
  out.set(bytes, head)
  return out
}

function encodeHead(major: number, value: bigint): Uint8Array {
  canonicalInvariant(value >= 0n && value <= MAX_UINT64, 'INTEGER_OUT_OF_RANGE', 'CBOR integer is outside uint64 range')
  if (value < 24n) return Uint8Array.of((major << 5) | Number(value))
  if (value <= 0xffn) return Uint8Array.of((major << 5) | 24, Number(value))
  if (value <= 0xffffn) return Uint8Array.of((major << 5) | 25, Number(value >> 8n), Number(value & 0xffn))
  if (value <= 0xffff_ffffn) {
    const bytes = new Uint8Array(5); bytes[0] = (major << 5) | 26
    new DataView(bytes.buffer).setUint32(1, Number(value), false); return bytes
  }
  const bytes = new Uint8Array(9); bytes[0] = (major << 5) | 27
  new DataView(bytes.buffer).setBigUint64(1, value, false); return bytes
}

function magnitudeBytes(value: bigint): Uint8Array {
  canonicalInvariant(value > MAX_UINT64, 'INTEGER_OUT_OF_RANGE', 'CBOR bignum must exceed uint64 range')
  const hex = value.toString(16)
  return hexToBytes(hex.length % 2 === 1 ? `0${hex}` : hex)
}

function encodeBigint(value: bigint): Uint8Array {
  const negative = value < 0n
  const magnitude = negative ? -1n - value : value
  if (magnitude <= MAX_UINT64) return encodeHead(negative ? 1 : 0, magnitude)
  const bytes = magnitudeBytes(magnitude)
  return concatBytes(
    encodeHead(6, negative ? NEGATIVE_BIGNUM_TAG : POSITIVE_BIGNUM_TAG),
    encodeHead(2, BigInt(bytes.length)),
    bytes,
  )
}

function isMap(value: CborValue): value is ReadonlyMap<CborMapKey, CborValue> { return value instanceof Map }

export function encodeCanonicalCbor(value: CborValue): Uint8Array {
  perfCount('cbor.encode')
  return encodeValue(value, 0)
}

function encodeValue(value: CborValue, depth: number): Uint8Array {
  canonicalInvariant(depth <= MAX_ENCODE_DEPTH, 'CBOR_LIMIT_EXCEEDED', 'CBOR encoding nesting exceeds limit')
  if (value === null) return Uint8Array.of(0xf6)
  if (value === false) return Uint8Array.of(0xf4)
  if (value === true) return Uint8Array.of(0xf5)
  if (typeof value === 'bigint') return encodeBigint(value)
  if (typeof value === 'string') return encodeStringItem(3, utf8(value))
  if (value instanceof Uint8Array) return encodeStringItem(2, value)
  if (Array.isArray(value)) {
    const arr = value as readonly CborValue[]
    const parts: Uint8Array[] = [encodeLengthHead(4, arr.length)]
    for (let i = 0; i < arr.length; i++) parts.push(encodeValue(arr[i]!, depth + 1))
    return concatByteList(parts)
  }
  if (isMap(value)) {
    const entries = [...value].map(([key, item]) => ({ key: encodeValue(key, depth + 1), value: encodeValue(item, depth + 1) }))
      .sort((a, b) => a.key.length === b.key.length ? compareBytes(a.key, b.key) : a.key.length - b.key.length)
    for (let index = 1; index < entries.length; index += 1) canonicalInvariant(!equalBytes(entries[index - 1]!.key, entries[index]!.key), 'CBOR_NON_CANONICAL', 'Duplicate canonical CBOR map key')
    const parts: Uint8Array[] = [encodeLengthHead(5, entries.length)]
    for (let i = 0; i < entries.length; i++) {
      parts.push(entries[i]!.key, entries[i]!.value)
    }
    return concatByteList(parts)
  }
  throw new CanonicalError('SCHEMA_INVALID', 'Value is not supported by the deterministic CBOR profile')
}

class Decoder {
  private offset = 0
  constructor(private readonly input: Uint8Array, private readonly limits: DecodeLimits) {
    canonicalInvariant(input.length <= limits.maxBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR input exceeds byte limit')
  }
  decode(): CborValue {
    const value = this.value(0)
    canonicalInvariant(this.offset === this.input.length, 'CBOR_INVALID', 'Trailing bytes after CBOR value')
    return value
  }
  private byte(): number { canonicalInvariant(this.offset < this.input.length, 'CBOR_INVALID', 'Unexpected end of CBOR input'); return this.input[this.offset++]! }
  private bytes(size: number): Uint8Array {
    canonicalInvariant(Number.isSafeInteger(size) && size >= 0 && this.offset + size <= this.input.length, 'CBOR_INVALID', 'Invalid or truncated CBOR byte range')
    const value = this.input.slice(this.offset, this.offset + size); this.offset += size; return value
  }
  private argument(additional: number): bigint {
    if (additional < 24) return BigInt(additional)
    const read = (size: number): bigint => { const bytes = this.bytes(size); const view = new DataView(bytes.buffer, bytes.byteOffset, size); return size === 1 ? BigInt(bytes[0]!) : size === 2 ? BigInt(view.getUint16(0, false)) : size === 4 ? BigInt(view.getUint32(0, false)) : view.getBigUint64(0, false) }
    if (additional === 24) { const v = read(1); canonicalInvariant(v >= 24n, 'CBOR_NON_CANONICAL', 'Non-shortest CBOR integer'); return v }
    if (additional === 25) { const v = read(2); canonicalInvariant(v > 0xffn, 'CBOR_NON_CANONICAL', 'Non-shortest CBOR integer'); return v }
    if (additional === 26) { const v = read(4); canonicalInvariant(v > 0xffffn, 'CBOR_NON_CANONICAL', 'Non-shortest CBOR integer'); return v }
    if (additional === 27) { const v = read(8); canonicalInvariant(v > 0xffff_ffffn, 'CBOR_NON_CANONICAL', 'Non-shortest CBOR integer'); return v }
    if (additional === 31) throw new CanonicalError('CBOR_NON_CANONICAL', 'Indefinite-length CBOR is prohibited')
    throw new CanonicalError('CBOR_INVALID', 'Reserved CBOR additional information')
  }
  private bignum(tag: bigint, depth: number): bigint {
    canonicalInvariant(tag === POSITIVE_BIGNUM_TAG || tag === NEGATIVE_BIGNUM_TAG, 'CBOR_INVALID', 'Unsupported CBOR tag')
    canonicalInvariant(depth < this.limits.maxDepth, 'CBOR_LIMIT_EXCEEDED', 'CBOR nesting exceeds limit')
    const initial = this.byte(), major = initial >> 5, additional = initial & 31
    canonicalInvariant(major === 2, 'CBOR_INVALID', 'CBOR bignum payload must be a byte string')
    const argument = this.argument(additional)
    canonicalInvariant(argument <= BigInt(Number.MAX_SAFE_INTEGER), 'CBOR_LIMIT_EXCEEDED', 'CBOR bignum is too large')
    const size = Number(argument)
    const maxBignumBytes = Math.min(this.limits.maxBlobBytes, this.limits.maxBignumBytes ?? DEFAULT_MAX_BIGNUM_BYTES)
    canonicalInvariant(size <= maxBignumBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR bignum exceeds byte limit')
    const bytes = this.bytes(size)
    canonicalInvariant(bytes.length > 8 && bytes[0] !== 0, 'CBOR_NON_CANONICAL', 'CBOR bignum is not minimally encoded')
    const magnitude = BigInt(`0x${bytesToHex(bytes)}`)
    canonicalInvariant(magnitude > MAX_UINT64, 'CBOR_NON_CANONICAL', 'CBOR bignum must use the ordinary integer representation')
    return tag === POSITIVE_BIGNUM_TAG ? magnitude : -1n - magnitude
  }
  private value(depth: number): CborValue {
    canonicalInvariant(depth <= this.limits.maxDepth, 'CBOR_LIMIT_EXCEEDED', 'CBOR nesting exceeds limit')
    const initial = this.byte(), major = initial >> 5, additional = initial & 31
    if (major === 7) {
      if (additional === 20) return false; if (additional === 21) return true; if (additional === 22) return null
      throw new CanonicalError('CBOR_INVALID', 'Floating point and unsupported simple CBOR values are prohibited')
    }
    const argument = this.argument(additional)
    if (major === 6) return this.bignum(argument, depth + 1)
    if (major === 0) return argument
    if (major === 1) return -1n - argument
    canonicalInvariant(argument <= BigInt(Number.MAX_SAFE_INTEGER), 'CBOR_LIMIT_EXCEEDED', 'CBOR collection is too large')
    const size = Number(argument)
    if (major === 2) { canonicalInvariant(size <= this.limits.maxBlobBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR blob exceeds limit'); return this.bytes(size) }
    if (major === 3) { canonicalInvariant(size <= this.limits.maxTextBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR text exceeds limit'); return decodeUtf8(this.bytes(size)) }
    if (major === 4) {
      canonicalInvariant(size <= this.limits.maxArrayItems, 'CBOR_LIMIT_EXCEEDED', 'CBOR array exceeds item limit')
      canonicalInvariant(size <= this.input.length - this.offset, 'CBOR_INVALID', 'Truncated CBOR array')
      const out: CborValue[] = []
      for (let index = 0; index < size; index += 1) out.push(this.value(depth + 1))
      return out
    }
    if (major === 5) {
      canonicalInvariant(size <= this.limits.maxMapItems, 'CBOR_LIMIT_EXCEEDED', 'CBOR map exceeds item limit')
      canonicalInvariant(size * 2 <= this.input.length - this.offset, 'CBOR_INVALID', 'Truncated CBOR map')
      const map = new Map<CborMapKey, CborValue>(); let previous: Uint8Array | undefined
      for (let index = 0; index < size; index += 1) {
        const start = this.offset, key = this.value(depth + 1)
        canonicalInvariant(typeof key === 'bigint' || typeof key === 'string' || key instanceof Uint8Array, 'CBOR_INVALID', 'Unsupported CBOR map key')
        const encoded = this.input.slice(start, this.offset)
        if (previous !== undefined) canonicalInvariant(previous.length === encoded.length ? compareBytes(previous, encoded) < 0 : previous.length < encoded.length, 'CBOR_NON_CANONICAL', 'CBOR map keys are duplicate or incorrectly ordered')
        previous = encoded; map.set(key, this.value(depth + 1))
      }
      return map
    }
    throw new CanonicalError('CBOR_INVALID', `Unsupported CBOR major type ${major}`)
  }
}

export function decodeCanonicalCbor(input: Uint8Array, limits: DecodeLimits): CborValue { perfCount('cbor.decode'); perfCount('cbor.decode.bytes', input.length); return new Decoder(input, limits).decode() }
export function assertCanonicalCbor(input: Uint8Array, limits: DecodeLimits): CborValue {
  const value = decodeCanonicalCbor(input, limits)
  canonicalInvariant(equalBytes(encodeCanonicalCbor(value), input), 'CBOR_NON_CANONICAL', 'CBOR bytes are not canonical')
  return value
}
