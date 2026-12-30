import { JSON_VALUE_LIMITS } from './json-limits.js'
import { bytesToHex, compareBytes, decodeUtf8, equalBytes, hexToBytes, utf8 } from './bytes.js'
import { CanonicalError, canonicalInvariant } from './errors.js'
import { finePerfTimers, perfCount, perfTime } from './perf.js'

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

function magnitudeBytes(value: bigint): Uint8Array {
  canonicalInvariant(value > MAX_UINT64, 'INTEGER_OUT_OF_RANGE', 'CBOR bignum must exceed uint64 range')
  const hex = value.toString(16)
  return hexToBytes(hex.length % 2 === 1 ? `0${hex}` : hex)
}

function isMap(value: CborValue): value is ReadonlyMap<CborMapKey, CborValue> { return value instanceof Map }

/** The keys in canonical order if all are short texts of ASCII, else null: then the shorter one comes first, and of two as long the one that a comparison of texts puts first. */
function shortNames(map: ReadonlyMap<CborMapKey, CborValue>): readonly string[] | null {
  const names: string[] = []
  let sorted = true
  for (const key of map.keys()) {
    if (typeof key !== 'string' || key.length > 64) return null
    for (let i = 0; i < key.length; i++) if (key.charCodeAt(i) >= 0x80) return null
    const last = names.at(-1)
    if (last !== undefined && !isBefore(last, key)) sorted = false
    names.push(key)
  }
  return sorted ? names : names.sort((a, b) => isBefore(a, b) ? -1 : 1)
}
const isBefore = (a: string, b: string): boolean => a.length === b.length ? a < b : a.length < b.length

class CborWriter {
  #buf: Uint8Array
  #len = 0
  #view: DataView | null = null

  #skipped = 0
  readonly #measure: boolean

  get size(): number { return this.#len + this.#skipped }

  constructor(initialCapacity = 256, measure = false) {
    this.#measure = measure
    this.#buf = new Uint8Array(initialCapacity)
  }

  #grow(extra: number): void {
    const needed = this.#len + extra
    if (needed <= this.#buf.length) return
    let cap = this.#buf.length
    while (cap < needed) cap *= 2
    const next = new Uint8Array(cap)
    next.set(this.#buf.subarray(0, this.#len))
    this.#buf = next
    this.#view = null
  }

  #dataView(): DataView {
    if (this.#view === null) this.#view = new DataView(this.#buf.buffer, this.#buf.byteOffset, this.#buf.byteLength)
    return this.#view
  }

  writeByte(b: number): void {
    this.#grow(1)
    this.#buf[this.#len++] = b
  }

  writeBytes(bytes: Uint8Array): void {
    const n = bytes.length
    if (n === 0) return
    this.#grow(n)
    this.#buf.set(bytes, this.#len)
    this.#len += n
  }

  writeLengthHead(major: number, n: number): void {
    const prefix = major << 5
    if (n < 24) {
      this.#grow(1)
      this.#buf[this.#len++] = prefix | n
      return
    }
    if (n <= 0xff) {
      this.#grow(2)
      this.#buf[this.#len++] = prefix | 24
      this.#buf[this.#len++] = n
      return
    }
    if (n <= 0xffff) {
      this.#grow(3)
      this.#buf[this.#len++] = prefix | 25
      this.#buf[this.#len++] = n >>> 8
      this.#buf[this.#len++] = n & 0xff
      return
    }
    this.writeHeadBig(major, BigInt(n))
  }

  writeHeadBig(major: number, value: bigint): void {
    canonicalInvariant(value >= 0n && value <= MAX_UINT64, 'INTEGER_OUT_OF_RANGE', 'CBOR integer is outside uint64 range')
    const prefix = major << 5
    if (value < 24n) {
      this.#grow(1)
      this.#buf[this.#len++] = prefix | Number(value)
      return
    }
    if (value <= 0xffn) {
      this.#grow(2)
      this.#buf[this.#len++] = prefix | 24
      this.#buf[this.#len++] = Number(value)
      return
    }
    if (value <= 0xffffn) {
      const v = Number(value)
      this.#grow(3)
      this.#buf[this.#len++] = prefix | 25
      this.#buf[this.#len++] = v >>> 8
      this.#buf[this.#len++] = v & 0xff
      return
    }
    if (value <= 0xffff_ffffn) {
      this.#grow(5)
      this.#buf[this.#len] = prefix | 26
      this.#dataView().setUint32(this.#len + 1, Number(value), false)
      this.#len += 5
      return
    }
    this.#grow(9)
    this.#buf[this.#len] = prefix | 27
    this.#dataView().setBigUint64(this.#len + 1, value, false)
    this.#len += 9
  }

  writeBigint(value: bigint): void {
    const negative = value < 0n
    const magnitude = negative ? -1n - value : value
    if (magnitude <= MAX_UINT64) {
      this.writeHeadBig(negative ? 1 : 0, magnitude)
      return
    }
    const bytes = magnitudeBytes(magnitude)
    this.writeHeadBig(6, negative ? NEGATIVE_BIGNUM_TAG : POSITIVE_BIGNUM_TAG)
    this.writeLengthHead(2, bytes.length)
    this.writeBytes(bytes)
  }

  writeValue(value: CborValue, depth: number): void {
    canonicalInvariant(depth <= MAX_ENCODE_DEPTH, 'CBOR_LIMIT_EXCEEDED', 'CBOR encoding nesting exceeds limit')
    if (value === null) { this.writeByte(0xf6); return }
    if (value === false) { this.writeByte(0xf4); return }
    if (value === true) { this.writeByte(0xf5); return }
    if (typeof value === 'bigint') { this.writeBigint(value); return }
    if (typeof value === 'string') {
      // Fast ASCII path directly into writer buffer for short strings (avoids temporary Uint8Array).
      const len = value.length
      if (len <= 256) {
        let ascii = true
        for (let i = 0; i < len; i++) {
          if (value.charCodeAt(i) >= 0x80) { ascii = false; break }
        }
        if (ascii) {
          this.writeLengthHead(3, len)
          this.#grow(len)
          for (let i = 0; i < len; i++) this.#buf[this.#len++] = value.charCodeAt(i)
          return
        }
      }
      const bytes = utf8(value)
      this.writeLengthHead(3, bytes.length)
      this.writeBytes(bytes)
      return
    }
    if (value instanceof Uint8Array) {
      this.writeLengthHead(2, value.length)
      if (this.#measure) this.#skipped += value.length
      else this.writeBytes(value)
      return
    }
    if (Array.isArray(value)) {
      const arr = value as readonly CborValue[]
      this.writeLengthHead(4, arr.length)
      for (let i = 0; i < arr.length; i++) this.writeValue(arr[i]!, depth + 1)
      return
    }
    if (isMap(value)) {
      const size = value.size
      this.writeLengthHead(5, size)
      if (size === 0) return
      if (size === 1) {
        for (const [k, v] of value) {
          this.writeValue(k, depth + 1)
          this.writeValue(v, depth + 1)
        }
        return
      }
      const names = shortNames(value)
      if (names !== null) {
        for (const name of names) {
          this.writeValue(name, depth + 1)
          this.writeValue(value.get(name)!, depth + 1)
        }
        return
      }
      const entries: { readonly key: Uint8Array; readonly value: CborValue }[] = []
      for (const [key, item] of value) {
        const kw = new CborWriter(64)
        kw.writeValue(key, depth + 1)
        entries.push({ key: kw.finish(), value: item })
      }
      entries.sort((a, b) => a.key.length === b.key.length ? compareBytes(a.key, b.key) : a.key.length - b.key.length)
      for (let index = 1; index < entries.length; index += 1) {
        canonicalInvariant(!equalBytes(entries[index - 1]!.key, entries[index]!.key), 'CBOR_NON_CANONICAL', 'Duplicate canonical CBOR map key')
      }
      for (let i = 0; i < entries.length; i++) {
        this.writeBytes(entries[i]!.key)
        this.writeValue(entries[i]!.value, depth + 1)
      }
      return
    }
    throw new CanonicalError('SCHEMA_INVALID', 'Value is not supported by the deterministic CBOR profile')
  }

  finish(): Uint8Array {
    return this.#buf.slice(0, this.#len)
  }
}

function encodeCbor(value: CborValue): Uint8Array {
  const writer = new CborWriter(256)
  writer.writeValue(value, 0)
  return writer.finish()
}

export function encodeCanonicalCbor(value: CborValue): Uint8Array {
  if (finePerfTimers()) return perfTime('cbor.encode', () => encodeCbor(value))
  perfCount('cbor.encode')
  return encodeCbor(value)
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
  private view(size: number): Uint8Array {
    canonicalInvariant(Number.isSafeInteger(size) && size >= 0 && this.offset + size <= this.input.length, 'CBOR_INVALID', 'Invalid or truncated CBOR byte range')
    const value = this.input.subarray(this.offset, this.offset + size); this.offset += size; return value
  }
  private bytes(size: number): Uint8Array {
    canonicalInvariant(Number.isSafeInteger(size) && size >= 0 && this.offset + size <= this.input.length, 'CBOR_INVALID', 'Invalid or truncated CBOR byte range')
    const value = this.input.slice(this.offset, this.offset + size); this.offset += size; return value
  }
  /** The number in a head. One of 64 bits is a `bigint`. */
  private argument(additional: number): number | bigint {
    if (additional < 24) return additional
    if (additional > 27) {
      if (additional === 31) throw new CanonicalError('CBOR_NON_CANONICAL', 'Indefinite-length CBOR is prohibited')
      throw new CanonicalError('CBOR_INVALID', 'Reserved CBOR additional information')
    }
    const size = 1 << (additional - 24), at = this.offset, { input } = this
    canonicalInvariant(at + size <= input.length, 'CBOR_INVALID', 'Invalid or truncated CBOR byte range')
    this.offset += size
    let n = 0
    for (let i = 0; i < Math.min(size, 4); i++) n = n * 256 + input[at + i]!
    if (size < 8) {
      canonicalInvariant(size === 1 ? n >= 24 : n >= 2 ** (4 * size), 'CBOR_NON_CANONICAL', 'Non-shortest CBOR integer')
      return n
    }
    canonicalInvariant(n > 0, 'CBOR_NON_CANONICAL', 'Non-shortest CBOR integer')
    let low = 0
    for (let i = 4; i < 8; i++) low = low * 256 + input[at + i]!
    return BigInt(n) << 32n | BigInt(low)
  }
  private bignum(tag: bigint, depth: number): bigint {
    canonicalInvariant(tag === POSITIVE_BIGNUM_TAG || tag === NEGATIVE_BIGNUM_TAG, 'CBOR_INVALID', 'Unsupported CBOR tag')
    canonicalInvariant(depth < this.limits.maxDepth, 'CBOR_LIMIT_EXCEEDED', 'CBOR nesting exceeds limit')
    const initial = this.byte(), major = initial >> 5, additional = initial & 31
    canonicalInvariant(major === 2, 'CBOR_INVALID', 'CBOR bignum payload must be a byte string')
    const argument = this.argument(additional)
    canonicalInvariant(argument <= Number.MAX_SAFE_INTEGER, 'CBOR_LIMIT_EXCEEDED', 'CBOR bignum is too large')
    const size = Number(argument)
    const maxBignumBytes = Math.min(this.limits.maxBlobBytes, this.limits.maxBignumBytes ?? DEFAULT_MAX_BIGNUM_BYTES)
    canonicalInvariant(size <= maxBignumBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR bignum exceeds byte limit')
    const bytes = this.view(size)
    canonicalInvariant(bytes.length > 8 && bytes[0] !== 0, 'CBOR_NON_CANONICAL', 'CBOR bignum is not minimally encoded')
    const magnitude = BigInt(`0x${bytesToHex(bytes)}`)
    canonicalInvariant(magnitude > MAX_UINT64, 'CBOR_NON_CANONICAL', 'CBOR bignum must use the ordinary integer representation')
    return tag === POSITIVE_BIGNUM_TAG ? magnitude : -1n - magnitude
  }
  /** Whether of two pieces of the input that are as long the first comes before the other. */
  private isBefore(a: number, b: number, size: number): boolean {
    for (let i = 0; i < size; i++) if (this.input[a + i] !== this.input[b + i]) return this.input[a + i]! < this.input[b + i]!
    return false
  }
  private value(depth: number): CborValue {
    canonicalInvariant(depth <= this.limits.maxDepth, 'CBOR_LIMIT_EXCEEDED', 'CBOR nesting exceeds limit')
    const initial = this.byte(), major = initial >> 5, additional = initial & 31
    if (major === 7) {
      if (additional === 20) return false; if (additional === 21) return true; if (additional === 22) return null
      throw new CanonicalError('CBOR_INVALID', 'Floating point and unsupported simple CBOR values are prohibited')
    }
    const argument = this.argument(additional)
    if (major === 6) return this.bignum(BigInt(argument), depth + 1)
    if (major === 0) return BigInt(argument)
    if (major === 1) return -1n - BigInt(argument)
    canonicalInvariant(argument <= Number.MAX_SAFE_INTEGER, 'CBOR_LIMIT_EXCEEDED', 'CBOR collection is too large')
    const size = Number(argument)
    if (major === 2) { canonicalInvariant(size <= this.limits.maxBlobBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR blob exceeds limit'); return this.bytes(size) }
    if (major === 3) { canonicalInvariant(size <= this.limits.maxTextBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR text exceeds limit'); return decodeUtf8(this.view(size)) }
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
      const map = new Map<CborMapKey, CborValue>(); let last = -1, lastSize = 0
      for (let index = 0; index < size; index += 1) {
        const start = this.offset, key = this.value(depth + 1)
        canonicalInvariant(typeof key === 'bigint' || typeof key === 'string' || key instanceof Uint8Array, 'CBOR_INVALID', 'Unsupported CBOR map key')
        const keySize = this.offset - start
        if (last >= 0) canonicalInvariant(lastSize === keySize ? this.isBefore(last, start, keySize) : lastSize < keySize, 'CBOR_NON_CANONICAL', 'CBOR map keys are duplicate or incorrectly ordered')
        last = start; lastSize = keySize; map.set(key, this.value(depth + 1))
      }
      return map
    }
    throw new CanonicalError('CBOR_INVALID', `Unsupported CBOR major type ${major}`)
  }
}

export function decodeCanonicalCbor(input: Uint8Array, limits: DecodeLimits): CborValue {
  perfCount('cbor.decode.bytes', input.length)
  if (finePerfTimers()) return perfTime('cbor.decode', () => new Decoder(input, limits).decode())
  perfCount('cbor.decode')
  return new Decoder(input, limits).decode()
}
/**
 * What `input` says, if it is the canonical encoding of that. The decoder refuses every other way of writing a value (a longer
 * head, an indefinite length, keys out of order or twice, a bignum that fits an integer, bytes that are no UTF-8, floats), so
 * what it takes is what the encoder writes, and nothing is written again to compare. Nothing deeper than the encoder goes is taken.
 */
export function assertCanonicalCbor(input: Uint8Array, limits: DecodeLimits): CborValue {
  return decodeCanonicalCbor(input, limits.maxDepth > MAX_ENCODE_DEPTH ? { ...limits, maxDepth: MAX_ENCODE_DEPTH } : limits)
}

/** Compute the exact canonical length without copying blob payloads. */
export function canonicalCborSize(value: CborValue): number {
  const writer = new CborWriter(256, true)
  writer.writeValue(value, 0)
  return writer.size
}
