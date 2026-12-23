import {
  CanonicalError,
  DEFAULT_DECODE_LIMITS,
  decodeCanonicalCbor,
  encodeCanonicalCbor,
  type CborMapKey,
  type CborValue,
  type DecodeLimits,
} from '@chronolog/canonical'

function toCborValue(value: unknown): CborValue {
  if (value === null || value === undefined) return null
  if (typeof value === 'boolean' || typeof value === 'string' || typeof value === 'bigint') return value
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('CBOR_NON_FINITE_NUMBER')
    if (Number.isSafeInteger(value)) return BigInt(value)
    // Encode finite non-integers deterministically as tagged string map
    const m = new Map<CborMapKey, CborValue>()
    m.set(F64_KEY, Object.is(value, -0) ? '0' : String(value))
    return m
  }
  if (value instanceof Uint8Array) return value
  if (Array.isArray(value)) return value.map(toCborValue)
  if (value instanceof Map) {
    const m = new Map<CborMapKey, CborValue>()
    for (const [k, v] of value.entries()) {
      m.set(typeof k === 'number' ? BigInt(k) : (k as CborMapKey), toCborValue(v))
    }
    return reserveF64(m)
  }
  if (typeof value === 'object') {
    const m = new Map<CborMapKey, CborValue>()
    const rec = value as Record<string, unknown>
    for (const k in rec) {
      if (Object.prototype.hasOwnProperty.call(rec, k)) {
        const v = rec[k]
        if (v !== undefined) m.set(k, toCborValue(v))
      }
    }
    return reserveF64(m)
  }
  throw new Error(`CBOR_UNSUPPORTED_TYPE:${typeof value}`)
}

/**
 * A one-entry map keyed `$f64` is how a finite non-integer number is written,
 * so application data may not use that exact shape: refuse it when authoring
 * instead of letting it decode as a number on every receiver.
 */
function reserveF64(m: Map<CborMapKey, CborValue>): Map<CborMapKey, CborValue> {
  if (m.size === 1 && m.has(F64_KEY)) throw new Error('CBOR_RESERVED_F64_KEY')
  return m
}

export const F64_KEY = '$f64'

/**
 * Whether `encodeKernelCbor` refused plain data for its content: text with no UTF-8 form (half of a
 * surrogate pair, a leading U+FEFF), or an object whose only key is `$f64`. Not for its shape: too
 * deep, a type that is no data, a number that is not finite.
 */
export function hasNoEncoding(error: unknown): boolean {
  return (error instanceof CanonicalError && error.code === 'INVALID_UTF8') || (error instanceof Error && error.message === 'CBOR_RESERVED_F64_KEY')
}

function fromCborValue(value: CborValue): unknown {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value
  if (typeof value === 'bigint') {
    const n = Number(value)
    return Number.isSafeInteger(n) ? n : value
  }
  if (value instanceof Uint8Array) return value
  if (Array.isArray(value)) return value.map(fromCborValue)
  if (value instanceof Map) {
    if (value.size === 1 && value.has(F64_KEY)) {
      const raw: unknown = value.get(F64_KEY)
      if (typeof raw !== 'string' || raw.length === 0 || raw.length > 64) {
        throw new Error('CBOR_INVALID_F64')
      }
      const parsed = Number(raw)
      if (!Number.isFinite(parsed)) throw new Error('CBOR_NON_FINITE_F64')
      return parsed
    }
    // A null-prototype object written with defineProperty cannot be polluted,
    // so every key round-trips (dropping keys would make a re-encoded fact's
    // signature fail on every receiver).
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>
    for (const [k, v] of value.entries()) {
      const key = String(k)
      Object.defineProperty(obj, key, { value: fromCborValue(v as CborValue), enumerable: true, writable: true, configurable: true })
    }
    return obj
  }
  return value
}

export function encodeKernelCbor(value: unknown): Uint8Array {
  return encodeCanonicalCbor(toCborValue(value))
}

export function decodeKernelCbor(bytes: Uint8Array, limits?: Partial<DecodeLimits>): unknown {
  return fromCborValue(decodeCanonicalCbor(bytes, limits === undefined ? DEFAULT_DECODE_LIMITS : { ...DEFAULT_DECODE_LIMITS, ...limits }))
}
