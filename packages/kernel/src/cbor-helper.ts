import {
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
    m.set(F64_KEY, String(value))
    return m
  }
  if (value instanceof Uint8Array) return value
  if (Array.isArray(value)) return value.map(toCborValue)
  if (value instanceof Map) {
    const m = new Map<CborMapKey, CborValue>()
    for (const [k, v] of value.entries()) {
      m.set(typeof k === 'number' ? BigInt(k) : (k as CborMapKey), toCborValue(v))
    }
    return dataMap(m)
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
    return dataMap(m)
  }
  throw new Error(`CBOR_UNSUPPORTED_TYPE:${typeof value}`)
}

/**
 * A number that is no whole one is written `{ $f64: text }`. Data whose only key is `$f64` is written
 * with its value in a list, `{ $f64: [value] }`, so no two values have the same bytes.
 */
export const F64_KEY = '$f64'

function dataMap(m: Map<CborMapKey, CborValue>): Map<CborMapKey, CborValue> {
  if (m.size === 1 && m.has(F64_KEY)) m.set(F64_KEY, [m.get(F64_KEY)!])
  return m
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
    const only = value.size === 1 && value.has(F64_KEY) ? value.get(F64_KEY) as CborValue : undefined
    if (Array.isArray(only) && only.length !== 1) throw new Error('CBOR_INVALID_F64')
    if (only !== undefined && !Array.isArray(only)) {
      const raw: unknown = only
      if (typeof raw !== 'string' || raw.length === 0 || raw.length > 64) {
        throw new Error('CBOR_INVALID_F64')
      }
      const parsed = Number(raw)
      if (!Number.isFinite(parsed)) throw new Error('CBOR_NON_FINITE_F64')
      // One way to write each number
      if (Number.isSafeInteger(parsed) || String(parsed) !== raw) throw new Error('CBOR_INVALID_F64')
      return parsed
    }
    // A null-prototype object written with defineProperty cannot be polluted,
    // so every key round-trips (dropping keys would make a re-encoded fact's
    // signature fail on every receiver).
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>
    for (const [k, v] of value.entries()) {
      const key = String(k)
      Object.defineProperty(obj, key, { value: fromCborValue((Array.isArray(only) ? only[0] : v) as CborValue), enumerable: true, writable: true, configurable: true })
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
