import {
  DEFAULT_DECODE_LIMITS,
  decodeCanonicalCbor,
  encodeCanonicalCbor,
  type CborMapKey,
  type CborValue,
} from '@chronolog/canonical'

function toCborValue(value: unknown): CborValue {
  if (value === null || value === undefined) return null
  if (typeof value === 'boolean' || typeof value === 'string' || typeof value === 'bigint') return value
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('CBOR_NON_FINITE_NUMBER')
    if (Number.isSafeInteger(value)) return BigInt(value)
    // Encode finite non-integers deterministically as tagged string map
    const m = new Map<CborMapKey, CborValue>()
    m.set('$f64', Object.is(value, -0) ? '0' : String(value))
    return m
  }
  if (value instanceof Uint8Array) return value
  if (Array.isArray(value)) return value.map(toCborValue)
  if (value instanceof Map) {
    const m = new Map<CborMapKey, CborValue>()
    for (const [k, v] of value.entries()) {
      m.set(typeof k === 'number' ? BigInt(k) : (k as CborMapKey), toCborValue(v))
    }
    return m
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
    return m
  }
  throw new Error(`CBOR_UNSUPPORTED_TYPE:${typeof value}`)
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
    if (value.size === 1 && value.has('$f64')) {
      const raw: unknown = value.get('$f64')
      if (typeof raw !== 'string' || raw.length === 0 || raw.length > 64) {
        throw new Error('CBOR_INVALID_F64')
      }
      const parsed = Number(raw)
      if (!Number.isFinite(parsed)) throw new Error('CBOR_NON_FINITE_F64')
      return parsed
    }
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>
    for (const [k, v] of value.entries()) {
      const key = String(k)
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue
      Object.defineProperty(obj, key, { value: fromCborValue(v as CborValue), enumerable: true, writable: true, configurable: true })
    }
    return obj
  }
  return value
}

export function encodeKernelCbor(value: unknown): Uint8Array {
  return encodeCanonicalCbor(toCborValue(value))
}

export function decodeKernelCbor(bytes: Uint8Array): unknown {
  return fromCborValue(decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}
