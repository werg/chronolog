import { encodeCanonicalCbor, JSON_MAX_VALUES, JSON_VALUE_LIMITS, utf8, type CborMapKey, type CborValue, setOwn } from '@chronolog/canonical'
import { ProtocolError, protocolInvariant } from './errors.js'

export type JsonValue = null | boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue }
export type EventPayload = JsonValue

/**
 * Maximum canonical JSON byte length for one emitted application event payload.
 * Command/query arguments use the larger JSON_VALUE_LIMITS domain. Events carrying multiple
 * ML-DSA-65 public keys (3,904 hex chars each) and ML-KEM-768 sealed boxes fit without clipping.
 */
export const MAX_EVENT_BYTES = 65_536

/** Bounded canonical JSON, shared by event bodies, attestations, and public application metadata. */
export function canonicalJson(
  payload: JsonValue,
  limits: { readonly maxBytes: number; readonly maxNodes: number; readonly maxDepth: number } = { maxBytes: 65_536, maxNodes: 8192, maxDepth: 32 },
): string {
  for (const bound of [limits.maxBytes, limits.maxNodes, limits.maxDepth]) {
    protocolInvariant(Number.isSafeInteger(bound) && bound > 0, 'SCHEMA_INVALID', 'Invalid JSON limits')
  }
  let nodes = 0
  const visit = (value: unknown, depth: number): string => {
    protocolInvariant(depth <= limits.maxDepth && ++nodes <= limits.maxNodes, 'SCHEMA_INVALID', 'JSON payload is too complex')
    if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value)
    if (typeof value === 'number') {
      protocolInvariant(Number.isFinite(value), 'SCHEMA_INVALID', 'Numbers must be finite')
      return JSON.stringify(Object.is(value, -0) ? 0 : value)
    }
    if (Array.isArray(value)) {
      protocolInvariant(Reflect.ownKeys(value).length === value.length + 1, 'SCHEMA_INVALID', 'Arrays cannot carry extra properties')
      const entries: string[] = []
      for (let i = 0; i < value.length; i++) {
        const desc = Object.getOwnPropertyDescriptor(value, i)
        protocolInvariant(desc !== undefined && 'value' in desc && desc.enumerable === true, 'SCHEMA_INVALID', 'Arrays require dense elements')
        entries.push(visit(desc.value, depth + 1))
      }
      return `[${entries.join(',')}]`
    }
    protocolInvariant(
      typeof value === 'object' && value !== null && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null),
      'SCHEMA_INVALID',
      'Payload must contain JSON values',
    )
    const keys = Object.keys(value).sort()
    protocolInvariant(Reflect.ownKeys(value).length === keys.length, 'SCHEMA_INVALID', 'Objects require enumerable string keys')
    return `{${keys.map(key => {
      const desc = Object.getOwnPropertyDescriptor(value, key)!
      protocolInvariant('value' in desc, 'SCHEMA_INVALID', 'Accessors are prohibited')
      return `${JSON.stringify(key)}:${visit(desc.value, depth + 1)}`
    }).join(',')}}`
  }
  const encoded = visit(payload, 0)
  protocolInvariant(utf8(encoded).length <= limits.maxBytes, 'SCHEMA_INVALID', 'JSON payload is too large')
  return encoded
}

export function canonicalEventPayload(payload: EventPayload): string {
  return canonicalJson(payload, { maxBytes: MAX_EVENT_BYTES, maxNodes: 4096, maxDepth: 32 })
}

/**
 * Most values (containers and primitives) one JSON value may hold: an op's update input, a reducer
 * output, a topic state. Sized to the byte limits it sits under (16 MiB ops, 16 MiB states), not
 * below them: 16,384 used to cap a JSON state map at a few thousand entries and a SQL batch at
 * ~3,000 rows, far before any byte limit.
 */
export { JSON_MAX_VALUES, JSON_VALUE_LIMITS } from '@chronolog/canonical'

export interface JsonTraversalLimits { readonly maxDepth?: number; readonly maxNodes?: number }

/** `value` as canonical data: object keys sorted, -0 as 0, and U+FFFD for each half of a character, in keys too (two that become the same are refused). */
export function normalizeJsonValue(value: unknown, limits: JsonTraversalLimits = {}): JsonValue {
  const maxDepth = limits.maxDepth ?? JSON_VALUE_LIMITS.maxDepth
  const maxNodes = limits.maxNodes ?? JSON_MAX_VALUES
  let nodes = 0
  const visit = (v: unknown, depth: number): JsonValue => {
    protocolInvariant(depth <= maxDepth && ++nodes <= maxNodes, 'SCHEMA_INVALID', 'Value exceeds depth/node limits')
    if (v === null || typeof v === 'boolean') return v
    if (typeof v === 'string') return v.toWellFormed()
    if (typeof v === 'number') {
      protocolInvariant(Number.isFinite(v), 'SCHEMA_INVALID', 'Non-finite number is prohibited')
      // Normalize -0 to 0 and require safe integer or finite IEEE float via string roundtrip
      return Object.is(v, -0) ? 0 : v
    }
    if (Array.isArray(v)) {
      protocolInvariant(Reflect.ownKeys(v).length === v.length + 1, 'SCHEMA_INVALID', 'Arrays cannot carry extra properties')
      const out: JsonValue[] = []
      for (let i = 0; i < v.length; i++) {
        const desc = Object.getOwnPropertyDescriptor(v, i)
        protocolInvariant(desc !== undefined && 'value' in desc && desc.enumerable === true, 'SCHEMA_INVALID', 'Sparse arrays are prohibited')
        out.push(visit(desc.value, depth + 1))
      }
      return out
    }
    protocolInvariant(
      typeof v === 'object' && v !== null && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null),
      'SCHEMA_INVALID',
      'Value must be plain JSON data',
    )
    const keys = Object.keys(v).sort()
    protocolInvariant(Reflect.ownKeys(v).length === keys.length, 'SCHEMA_INVALID', 'Objects require enumerable string keys only')
    // Mended keys sort anew
    if (keys.some(key => !key.isWellFormed())) {
      const items = keys.map(key => [key.toWellFormed(), visit((Object.getOwnPropertyDescriptor(v, key) as { value: unknown }).value, depth + 1)] as const).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      protocolInvariant(items.every(([key], i) => i === 0 || key !== items[i - 1]![0]), 'SCHEMA_INVALID', 'Two keys are the same text')
      const out: Record<string, JsonValue> = {}
      for (const [key, item] of items) setOwn(out, key, item)
      return out
    }
    const out: Record<string, JsonValue> = {}
    for (const key of keys) {
      const desc = Object.getOwnPropertyDescriptor(v, key)!
      protocolInvariant('value' in desc, 'SCHEMA_INVALID', 'Accessors are prohibited')
      setOwn(out, key, visit(desc.value, depth + 1))
    }
    return out
  }
  return visit(value, 0)
}

/**
 * Encode a normalized JsonValue into deterministic CBOR: integers as bigint, a finite non-integer
 * number as the one-entry map `{ $f: text }`, and an object whose only key is `$f` as
 * `{ $f: [value] }`, so no object encodes as a number (the map's value is a string for a number,
 * a one-item array for an object).
 */
export function jsonToCbor(value: JsonValue, limits: JsonTraversalLimits = {}): CborValue {
  const normalized = normalizeJsonValue(value, limits)
  const convert = (v: JsonValue): CborValue => {
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
    if (typeof v === 'number') {
      if (Number.isSafeInteger(v)) return BigInt(v)
      // Deterministic representation for non-integer finite numbers inside integer-only canonical CBOR profile
      return new Map<CborMapKey, CborValue>([['$f', JSON.stringify(v)]])
    }
    if (Array.isArray(v)) return v.map(convert)
    const keys = Object.keys(v).sort()
    const rec = v as Readonly<Record<string, JsonValue>>
    if (keys.length === 1 && keys[0] === '$f') return new Map<CborMapKey, CborValue>([['$f', [convert(rec.$f!)]]])
    return new Map<CborMapKey, CborValue>(keys.map(k => [k, convert(rec[k]!)] as const))
  }
  return convert(normalized)
}

export function cborToJson(value: CborValue, limits: JsonTraversalLimits = {}): JsonValue {
  const convert = (v: CborValue): JsonValue => {
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
    if (typeof v === 'bigint') {
      protocolInvariant(v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER), 'INTEGER_OUT_OF_RANGE', 'Integer outside safe JS range')
      return Number(v)
    }
    if (Array.isArray(v)) return v.map(convert)
    if (v instanceof Map) {
      if (v.size === 1 && v.has('$f')) {
        const raw = (v as ReadonlyMap<CborMapKey, CborValue>).get('$f')
        if (Array.isArray(raw)) {
          protocolInvariant(raw.length === 1, 'SCHEMA_INVALID', 'Invalid $f object encoding')
          const out: Record<string, JsonValue> = {}
          setOwn(out, '$f', convert(raw[0] as CborValue))
          return out
        }
        protocolInvariant(typeof raw === 'string', 'SCHEMA_INVALID', 'Invalid float encoding')
        const parsed = Number(raw)
        protocolInvariant(Number.isFinite(parsed) && !Number.isSafeInteger(parsed) && JSON.stringify(parsed) === raw, 'SCHEMA_INVALID', 'Invalid float encoding')
        return parsed
      }
      const out: Record<string, JsonValue> = {}
      for (const [k, item] of v as ReadonlyMap<CborMapKey, CborValue>) {
        protocolInvariant(typeof k === 'string', 'SCHEMA_INVALID', 'JSON map keys must be strings')
        setOwn(out, k, convert(item))
      }
      return out
    }
    throw new ProtocolError('SCHEMA_INVALID', 'Unsupported CBOR value in JSON bridge')
  }
  return normalizeJsonValue(convert(value), limits)
}

export function encodeCanonicalJsonCbor(value: JsonValue): Uint8Array {
  return encodeCanonicalCbor(jsonToCbor(value))
}
