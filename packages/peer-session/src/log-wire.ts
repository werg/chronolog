/**
 * The log service's wire codec: JSON with tagged bytes (`$b`, base64), maps (`$m`), sets (`$s`),
 * bigints (`$n`) and undefined (`$u`). Requests, answers and the service's stored records use it.
 */

const TAGS = new Set(['$b', '$m', '$s', '$n', '$u', '$o'])

function bytesToBase64(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    out += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(out)
}

function base64ToBytes(text: string): Uint8Array {
  const raw = atob(text)
  const out = new Uint8Array(raw.length)
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i)
  return out
}

const MAX_WIRE_DEPTH = 64
const MAX_WIRE_BIGINT_CHARS = 256

function toWire(value: unknown, depth = 0): unknown {
  if (depth > MAX_WIRE_DEPTH) throw new Error('LOG_WIRE_TOO_DEEP')
  if (value === undefined) return { $u: 1 }
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('LOG_WIRE_UNENCODABLE: non-finite number')
    return value
  }
  if (typeof value === 'bigint') return { $n: value.toString() }
  if (value instanceof Uint8Array) return { $b: bytesToBase64(value) }
  if (Array.isArray(value)) return value.map(item => toWire(item, depth + 1))
  if (value instanceof Map) return { $m: [...value.entries()].map(([k, v]) => [toWire(k, depth + 1), toWire(v, depth + 1)]) }
  if (value instanceof Set) return { $s: [...value].map(item => toWire(item, depth + 1)) }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    let count = 0
    let onlyKey = ''
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) {
        Object.defineProperty(out, k, { value: toWire(v, depth + 1), enumerable: true, writable: true, configurable: true })
        count += 1
        onlyKey = k
      }
    }
    if (count === 1 && TAGS.has(onlyKey)) return { $o: out }
    return out
  }
  throw new Error(`LOG_WIRE_UNENCODABLE: ${typeof value}`)
}

function fromWire(value: unknown, depth = 0): unknown {
  if (depth > MAX_WIRE_DEPTH) throw new Error('LOG_WIRE_TOO_DEEP')
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(item => fromWire(item, depth + 1))
  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj)
  if (keys.length === 1 && TAGS.has(keys[0]!)) {
    const tag = keys[0]!
    const v = obj[tag]
    if (tag === '$u') return undefined
    if (tag === '$n' && typeof v === 'string') {
      if (v.length === 0 || v.length > MAX_WIRE_BIGINT_CHARS || !/^-?\d+$/u.test(v)) {
        throw new Error('LOG_WIRE_MALFORMED: invalid bigint')
      }
      return BigInt(v)
    }
    if (tag === '$b' && typeof v === 'string') return base64ToBytes(v)
    if (tag === '$s' && Array.isArray(v)) return new Set(v.map(item => fromWire(item, depth + 1)))
    if (tag === '$m' && Array.isArray(v)) {
      return new Map(v.map(pair => {
        if (!Array.isArray(pair) || pair.length !== 2) throw new Error('LOG_WIRE_MALFORMED: map entry')
        return [fromWire(pair[0], depth + 1), fromWire(pair[1], depth + 1)] as const
      }))
    }
    if (tag === '$o' && v !== null && typeof v === 'object' && !Array.isArray(v)) {
      const inner = v as Record<string, unknown>
      const out: Record<string, unknown> = {}
      for (const k of Object.keys(inner)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue
        Object.defineProperty(out, k, { value: fromWire(inner[k], depth + 1), enumerable: true, writable: true, configurable: true })
      }
      return out
    }
    throw new Error(`LOG_WIRE_MALFORMED: tag ${tag}`)
  }
  const out: Record<string, unknown> = {}
  for (const k of keys) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue
    Object.defineProperty(out, k, { value: fromWire(obj[k], depth + 1), enumerable: true, writable: true, configurable: true })
  }
  return out
}

/** Encode a value (bytes, maps, sets, bigints and undefined included) as wire JSON. */
export function encodeLogWire(value: unknown): string {
  return JSON.stringify(toWire(value))
}

/** Decode wire JSON written by `encodeLogWire`. */
export function decodeLogWire(text: string): unknown {
  return fromWire(JSON.parse(text))
}
