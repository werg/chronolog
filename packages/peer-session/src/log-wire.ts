/**
 * The log service's wire codec: JSON with tagged bytes (`$b`, base64), maps (`$m`), sets (`$s`),
 * bigints (`$n`) and undefined (`$u`). Requests, answers and the service's stored records use it.
 *
 * Long byte strings that repeat in one message (an author's public key on every fact of a page) are
 * sent once: the first as `$B` (base64, numbered in the order met), the others as `$r` (that number).
 */

const TAGS = new Set(['$b', '$m', '$s', '$n', '$u', '$o', '$B', '$r'])
/** Byte strings at least this long are sent once per message (`$B` / `$r`). */
const SHARED_BYTES_MIN = 512
const SKIPPED_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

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

function toWire(value: unknown, ctx: { readonly shared: Map<string, number> }, depth = 0): unknown {
  if (depth > MAX_WIRE_DEPTH) throw new Error('LOG_WIRE_TOO_DEEP')
  if (value === undefined) return { $u: 1 }
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('LOG_WIRE_UNENCODABLE: non-finite number')
    return value
  }
  if (typeof value === 'bigint') return { $n: value.toString() }
  if (value instanceof Uint8Array) {
    const b64 = bytesToBase64(value)
    if (value.length < SHARED_BYTES_MIN) return { $b: b64 }
    const seen = ctx.shared.get(b64)
    if (seen !== undefined) return { $r: seen }
    ctx.shared.set(b64, ctx.shared.size)
    return { $B: b64 }
  }
  if (Array.isArray(value)) return value.map(item => toWire(item, ctx, depth + 1))
  if (value instanceof Map) return { $m: [...value.entries()].map(([k, v]) => [toWire(k, ctx, depth + 1), toWire(v, ctx, depth + 1)]) }
  if (value instanceof Set) return { $s: [...value].map(item => toWire(item, ctx, depth + 1)) }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    let count = 0
    let onlyKey = ''
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      // Keys the decoder skips are not sent (so `$B` numbering matches on both sides)
      if (v !== undefined && !SKIPPED_KEYS.has(k)) {
        Object.defineProperty(out, k, { value: toWire(v, ctx, depth + 1), enumerable: true, writable: true, configurable: true })
        count += 1
        onlyKey = k
      }
    }
    if (count === 1 && TAGS.has(onlyKey)) return { $o: out }
    return out
  }
  throw new Error(`LOG_WIRE_UNENCODABLE: ${typeof value}`)
}

function fromWire(value: unknown, ctx: { readonly shared: Uint8Array[] }, depth = 0): unknown {
  if (depth > MAX_WIRE_DEPTH) throw new Error('LOG_WIRE_TOO_DEEP')
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(item => fromWire(item, ctx, depth + 1))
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
    if (tag === '$B' && typeof v === 'string') {
      const bytes = base64ToBytes(v)
      ctx.shared.push(bytes)
      return bytes
    }
    if (tag === '$r' && typeof v === 'number') {
      const bytes = ctx.shared[v]
      if (bytes === undefined) throw new Error('LOG_WIRE_MALFORMED: unknown shared bytes')
      // A copy: a caller may change what it was given
      return bytes.slice()
    }
    if (tag === '$s' && Array.isArray(v)) return new Set(v.map(item => fromWire(item, ctx, depth + 1)))
    if (tag === '$m' && Array.isArray(v)) {
      return new Map(v.map(pair => {
        if (!Array.isArray(pair) || pair.length !== 2) throw new Error('LOG_WIRE_MALFORMED: map entry')
        return [fromWire(pair[0], ctx, depth + 1), fromWire(pair[1], ctx, depth + 1)] as const
      }))
    }
    if (tag === '$o' && v !== null && typeof v === 'object' && !Array.isArray(v)) {
      const inner = v as Record<string, unknown>
      const out: Record<string, unknown> = {}
      for (const k of Object.keys(inner)) {
        if (SKIPPED_KEYS.has(k)) continue
        Object.defineProperty(out, k, { value: fromWire(inner[k], ctx, depth + 1), enumerable: true, writable: true, configurable: true })
      }
      return out
    }
    throw new Error(`LOG_WIRE_MALFORMED: tag ${tag}`)
  }
  const out: Record<string, unknown> = {}
  for (const k of keys) {
    if (SKIPPED_KEYS.has(k)) continue
    Object.defineProperty(out, k, { value: fromWire(obj[k], ctx, depth + 1), enumerable: true, writable: true, configurable: true })
  }
  return out
}

/** Encode a value (bytes, maps, sets, bigints and undefined included) as wire JSON. */
export function encodeLogWire(value: unknown): string {
  return JSON.stringify(toWire(value, { shared: new Map() }))
}

/** Decode wire JSON written by `encodeLogWire`. */
export function decodeLogWire(text: string): unknown {
  return fromWire(JSON.parse(text), { shared: [] })
}
