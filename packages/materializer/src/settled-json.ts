import { setOwn } from '@chronolog/canonical'
import { ProtocolError } from '@chronolog/protocol'

/** What a value's canonical JSON takes: its bytes, the values in it (itself too), and how deep they lie (0: it is no list and no object with any). */
export interface JsonSize { readonly bytes: number; readonly nodes: number; readonly depth: number }
export interface JsonLimits { readonly maxBytes: number; readonly maxNodes: number; readonly maxDepth: number }

const invalid = (why: string): never => { throw new ProtocolError('SCHEMA_INVALID', why) }

/** The bytes `text` takes in JSON, its quotes too. */
export function jsonTextBytes(text: string): number {
  let bytes = 2
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i)
    if (unit < 0x80) {
      if (unit >= 0x20) bytes += unit === 0x22 || unit === 0x5c ? 2 : 1
      else bytes += unit === 0x0a || unit === 0x0d || unit === 0x09 || unit === 0x08 || unit === 0x0c ? 2 : 6
    } else if (unit < 0x800) bytes += 2
    else if (unit < 0xd800 || unit > 0xdfff) bytes += 3
    else if (unit < 0xdc00 && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) { bytes += 4; i++ }
    // Half a character is written as an escape
    else bytes += 6
  }
  return bytes
}

/** The sizes of the values that `settleJson` gave: nobody can change them. */
const settled = new WeakMap<object, JsonSize>()

/** The bytes that UTF-8 text takes in JSON without its quotes, from its own: outside ASCII no character is escaped. */
export function jsonTextBytesOf(utf8: Uint8Array): number {
  let bytes = utf8.byteLength
  for (let i = 0; i < utf8.byteLength; i++) {
    const byte = utf8[i]!
    if (byte < 0x20) bytes += byte === 0x0a || byte === 0x0d || byte === 0x09 || byte === 0x08 || byte === 0x0c ? 1 : 5
    else if (byte === 0x22 || byte === 0x5c) bytes++
  }
  return bytes
}

/** The places of a plain list or object, refused where `canonicalJson` refuses it. Accessors are not looked for: what comes here was parsed or built from literals. */
function keysOf(value: object): string[] {
  const list = Array.isArray(value)
  if (!list && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) invalid('Payload must contain JSON values')
  const keys = Object.keys(value)
  if (Reflect.ownKeys(value).length !== keys.length + (list ? 1 : 0) || (list && keys.length !== value.length)) invalid('Lists are dense, and keys are enumerable strings')
  return keys
}

/** Nothing deeper is within any limits, and a program can present what is far too deep to go through. */
const MOST_DEPTH = 64

/** The size of `value`'s canonical JSON, without making that. Throws where `canonicalJson` would for what is no JSON, and for what is deeper than any that is kept. */
export function jsonSize(value: unknown, at = 0): JsonSize {
  if (typeof value === 'string') return { bytes: jsonTextBytes(value), nodes: 1, depth: 0 }
  if (value === null || typeof value === 'boolean') return { bytes: value === false ? 5 : 4, nodes: 1, depth: 0 }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) invalid('Numbers must be finite')
    return { bytes: String(value).length, nodes: 1, depth: 0 }
  }
  if (typeof value !== 'object') return invalid('Payload must contain JSON values')
  const known = settled.get(value)
  if (known !== undefined) return known
  if (at >= MOST_DEPTH) invalid('JSON payload is too complex')
  const keys = keysOf(value), list = Array.isArray(value)
  let bytes = 2 + Math.max(0, keys.length - 1), nodes = 1, depth = 0
  for (const key of keys) {
    const size = jsonSize((value as Record<string, unknown>)[key], at + 1)
    bytes += size.bytes + (list ? 0 : jsonTextBytes(key) + 1)
    nodes += size.nodes
    depth = Math.max(depth, size.depth + 1)
  }
  return { bytes, nodes, depth }
}

/** Whether `canonicalJson` gives the text of a value of this size under `limits`. */
export const withinJson = ({ bytes, nodes, depth }: JsonSize, { maxBytes, maxNodes, maxDepth }: JsonLimits): boolean => bytes <= maxBytes && nodes <= maxNodes && depth <= maxDepth

/**
 * `value` as it would be read again from its canonical JSON (keys in order, no -0), without the way through text: what a
 * device keeps in memory is then what another one reads. Nobody can change it, so what is settled is taken as it is.
 */
export function settleJson<T>(value: T, at = 0): T {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) invalid('Numbers must be finite')
    return (value === 0 ? 0 : value) as T
  }
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value !== 'object') return invalid('Payload must contain JSON values')
  if (settled.has(value)) return value
  if (at >= MOST_DEPTH) invalid('JSON payload is too complex')
  const keys = keysOf(value)
  let made: object
  if (Array.isArray(value)) made = value.map(part => settleJson(part as unknown, at + 1))
  else {
    const fields: Record<string, unknown> = {}
    for (const key of keys.sort()) setOwn(fields, key, settleJson((value as Record<string, unknown>)[key], at + 1))
    made = fields
  }
  const size = jsonSize(made)
  settled.set(Object.freeze(made), size)
  return made as T
}

/** Whether two JSON values have the same canonical JSON. */
export function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null || Array.isArray(a) !== Array.isArray(b)) return false
  const keys = Object.keys(a)
  return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && sameJson((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]))
}
