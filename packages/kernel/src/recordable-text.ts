/** The longest name in a state, in bytes. */
export const STATE_NAME_MAX_BYTES = 4_096
/** The longest text or byte string in a state. */
export const STATE_TEXT_MAX_BYTES = 64 * 1024 * 1024
/** How deep a state may be nested. */
export const STATE_MAX_DEPTH = 60

const TEXT_ENCODER = new TextEncoder()
const bytesOver = (text: string, max: number): boolean => text.length * 3 > max && (text.length > max || TEXT_ENCODER.encode(text).length > max)

/** How deep each list and object is that can be kept. A state never changes, so the next one costs what is new in it. */
const depths = new WeakMap<object, number>()
/** null: it can't be kept where only `room` more levels fit. */
function depthOf(value: unknown, room: number): number | null {
  switch (typeof value) {
    case 'string': return bytesOver(value, STATE_TEXT_MAX_BYTES) ? null : 0
    case 'number': return Number.isFinite(value) ? 0 : null
    case 'bigint': return BigInt.asIntN(64, value) === value ? 0 : null
    case 'boolean': case 'undefined': return 0
    case 'object': break
    default: return null
  }
  if (value === null) return 0
  if (value instanceof Uint8Array) return value.length <= STATE_TEXT_MAX_BYTES ? 0 : null
  const known = depths.get(value)
  if (known !== undefined) return known <= room ? known : null
  // Neither what holds itself nor what is nested without end is followed further than fits
  if (room === 0) return null
  const proto: unknown = Object.getPrototypeOf(value), list = Array.isArray(value)
  let deepest: number | null = list || proto === Object.prototype || proto === null ? 1 : null
  const inside = (item: unknown): void => {
    const depth = deepest === null ? null : depthOf(item, room - 1)
    deepest = deepest === null || depth === null ? null : Math.max(deepest, depth + 1)
  }
  if (list) {
    for (let i = 0; i < value.length; i++) {
      inside(value[i])
      if (deepest === null) break
    }
  } else {
    for (const name in value) {
      if (!Object.hasOwn(value, name)) continue
      if (bytesOver(name, STATE_NAME_MAX_BYTES)) { deepest = null; break }
      inside((value as Record<string, unknown>)[name])
      if (deepest === null) break
    }
  }
  if (deepest !== null) depths.set(value, deepest)
  return deepest
}

/**
 * Whether a state can be kept (docs/STATE_TREE.md): plain values, lists and objects, within the three limits above. One that cannot would leave the domain without a
 * root on every device, so the fold refuses it.
 */
export const storable = (value: unknown): boolean => depthOf(value, STATE_MAX_DEPTH) !== null

/** Two keys of an object that became the same text. */
export class TextKeysMergedError extends Error {
  constructor(key: string) { super(`TEXT_KEYS_MERGED:${JSON.stringify(key)}`) }
}

/**
 * `value` with U+FFFD for each half of a character in it (`title.slice(0, 80)` through an emoji leaves
 * one), object keys too, as UTF-8 can carry it; `value` itself where there is none. Throws where two
 * keys of an object become the same.
 */
export function wellFormedText<T>(value: T): T
export function wellFormedText(value: unknown): unknown {
  if (typeof value === 'string') return value.isWellFormed() ? value : value.toWellFormed()
  if (Array.isArray(value)) {
    let copy: unknown[] | null = null
    for (let i = 0; i < value.length; i++) {
      const item: unknown = value[i]
      const fixed = wellFormedText(item)
      if (fixed !== item) {
        if (copy === null) copy = value.slice(0, i)
      }
      if (copy !== null) copy.push(fixed)
    }
    return (copy ?? value) as unknown[]
  }
  if (value === null || typeof value !== 'object') return value
  const proto: unknown = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) return value
  const record = value as Record<string, unknown>
  let changed = false
  for (const key in record) {
    if (!Object.hasOwn(record, key)) continue
    if (!key.isWellFormed() || wellFormedText(record[key]) !== record[key]) { changed = true; break }
  }
  if (!changed) return value
  const out: Record<string, unknown> = proto === null ? Object.create(null) as Record<string, unknown> : {}
  for (const key in record) {
    if (!Object.hasOwn(record, key)) continue
    const fixedKey = key.isWellFormed() ? key : key.toWellFormed()
    if (Object.hasOwn(out, fixedKey)) throw new TextKeysMergedError(fixedKey)
    out[fixedKey] = wellFormedText(record[key])
  }
  return out
}
