/** The longest name in a state, in bytes. */
export const STATE_NAME_MAX_BYTES = 4_096
/** The longest text or byte string in a state. */
export const STATE_TEXT_MAX_BYTES = 64 * 1024 * 1024
/** How deep a state may be nested. */
export const STATE_MAX_DEPTH = 60

const bytesOver = (text: string, max: number): boolean => text.length * 3 > max && (text.length > max || new TextEncoder().encode(text).length > max)

/**
 * Whether a state can be kept (docs/STATE_TREE.md): plain values, lists and objects, within the three limits above. One that cannot would leave the domain without a
 * root on every device, so the fold refuses it.
 */
export function storable(value: unknown, depth = 0): boolean {
  switch (typeof value) {
    case 'string': return !bytesOver(value, STATE_TEXT_MAX_BYTES)
    case 'number': return Number.isFinite(value)
    case 'bigint': return BigInt.asIntN(64, value) === value
    case 'boolean': case 'undefined': return true
    case 'object': break
    default: return false
  }
  if (value === null) return true
  if (value instanceof Uint8Array) return value.length <= STATE_TEXT_MAX_BYTES
  if (depth >= STATE_MAX_DEPTH) return false
  if (Array.isArray(value)) return value.every(item => storable(item, depth + 1))
  const proto: unknown = Object.getPrototypeOf(value)
  return (proto === Object.prototype || proto === null) && Object.entries(value).every(([name, item]) => !bytesOver(name, STATE_NAME_MAX_BYTES) && storable(item, depth + 1))
}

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
  if (typeof value === 'string') return value.toWellFormed()
  if (Array.isArray(value)) {
    const items = value.map(item => wellFormedText(item as unknown))
    return items.some((item, i) => item !== value[i]) ? items : value as unknown[]
  }
  if (value === null || typeof value !== 'object') return value
  const proto: unknown = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) return value
  const keys = new Set<string>()
  let changed = false
  const entries = Object.entries(value).map(([key, item]) => {
    const fixedKey = key.toWellFormed(), fixedItem = wellFormedText(item as unknown)
    if (keys.has(fixedKey)) throw new TextKeysMergedError(fixedKey)
    keys.add(fixedKey)
    changed ||= fixedKey !== key || fixedItem !== item
    return [fixedKey, fixedItem] as const
  })
  return changed ? Object.fromEntries(entries) : value
}
