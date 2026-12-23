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
