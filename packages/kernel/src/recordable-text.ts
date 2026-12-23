// Text the canonical encoding does not take: half of a surrogate pair (`title.slice(0, 80)` through
// an emoji leaves one), and a leading U+FEFF, the byte order mark that files saved on Windows begin
// with and every UTF-8 decoder here drops.

import { F64_KEY } from './cbor-helper.js'

/** Two keys of an object that became the same text. */
export class TextKeysMergedError extends Error {
  constructor(key: string) { super(`TEXT_KEYS_MERGED:${JSON.stringify(key)}`) }
}

/** `text` without the byte order marks it begins with. */
export function withoutByteOrderMark(text: string): string {
  return text.startsWith('\ufeff') ? text.replace(/^\ufeff+/u, '') : text
}

/** `text` as the canonical encoding takes it: U+FFFD for each half of a pair, no leading byte order mark. */
export function recordableText(text: string): string {
  return withoutByteOrderMark(text.replace(/\p{Surrogate}/gu, '\ufffd'))
}

/** `value` with `fix` applied to every text in it, object keys too; `value` itself where that changes nothing. */
export function mapText<T>(value: T, fix: (text: string) => string): T
export function mapText(value: unknown, fix: (text: string) => string): unknown {
  if (typeof value === 'string') return fix(value)
  if (Array.isArray(value)) {
    const items = value.map(item => mapText(item as unknown, fix))
    return items.some((item, i) => item !== value[i]) ? items : value as unknown[]
  }
  if (value === null || typeof value !== 'object') return value
  const proto: unknown = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) return value
  const keys = new Set<string>()
  let changed = false
  const entries = Object.entries(value).map(([key, item]) => {
    const [fixedKey, fixedItem] = [fix(key), mapText(item as unknown, fix)]
    if (keys.has(fixedKey)) throw new TextKeysMergedError(fixedKey)
    keys.add(fixedKey)
    changed ||= fixedKey !== key || fixedItem !== item
    return [fixedKey, fixedItem] as const
  })
  return changed ? Object.fromEntries(entries) : value
}

/** Where in `value` the first thing is that has no encoding (`hasNoEncoding`), as a path; null when there is none. */
export function unrecordableAt(value: unknown, path = ''): string | null {
  if (typeof value === 'string') return recordableText(value) === value ? null : path
  if (value === null || typeof value !== 'object') return null
  const keys = Object.keys(value).filter(key => (value as Record<string, unknown>)[key] !== undefined)
  if (!Array.isArray(value) && keys.length === 1 && keys[0] === F64_KEY) return `${path}[${JSON.stringify(F64_KEY)}]`
  for (const [key, item] of Object.entries(value)) {
    const at = `${path}[${Array.isArray(value) ? key : JSON.stringify(key)}]`
    if (recordableText(key) !== key) return at
    const found = unrecordableAt(item, at)
    if (found !== null) return found
  }
  return null
}
