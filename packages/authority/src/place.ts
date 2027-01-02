/**
 * Where rules and powers stand in a log, and which of these places lie above which (docs/POWERS.md §2). All above one place stand on one line.
 * `rust/core/places` says the same: both go by its `tests/places.json`.
 */
import { fitsTemplate, isBindName, isTopicName } from '@chronolog/canonical'
import { targetKind } from './model.js'

/**
 * `/`, a topic, all that begins right below one (`games/*`), all topics (`*`), or a key group or branch, alone or of a topic (`keys default`, `crm keys default`).
 * It has at most one `*`, at its end.
 */
export type Place = string
/** The place that a target (`topic:crm`, `page`) is. */
export const placeOfTarget = (target: string): Place => {
  const at = target.indexOf(':')
  return at < 0 ? '/' : target.startsWith('topic:') ? target.slice(at + 1) : `${target.slice(0, at)} ${target.slice(at + 1)}`
}
/** Where the name of a binding is judged: there itself, or at its first `*` if it has more (`totals/*` for `totals/*\/*`). */
export const placeOfName = (name: string): Place => { const at = name.indexOf('/*'); return at < 0 ? name : name.slice(0, at + 2) }
export function isPlace(v: unknown): v is Place {
  if (typeof v !== 'string') return false
  if (v === '/' || v === '*') return true
  // A target (`topic:crm`) taken for a place would give something at a topic of that name, which nobody means
  if (/^(topic|branch|keys):/u.test(v)) return false
  const parts = v.split(' ')
  if (parts.length === 1) return isBindName(v) && placeOfName(v) === v
  const [name, kind] = [parts.pop()!, parts.pop()!]
  return parts.length <= 1 && (kind === 'keys' || kind === 'branch') && targetKind(`${kind}:${name}`) === kind && (parts.length === 0 || (isTopicName(parts[0]!) && !parts[0]!.includes('*')))
}

/** The places from `/` down to `at`, with what is said of all that begins right below each (`games/*`) after it. Also of a place as rows have it (`placeKey`). */
export function wayTo(at: Place): readonly Place[] {
  if (at === '/') return [at]
  const words = at.split(' '), names = words.length === 2 ? [] : words[0]!.split('/')
  return [...new Set(['/', ...names.flatMap((_, i) => [[...names.slice(0, i), '*'].join('/'), names.slice(0, i + 1).join('/')]), at])]
}
/** How far below `/` a place stands. Of two on one way the lower one has more. */
export const depthOf = (at: Place): number => wayTo(at).length - 1
/** Whether `at` is `place` or below it. */
export const isAtOrBelow = (at: Place, place: Place): boolean => wayTo(at).includes(place)
/** The lowest place that is at or above all of these. */
export const lowestAbove = (places: readonly Place[]): Place => wayTo(places[0] ?? '/').findLast(at => places.every(place => isAtOrBelow(place, at))) ?? '/'
/**
 * Whether `at` lies below the place of a name that stands for many topics, and is one of these or above some of them: for `totals/*\/*` so do `totals/7f`, `totals/7f/*`
 * and `totals/7f/eur`.
 */
export function isWithinName(at: Place, name: string): boolean {
  const place = placeOfName(name), more = name.split('/').length - at.split('/').length
  return at !== place && more >= 0 && isAtOrBelow(at, place) && fitsTemplate(at.replace('*', '_') + '/_'.repeat(more), name)
}
