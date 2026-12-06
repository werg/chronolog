/**
 * Bucketed keyed maps: the state shape of `$admission.members` and of each flat key-group epoch's
 * `boxes`. This one implementation serves host code and, bundled by
 * `tools/compile-std-programs.mjs`, the `chronolog/admission` and `chronolog/groups` programs.
 * Import nothing here but `standard-constants.ts`: reducers bundle this file as is.
 *
 * Shape, a pure function of the key set: while the keys fall in at most `KEYED_MAP_SPLIT` (128)
 * buckets by their first two hex digits, one level, `{ [pk.slice(0, 2)]: { [pk]: record } }`;
 * beyond, two levels, `{ [pk[0]]: { [pk[1]]: { [pk]: record } } }` (16 nodes of 16 buckets). A
 * one-key change copies one bucket (about N/256 entries) plus, in one level, the bucket index (at
 * most 128 entries) or, in two, the bucket's node and the root (at most 16 each), never the whole
 * map. A bucket (and a node) exists exactly while it holds a key. Crossing the threshold regroups
 * the existing buckets without reading them.
 *
 * Reads accept every form, including the flat form (`{ [pk]: record }`) of genesis documents: a
 * key's length tells them apart (1 hex digit: a node, 2: a bucket, a full signing key: a record).
 * The first write to a map holding a flat or stray key stores the whole map in canonical form.
 * Iteration is in public-key order in every form.
 */
import { SIGNING_PUBLIC_KEY_HEX } from './standard-constants.js'

/** A keyed map in any accepted form. */
export type KeyedMap<T> = Readonly<Record<string, T | Readonly<Record<string, unknown>>>>
type Node = Record<string, unknown>

const DIGIT = /^[0-9a-f]$/u
const BUCKET = /^[0-9a-f]{2}$/u
export const KEYED_MAP_SPLIT = 128

const isMap = (v: unknown): v is Node => Boolean(v) && typeof v === 'object' && !Array.isArray(v)
const has = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k)
const isKey = (k: string): boolean => SIGNING_PUBLIC_KEY_HEX.test(k)

/** The record under `pk`, or undefined (a one-level bucket first, then two levels, then flat). */
export function keyedMapGet<T>(map: KeyedMap<T> | null | undefined, pk: string): T | undefined {
  if (!isMap(map) || typeof pk !== 'string' || !isKey(pk)) return undefined
  const ab = pk.slice(0, 2)
  const bucket = has(map, ab) ? map[ab] : undefined
  if (isMap(bucket) && has(bucket, pk)) return bucket[pk] as T
  const node = has(map, pk[0]!) ? map[pk[0]!] : undefined
  const leaf = isMap(node) && has(node, pk[1]!) ? node[pk[1]!] : undefined
  if (isMap(leaf) && has(leaf, pk)) return leaf[pk] as T
  return has(map, pk) ? map[pk] as T : undefined
}

/** Calls `visit(record, pk)` for every entry, in the map's own order (unsorted); stops on true. */
export function keyedMapVisit<T>(map: KeyedMap<T> | null | undefined, visit: (record: T, pk: string) => boolean): boolean {
  if (!isMap(map)) return false
  for (const k of Object.keys(map)) {
    const v = map[k]
    if (k.length === 2) {
      if (BUCKET.test(k) && isMap(v)) {
        for (const pk of Object.keys(v)) if (isKey(pk) && pk.slice(0, 2) === k && visit(v[pk] as T, pk)) return true
      }
    } else if (k.length === 1) {
      if (!DIGIT.test(k) || !isMap(v)) continue
      for (const k2 of Object.keys(v)) {
        const leaf = v[k2]
        if (k2.length !== 1 || !DIGIT.test(k2) || !isMap(leaf)) continue
        for (const pk of Object.keys(leaf)) if (isKey(pk) && pk[0] === k && pk[1] === k2 && visit(leaf[pk] as T, pk)) return true
      }
    } else if (isKey(k) && visit(v as T, k)) return true
  }
  return false
}

/** Every `[pk, record]` pair, sorted by public key. */
export function keyedMapEntries<T>(map: KeyedMap<T> | null | undefined): [string, T][] {
  const out: [string, T][] = []
  keyedMapVisit(map, (v, pk) => { out.push([pk, v]); return false })
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
}
export function keyedMapKeys(map: KeyedMap<unknown> | null | undefined): string[] { return keyedMapEntries(map).map(e => e[0]) }
export function keyedMapValues<T>(map: KeyedMap<T> | null | undefined): T[] { return keyedMapEntries(map).map(e => e[1]) }
/** True when any record matches `pred` (no sort, no copy). */
export function keyedMapSome<T>(map: KeyedMap<T> | null | undefined, pred: (record: T, pk: string) => boolean): boolean {
  return keyedMapVisit(map, pred)
}

/** One-level buckets regrouped into two levels (the buckets themselves are not read). */
function nest(index: Node): Node {
  const out: Record<string, Node> = {}
  for (const ab of Object.keys(index)) {
    if (!has(out, ab[0]!)) out[ab[0]!] = {}
    out[ab[0]!]![ab[1]!] = index[ab]
  }
  return out
}
/** Two-level nodes flattened into one level of buckets. */
function flatten(root: Node): Node {
  const out: Node = {}
  for (const a of Object.keys(root)) for (const b of Object.keys(root[a] as Node)) out[a + b] = (root[a] as Node)[b]
  return out
}
function twoLevel(m: Node): boolean { const keys = Object.keys(m); return keys.length > 0 && keys[0]!.length === 1 }
/**
 * The canonical form of `map`, from what its root's keys show: a one-level index of more than
 * `KEYED_MAP_SPLIT` buckets is regrouped; one holding a flat record or a stray key is rebuilt once
 * from its entries; a one- or two-level map is otherwise kept as it is.
 */
function bucketed(map: unknown): Node {
  if (!isMap(map)) return {}
  const keys = Object.keys(map)
  if (keys.every(k => k.length === 2 && BUCKET.test(k) && isMap(map[k]))) return keys.length > KEYED_MAP_SPLIT ? nest(map) : map
  if (keys.every(k => k.length === 1 && DIGIT.test(k) && isMap(map[k]))) return map
  return keyedMapFrom(keyedMapEntries(map as KeyedMap<unknown>))
}

/** A copy of `map` with `pk` set to `record` (canonical form). */
export function keyedMapPut<T>(map: KeyedMap<T> | null | undefined, pk: string, record: T): KeyedMap<T> {
  let m = bucketed(map)
  if (!twoLevel(m)) {
    const ab = pk.slice(0, 2)
    if (has(m, ab) || Object.keys(m).length < KEYED_MAP_SPLIT) return { ...m, [ab]: { ...(has(m, ab) ? m[ab] as Node : {}), [pk]: record } } as KeyedMap<T>
    m = nest(m)
  }
  const a = pk[0]!, b = pk[1]!
  const node = (has(m, a) ? m[a] : {}) as Node
  return { ...m, [a]: { ...node, [b]: { ...(has(node, b) && isMap(node[b]) ? node[b] : {}), [pk]: record } } } as KeyedMap<T>
}

/** A copy of `map` without `pk` (canonical form; an emptied bucket or node is dropped). */
export function keyedMapDelete<T>(map: KeyedMap<T> | null | undefined, pk: string): KeyedMap<T> {
  const m = bucketed(map)
  if (typeof pk !== 'string' || pk.length < 2) return m as KeyedMap<T>
  if (!twoLevel(m)) {
    const ab = pk.slice(0, 2)
    if (!has(m, ab) || !has(m[ab] as Node, pk)) return m as KeyedMap<T>
    const bucket = { ...(m[ab] as Node) }
    delete bucket[pk]
    const out = { ...m }
    if (Object.keys(bucket).length === 0) delete out[ab]
    else out[ab] = bucket
    return out as KeyedMap<T>
  }
  const a = pk[0]!, b = pk[1]!
  const level = has(m, a) ? m[a] as Node : undefined
  if (level === undefined || !has(level, b) || !isMap(level[b]) || !has(level[b], pk)) return m as KeyedMap<T>
  const bucket = { ...level[b] }
  delete bucket[pk]
  const node = { ...level }
  const out = { ...m }
  if (Object.keys(bucket).length > 0) { node[b] = bucket; out[a] = node; return out as KeyedMap<T> }
  delete node[b]
  if (Object.keys(node).length === 0) delete out[a]
  else out[a] = node
  // A bucket went: back to one level once the keys fit in KEYED_MAP_SPLIT buckets.
  let buckets = 0
  for (const k of Object.keys(out)) buckets += Object.keys(out[k] as Node).length
  return (buckets > KEYED_MAP_SPLIT ? out : flatten(out)) as KeyedMap<T>
}

/** The canonical map of `[pk, record]` pairs (a later pair under the same key wins). */
export function keyedMapFrom<T>(pairs: Iterable<readonly [string, T]>): KeyedMap<T> {
  const out: Record<string, Node> = {}
  for (const [pk, v] of pairs) {
    const ab = pk.slice(0, 2)
    if (!has(out, ab)) out[ab] = {}
    out[ab]![pk] = v
  }
  return (Object.keys(out).length > KEYED_MAP_SPLIT ? nest(out) : out) as KeyedMap<T>
}
