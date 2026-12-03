/**
 * Bucketed keyed maps (`chronolog/admission` members, `chronolog/groups` flat-epoch `boxes`):
 * `{ [pk.slice(0, 2)]: { [pk]: value } }` up to 128 buckets, two levels
 * `{ [pk[0]]: { [pk[1]]: { [pk]: value } } }` beyond. Reads also accept the flat `{ [pk]: value }`
 * form of older states (a key's length tells the forms apart: 1 hex digit a node, 2 a bucket, 64 a
 * value). Mirrors the std helpers in `@chronolog/materializer` `std/keyed-map.ts`.
 */
export type KeyedMap<T> = Readonly<Record<string, T | Readonly<Record<string, unknown>>>>

const KEY = /^[0-9a-f]{3904}$/
const BUCKET = /^[0-9a-f]{2}$/
const DIGIT = /^[0-9a-f]$/

function isMap(v: unknown): v is Readonly<Record<string, unknown>> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/** The value under `pk`, in any form. */
export function keyedMapGet<T>(map: KeyedMap<T> | null | undefined, pk: string): T | undefined {
  if (!isMap(map) || !KEY.test(pk)) return undefined
  const node = map[pk[0]!]
  const leaf = isMap(node) ? node[pk[1]!] : undefined
  if (isMap(leaf) && Object.hasOwn(leaf, pk)) return leaf[pk] as T
  const bucket = map[pk.slice(0, 2)]
  if (isMap(bucket) && Object.hasOwn(bucket, pk)) return bucket[pk] as T
  return Object.hasOwn(map, pk) ? map[pk] as T : undefined
}

/** Every `[pk, value]` pair, sorted by public key. */
export function keyedMapEntries<T>(map: KeyedMap<T> | null | undefined): Array<[string, T]> {
  if (!isMap(map)) return []
  const out: Array<[string, T]> = []
  for (const [k, v] of Object.entries(map)) {
    if (KEY.test(k)) out.push([k, v as T])
    else if (BUCKET.test(k) && isMap(v)) {
      for (const [pk, inner] of Object.entries(v)) if (KEY.test(pk) && pk.startsWith(k)) out.push([pk, inner as T])
    } else if (DIGIT.test(k) && isMap(v)) {
      for (const [k2, leaf] of Object.entries(v)) {
        if (!DIGIT.test(k2) || !isMap(leaf)) continue
        for (const [pk, inner] of Object.entries(leaf)) if (KEY.test(pk) && pk.startsWith(k + k2)) out.push([pk, inner as T])
      }
    }
  }
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
}

/** Every key, sorted. */
export function keyedMapKeys(map: KeyedMap<unknown> | null | undefined): string[] {
  return keyedMapEntries(map).map(e => e[0])
}
