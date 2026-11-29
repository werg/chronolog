/**
 * Bucketed keyed maps (`chronolog/admission` members, `chronolog/groups` flat-epoch `boxes`):
 * `{ [pk.slice(0, 2)]: { [pk]: value } }`, 256 buckets by the first public-key byte. Reads also
 * accept the flat `{ [pk]: value }` form of older states (a 64-hex key is a value, a 2-hex key a
 * bucket). Mirrors the std helpers in `@chronolog/materializer` `std/keyed-map.ts`.
 */
export type KeyedMap<T> = Readonly<Record<string, T | Readonly<Record<string, T>>>>

const KEY = /^[0-9a-f]{64}$/
const BUCKET = /^[0-9a-f]{2}$/

function isMap(v: unknown): v is Readonly<Record<string, unknown>> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/** The value under `pk`, in either form. */
export function keyedMapGet<T>(map: KeyedMap<T> | null | undefined, pk: string): T | undefined {
  if (!isMap(map) || !KEY.test(pk)) return undefined
  const bucket = map[pk.slice(0, 2)]
  if (isMap(bucket) && Object.hasOwn(bucket, pk)) return bucket[pk]
  return Object.hasOwn(map, pk) ? map[pk] as T : undefined
}

/** Every `[pk, value]` pair, sorted by public key. */
export function keyedMapEntries<T>(map: KeyedMap<T> | null | undefined): Array<[string, T]> {
  if (!isMap(map)) return []
  const out: Array<[string, T]> = []
  for (const [k, v] of Object.entries(map)) {
    if (KEY.test(k)) out.push([k, v as T])
    else if (BUCKET.test(k) && isMap(v)) {
      for (const [pk, inner] of Object.entries(v)) if (KEY.test(pk) && pk.startsWith(k)) out.push([pk, inner])
    }
  }
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
}

/** Every key, sorted. */
export function keyedMapKeys(map: KeyedMap<unknown> | null | undefined): string[] {
  return keyedMapEntries(map).map(e => e[0])
}
