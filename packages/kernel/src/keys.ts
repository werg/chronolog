/**
 * The keys behind the ids (docs/ENTRY_FORMAT.md §4). An entry names whoever signs it by a key's id, 32 bytes, and whoever checks the
 * signature needs the key itself, 1,952. So the keys go beside what is signed, each once, and only to somebody who may not have them yet.
 */
import { KEY_SCHEME, bytesToHex, principalIdHexSync, type PrincipalId } from '@chronolog/canonical'
import { MLDSA65_PUBLIC_KEY_BYTES } from './codec.js'

/** A whole key as it is stored and sent. */
export type WholeKey = readonly [scheme: string, key: Uint8Array]

/** The key behind an id, as bytes or hex: null says that it isn't here, which is no judgement of what it signed. */
export type KeyOf = (id: Uint8Array | string) => Uint8Array | null

const hexOf = (id: Uint8Array | string): string => (typeof id === 'string' ? id : bytesToHex(id))

/** The id of a whole key, or null where it is none of a scheme that is known here. */
export function idOfKey(raw: unknown): PrincipalId | null {
  if (!Array.isArray(raw) || raw.length !== 2) return null
  const [scheme, key] = raw as readonly unknown[]
  return scheme === KEY_SCHEME && key instanceof Uint8Array && key.length === MLDSA65_PUBLIC_KEY_BYTES ? principalIdHexSync(key) : null
}

/** What `known` has, and the keys that came with something not checked yet. */
export function keysBeside(sent: readonly WholeKey[], known: KeyOf = () => null): KeyOf {
  const found = new Map<string, Uint8Array>()
  for (const key of sent) { const id = idOfKey(key); if (id !== null) found.set(id, key[1]) }
  return id => known(id) ?? found.get(hexOf(id)) ?? null
}

/** The whole keys of `ids`, as far as `keyOf` has them, each once. */
export const wholeKeys = (ids: Iterable<Uint8Array | string>, keyOf: KeyOf): WholeKey[] =>
  [...new Set([...ids].map(hexOf))].flatMap(id => { const key = keyOf(id); return key === null ? [] : [[KEY_SCHEME, key] as const] })
