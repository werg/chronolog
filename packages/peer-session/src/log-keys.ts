/**
 * The keys behind the ids (docs/ENTRY_FORMAT.md §4). Everybody on a log is named by a key's id, 32 bytes, and whoever checks a
 * signature needs the key itself, 1,952. So whatever is signed names its signers by id and travels without their keys: they go beside it,
 * each once, and only to somebody who can't have them yet. Each device and the service keep one `LogKeys` for each log.
 *
 * A key comes in with what it signed, once the signature held (`add`), or by asking whoever has it, hashed against the id
 * that was asked for (`takeAnswer`). Keys that arrive beside something unchecked are there for that alone (`keysBeside`).
 *
 * On a device no key is taken out yet: one may go when nothing signed by it is kept any more, and no checkpoint names its id.
 */
import { KEY_SCHEME, bytesToHex, principalIdHexSync, type PrincipalId } from '@chronolog/canonical'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'

/** Most ids one question names. */
export const MAX_KEYS_ASKED = 256

/** A whole key as it is stored and sent. */
export type WholeKey = readonly [scheme: string, key: Uint8Array]

/** The key behind an id: null says that it isn't here, which is no judgement of what it signed. */
export type KeyOf = (id: Uint8Array | string) => Uint8Array | null

const hexOf = (id: Uint8Array | string): PrincipalId => (typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId

/** The id of a whole key, or null where it is none of a scheme that is known here. */
export function idOfKey(raw: unknown): PrincipalId | null {
  if (!Array.isArray(raw) || raw.length !== 2) return null
  const [scheme, key] = raw as readonly unknown[]
  return scheme === KEY_SCHEME && key instanceof Uint8Array && key.length === MLDSA65_PUBLIC_KEY_BYTES ? principalIdHexSync(key) : null
}

/** What `known` has, and the keys that came with something not checked yet. */
export function keysBeside(sent: Iterable<WholeKey>, known: KeyOf = () => null): KeyOf {
  const found = new Map<string, Uint8Array>()
  for (const key of sent) { const id = idOfKey(key); if (id !== null) found.set(id, key[1]) }
  return id => known(id) ?? found.get(hexOf(id)) ?? null
}

/** The whole keys of `ids`, as far as `keyOf` has them, each once. */
export const wholeKeys = (ids: Iterable<Uint8Array | string>, keyOf: KeyOf): WholeKey[] =>
  [...new Set([...ids].map(hexOf))].flatMap(id => { const key = keyOf(id); return key === null ? [] : [[KEY_SCHEME, key] as const] })

export class LogKeys {
  readonly #keys = new Map<PrincipalId, Uint8Array>()
  readonly #keep: (id: PrincipalId, key: WholeKey) => void
  readonly #atMost: number

  /** `keep`: called once with each key that is new. `atMost`: the oldest go beyond that many, where they can be read again. */
  constructor(keep: (id: PrincipalId, key: WholeKey) => void = () => undefined, atMost = Number.POSITIVE_INFINITY) {
    this.#keep = keep
    this.#atMost = atMost
  }

  #hold(id: PrincipalId, key: Uint8Array): void {
    if (this.#keys.size >= this.#atMost) this.#keys.delete(this.#keys.keys().next().value!)
    this.#keys.set(id, key)
  }

  /** What the store had: nothing is written again. */
  restore(keys: Iterable<WholeKey>): void {
    for (const key of keys) { const id = idOfKey(key); if (id !== null) this.#hold(id, key[1]) }
  }

  readonly get: KeyOf = id => this.#keys.get(hexOf(id)) ?? null

  /** Those of `ids` that aren't here. */
  lacks(ids: Iterable<Uint8Array | string>): PrincipalId[] { return [...new Set([...ids].map(hexOf))].filter(id => !this.#keys.has(id)) }

  /** Keep the key of something whose signature held. Returns its id. */
  add(key: Uint8Array): PrincipalId {
    const id = principalIdHexSync(key)
    if (!this.#keys.has(id) && key.length === MLDSA65_PUBLIC_KEY_BYTES) {
      const own = key.slice()
      this.#hold(id, own)
      this.#keep(id, [KEY_SCHEME, own])
    }
    return id
  }

  /** Keep what was asked for by id, and nothing else that an answer holds. Returns how many came. */
  takeAnswer(asked: readonly PrincipalId[], answer: readonly WholeKey[]): number {
    const wanted = new Set(this.lacks(asked))
    let came = 0
    for (const key of answer) { const id = idOfKey(key); if (id !== null && wanted.delete(id)) { this.add(key[1]); came += 1 } }
    return came
  }
}
