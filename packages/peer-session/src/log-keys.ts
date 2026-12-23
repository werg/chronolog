/**
 * The keys of a log's people that a device has, by their ids. What they signed travels without (`keysBeside`), and whoever
 * lacks one all the same asks for it by id. A key comes in with what it signed, once the signature held (`add`, `pass`), or by asking
 * whoever has it, hashed against the id that was asked for (`takeAnswer`).
 */
import { KEY_SCHEME, bytesToHex, principalIdHexSync, type PrincipalId } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, idOfKey, type KeyOf, type WholeKey } from '@chronolog/kernel'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'

export { idOfKey, keysBeside, wholeKeys, type KeyOf, type WholeKey } from '@chronolog/kernel'

/** Most ids one question names. */
export const MAX_KEYS_ASKED = 256
/** So many keys are here only in passing: the oldest go, since they can be read or asked for again. */
const MAX_PASSING = 4096

const hexOf = (id: Uint8Array | string): PrincipalId => (typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId

export class LogKeys {
  readonly #kept = new Map<PrincipalId, Uint8Array>()
  readonly #passing = new Map<PrincipalId, Uint8Array>()
  readonly #keep: (id: PrincipalId, key: WholeKey) => void

  /** `keep`: called once with each key that is here for good (`add`). */
  constructor(keep: (id: PrincipalId, key: WholeKey) => void = () => undefined) { this.#keep = keep }

  /** What the store had: nothing is written again. */
  restore(keys: Iterable<WholeKey>): void {
    for (const key of keys) { const id = idOfKey(key); if (id !== null) this.#kept.set(id, key[1]) }
  }

  readonly get: KeyOf = id => { const hex = hexOf(id); return this.#kept.get(hex) ?? this.#passing.get(hex) ?? null }

  /** Whether the key of `id` is here for good. */
  stays(id: Uint8Array | string): boolean { return this.#kept.has(hexOf(id)) }

  /** Those of `ids` that aren't here. */
  lacks(ids: Iterable<Uint8Array | string>): PrincipalId[] { return [...new Set([...ids].map(hexOf))].filter(id => this.get(id) === null) }

  /** Keep the key of something that stays here and whose signature held. Returns its id. */
  add(key: Uint8Array): PrincipalId {
    const id = principalIdHexSync(key)
    if (!this.#kept.has(id) && key.length === MLDSA65_PUBLIC_KEY_BYTES) {
      const own = key.slice()
      this.#passing.delete(id)
      this.#kept.set(id, own)
      this.#keep(id, [KEY_SCHEME, own])
    }
    return id
  }

  /** The same of something that is gone in a moment, such as a live signal: only the newest of these stay, and nothing is stored. */
  pass(key: Uint8Array): PrincipalId {
    const id = principalIdHexSync(key)
    if (this.get(id) !== null || key.length !== MLDSA65_PUBLIC_KEY_BYTES) return id
    if (this.#passing.size >= MAX_PASSING) this.#passing.delete(this.#passing.keys().next().value!)
    this.#passing.set(id, key.slice())
    return id
  }

  /** Take what was asked for by id, and nothing else that an answer holds. `stays`: whether something kept here needs it. Returns which came. */
  takeAnswer(asked: Iterable<PrincipalId>, answer: readonly WholeKey[], stays: (id: PrincipalId) => boolean = () => true): PrincipalId[] {
    const open = new Set(asked), came: PrincipalId[] = []
    for (const key of answer.slice(0, MAX_KEYS_ASKED)) {
      const id = idOfKey(key)
      if (id === null || !open.delete(id)) continue
      came.push(stays(id) ? this.add(key[1]) : this.pass(key[1]))
    }
    return came
  }
}

/** Store keys as content, one node each: what is made to be shown to others names them once, however often they signed in it. Returns their hashes, sorted. */
export const putKeys = async (cas: ContentAddressedStore, keys: readonly WholeKey[]): Promise<string[]> =>
  [...new Set(await Promise.all(keys.map(key => cas.put(encodeKernelCbor(key), [], 'public'))))].sort()

/** A key from such a node, or null where it holds something else. */
export function keyInNode(bytes: Uint8Array): WholeKey | null {
  const key: unknown = decodeKernelCbor(bytes)
  return idOfKey(key) === null ? null : key as WholeKey
}
