/**
 * The keys behind the ids (docs/ENTRY_FORMAT.md §4). Everybody on a log is named by a key's id, 32 bytes, and whoever checks a
 * signature needs the key itself, 1,952. So each device and the service keep one for each log: `id → [scheme, key]`.
 *
 * A key comes in with what it signed, once the signature held (`add`, `learn`), or by asking whoever has it, hashed against the id
 * that was asked for (`takeAnswer`). Keys that arrive beside something unchecked are there for that alone (`beside`).
 *
 * No key is taken out yet: one may go when nothing signed by it is kept any more, and no checkpoint names its id.
 */
import { KEY_SCHEME, bytesToHex, equalBytes, hexToBytes, principalIdHexSync, principalOf, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'

/** Most ids one question names. */
export const MAX_KEYS_ASKED = 256

/** A whole key as it is stored and sent. */
export type WholeKey = readonly [scheme: string, key: Uint8Array]

/** The id of a whole key, or null where it is none of a scheme that is known here. */
export function idOfKey(raw: unknown): PrincipalId | null {
  if (!Array.isArray(raw) || raw.length !== 2) return null
  const [scheme, key] = raw as readonly unknown[]
  return scheme === KEY_SCHEME && key instanceof Uint8Array && key.length === MLDSA65_PUBLIC_KEY_BYTES ? principalIdHexSync(key) : null
}

/** Something that has keys by their ids: null says that this one isn't here, which is no judgement of what it signed. */
export interface KeySource { readonly get: (id: string) => KeyHex | null }

export class LogKeys implements KeySource {
  readonly #keys = new Map<PrincipalId, KeyHex>()
  /** The last key heard of those that begin with the same eight bytes. */
  readonly #heard = new Map<bigint, Uint8Array>()
  readonly #keep: (id: PrincipalId, key: WholeKey) => void

  constructor(keep: (id: PrincipalId, key: WholeKey) => void = () => undefined) { this.#keep = keep }

  /** What the store had: nothing is written again. */
  restore(keys: Iterable<WholeKey>): void {
    for (const key of keys) { const id = idOfKey(key); if (id !== null) this.#keys.set(id, bytesToHex(key[1]) as KeyHex) }
  }

  get = (id: string): KeyHex | null => this.#keys.get(id as PrincipalId) ?? null

  /** Those of `ids` that aren't here. */
  lacks(ids: Iterable<PrincipalId>): PrincipalId[] { return [...new Set(ids)].filter(id => !this.#keys.has(id)) }

  /** `add` for the key as an entry has it: most entries come from somebody who is known, so that costs a look and no hash. */
  learn(key: Uint8Array): void {
    if (key.length !== MLDSA65_PUBLIC_KEY_BYTES) return
    const at = new DataView(key.buffer, key.byteOffset, 8).getBigUint64(0), known = this.#heard.get(at)
    if (known !== undefined && equalBytes(known, key)) return
    this.#heard.set(at, key.slice())
    this.add(bytesToHex(key))
  }

  /** Keep the key of something whose signature held. Returns its id. */
  add(keyHex: string): PrincipalId {
    const id = principalOf(keyHex)
    if (!this.#keys.has(id) && keyHex.length === MLDSA65_PUBLIC_KEY_BYTES * 2) {
      this.#keys.set(id, keyHex as KeyHex)
      this.#keep(id, [KEY_SCHEME, hexToBytes(keyHex)])
    }
    return id
  }

  /** Keys that came with something not checked yet: they are here for that, and one stays only once it was added. */
  beside(sent: Iterable<WholeKey>): KeySource {
    const found = new Map<string, KeyHex>()
    for (const key of sent) { const id = idOfKey(key); if (id !== null) found.set(id, bytesToHex(key[1]) as KeyHex) }
    return { get: id => this.get(id) ?? found.get(id) ?? null }
  }

  /** Keep what was asked for by id, and nothing else that an answer holds. Returns how many came. */
  takeAnswer(asked: readonly PrincipalId[], answer: readonly WholeKey[]): number {
    const wanted = new Set(this.lacks(asked))
    let came = 0
    for (const key of answer) { const id = idOfKey(key); if (id !== null && wanted.delete(id)) { this.add(bytesToHex(key[1])); came += 1 } }
    return came
  }
}
