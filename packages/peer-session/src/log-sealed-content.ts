/**
 * Content that a private domain's programs wrote, for others who read the domain. Its state names it by its own hash, and nobody but the readers may have it, so
 * the service keeps each node sealed under another hash. The part of the state that names it leads to its copy (domain-tree.ts), and each copy to those below.
 * The nodes of batch programs' topics are sealed in the same way (topic-nodes.ts). This is what a page always has of it; the rest is private-content.ts.
 */
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hkdfSha256 } from '@chronolog/crypto'
import type { StateKey } from './domain-tree.js'

const NONCE = new Uint8Array(12)
const EPOCH = 32, HEAD = EPOCH + 32
const keyBy = (key: StateKey, tag: Uint8Array): Uint8Array => hkdfSha256(key.seal, tag, utf8('sealed'), 32)

/**
 * `body` for the readers of a private domain alone:
 *
 *     the name of the key's epoch (32) ‖ a tag (32) ‖ the body under AES-256-GCM
 *
 * The tag follows from the key and the body, and what the body is sealed with from the tag. So nothing ever seals two bodies, and the same one is the same on every
 * device. Whoever holds the group's keys can open it by itself, also after a new epoch.
 */
export function sealBody(key: StateKey, body: Uint8Array): Uint8Array {
  const tag = hkdfSha256(key.seal, sha256Sync(body), utf8('tag'), 32), sealed = aes256GcmSealSync(keyBy(key, tag), NONCE, new Uint8Array(), body), out = new Uint8Array(HEAD + sealed.length)
  out.set(hexToBytes(key.name))
  out.set(tag, EPOCH)
  out.set(sealed, HEAD)
  return out
}
/** The epoch that something sealed names. Its number could still change, when one that came before it is heard of later. */
export const sealedEpoch = (bytes: Uint8Array): string => bytes.length < HEAD ? '' : bytesToHex(bytes.subarray(0, EPOCH))
/** Throws if it isn't sealed under `key`. */
export const openBody = (key: StateKey, bytes: Uint8Array): Uint8Array => aes256GcmOpenSync(keyBy(key, bytes.subarray(EPOCH, HEAD)), NONCE, new Uint8Array(), bytes.subarray(HEAD))

/** An object of its own each time that somebody says it: a copy that was made again is told from the one before (`onlyKept`). */
type Place = { readonly at: string }
/** So many places of copies that went are kept. */
const BEFORE = 100_000

/**
 * Where the content lies that the private states of one domain name, by its own hash: sealed under another, or in the clear under its own. One for all epochs of
 * a domain, since a copy stays good for its readers when a new key comes.
 *
 * `sure`: a state says so, or this device made the copy or opened it. The rest somebody wrote who sealed what names it, and that shows once it is opened.
 */
export class ContentPlaces {
  readonly #sure = new Map<string, Place>()
  readonly #heard = new Map<string, Place>()
  /** Where copies were that no state of this device names any more, so it has none itself. */
  readonly #before = new Map<string, string>()
  /** Those whose own names nobody looked at yet: the sealed ones, and the open ones. */
  readonly #sealed: string[] = []
  readonly #open: string[] = []

  /** The maps of content that opened states name, the newest last (`lookUp`). */
  readonly maps = new Set<string>()

  sure(hash: string): string | undefined { return this.#sure.get(hash)?.at }
  find(hash: string): string | undefined { return (this.#sure.get(hash) ?? this.#heard.get(hash))?.at }
  /** Where it lay before, for what isn't here itself: whoever wrote it may still name it so. */
  before(hash: string): string | undefined { return this.#before.get(hash) }
  /** `read`: copies whose own names are told or heard as well, as of those made here. Nobody has to open them to look. */
  tell(places: Iterable<readonly [string, string]>, read?: Iterable<string>): void {
    const looked = new Set(read)
    for (const [hash, at] of places) {
      if (!looked.has(at)) this.#later(hash, at)
      this.#sure.set(hash, { at })
      this.#heard.delete(hash)
    }
  }
  hear(places: Iterable<readonly [string, string]>): void {
    for (const [hash, at] of places) if (this.find(hash) === undefined) { this.#later(hash, at); this.#heard.set(hash, { at }) }
  }
  #later(hash: string, at: string): void { if (this.find(hash) !== at) (hash === at ? this.#open : this.#sealed).push(hash) }

  /** Some whose names were not looked at yet, each once: `open` for those in the clear. */
  unread(open: boolean, most = 256): readonly (readonly [hash: string, at: string])[] {
    return (open ? this.#open : this.#sealed).splice(0, most).flatMap(hash => { const at = this.find(hash); return at === undefined || (at === hash) !== open ? [] : [[hash, at] as const] })
  }

  /** Those that couldn't be read, for another time. */
  later(items: readonly (readonly [hash: string, at: string])[]): void { for (const [hash] of items) this.#sealed.push(hash) }

  /** From here on this device has no sealed copies but those the answer is told, and those told again since. */
  onlyKept(): (kept: ReadonlySet<string>) => void {
    const before = [this.#sure, this.#heard].map(places => [places, [...places].filter(([hash, { at }]) => at !== hash)] as const)
    return kept => {
      for (const [places, all] of before) for (const [hash, place] of all) if (!kept.has(place.at) && places.get(hash) === place) { places.delete(hash); this.#before.delete(hash); this.#before.set(hash, place.at) }
      for (const hash of this.#before.keys()) { if (this.#before.size <= BEFORE) break; this.#before.delete(hash) }
    }
  }
}
