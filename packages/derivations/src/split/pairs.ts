/**
 * The keys that a seat has with each other seat, for one attempt: made of an ML-KEM-768 box from both sides, as the log's `pair-keys.ts` makes its own. Only the holder of a seat's key learns
 * what is in a box for it. So whoever has the key of a pair is one of the two, though nothing is signed.
 *
 * Anybody can send a box in another's name. It gives a key that the other doesn't have. So a key counts only when the other showed that it has it, and nothing is sealed under it before.
 */
import { bytesToHex, concatBytes, equalBytes } from '@chronolog/canonical'
import { hkdfSha256, hmacSha256Sync, hpkeReceiveExportBase, hpkeSendExportBase, MLKEM_ENCAPSULATED_KEY_BYTES, mlkemPublicKeyFromSeed } from '@chronolog/crypto'
import { tag } from './form.js'

const PROOF_BYTES = 32
/** So many boxes in one seat's name are kept until one is shown to be its own. */
const MOST_BOXES = 8
const EMPTY = new Uint8Array(0)

/** This seat's box for another one, and the secret in it. Both are on disk before the box leaves, so after a crash it is the same. */
export interface PairBox { readonly box: Uint8Array; readonly secret: Uint8Array }

const way = (context: Uint8Array, from: number, to: number): Uint8Array => concatBytes(tag('chronolog-split-pair/v1'), context, Uint8Array.of(from, to))

/** A box for each other seat. At this seat's own place it is empty. `keys` are the seats' ML-KEM-768 keys. */
export async function makePairBoxes(context: Uint8Array, place: number, keys: readonly Uint8Array[]): Promise<PairBox[]> {
  const out: PairBox[] = []
  for (const [to, key] of keys.entries()) {
    if (to === place) { out.push({ box: EMPTY, secret: EMPTY }); continue }
    const { encapsulatedKey, exportedSecret } = await hpkeSendExportBase(key, way(context, place, to), tag('pair'), 32)
    out.push({ box: encapsulatedKey, secret: exportedSecret })
  }
  return out
}

const wayKey = (pair: Uint8Array, from: number, to: number): Uint8Array => hkdfSha256(pair, EMPTY, concatBytes(tag('chronolog-split-way/v1'), Uint8Array.of(from, to)), 32)
const blindKey = (pair: Uint8Array, part: number): Uint8Array => hkdfSha256(pair, EMPTY, concatBytes(tag('chronolog-split-blind/v1'), Uint8Array.of(part)), 32)
const proofOf = (pair: Uint8Array, by: number): Uint8Array => hmacSha256Sync(pair, concatBytes(tag('chronolog-split-proof/v1'), Uint8Array.of(by)))

export class PairKeys {
  readonly #boxes = new Map<number, Map<string, Uint8Array>>()
  /** The keys that the others have too, by place. */
  readonly #sure = new Map<number, Uint8Array>()
  readonly #own: Uint8Array

  constructor(readonly context: Uint8Array, readonly place: number, readonly seats: readonly Uint8Array[], readonly secretKey: Uint8Array, readonly mine: readonly PairBox[]) {
    this.#own = mlkemPublicKeyFromSeed(secretKey)
    if (place < 0 || place >= seats.length || !equalBytes(this.#own, seats[place]!)) throw new TypeError('the secret key is not that of the place')
  }

  /** The key with each seat in the order of their places, empty where there is none yet, and at this seat's own. */
  get keys(): readonly Uint8Array[] { return this.seats.map((_, other) => this.#sure.get(other) ?? EMPTY) }
  /** Those that were made before a crash. */
  restore(keys: readonly Uint8Array[]): void { for (const [other, key] of keys.entries()) if (key.length > 0) this.#sure.set(other, key) }
  has(other: number): boolean { return this.#sure.has(other) }
  /** The key for what this seat seals to `other` (`out`), or for what comes from there (`in`). */
  way(other: number, direction: 'in' | 'out'): Uint8Array | undefined {
    const pair = this.#sure.get(other)
    return pair === undefined ? undefined : direction === 'out' ? wayKey(pair, this.place, other) : wayKey(pair, other, this.place)
  }
  /** 32 bytes that this seat and `other` alone have, for the part of the outputs that both of them hold (output.ts). */
  blind(other: number, part: number): Uint8Array | undefined {
    const pair = this.#sure.get(other)
    return pair === undefined ? undefined : blindKey(pair, part)
  }

  /** What to send `other`: this seat's box, and once it has a box of the other's, the proof that it has the key of both. */
  hello(other: number): Uint8Array {
    const newest = [...this.#boxes.get(other)?.values() ?? []].at(-1), key = this.#sure.get(other) ?? newest
    return concatBytes(this.mine[other]!.box, key === undefined ? EMPTY : proofOf(key, this.place))
  }

  /** What came in the name of `other`. */
  async take(other: number, hello: Uint8Array): Promise<void> {
    if (this.#sure.has(other) || (hello.length !== MLKEM_ENCAPSULATED_KEY_BYTES && hello.length !== MLKEM_ENCAPSULATED_KEY_BYTES + PROOF_BYTES)) return
    const box = hello.slice(0, MLKEM_ENCAPSULATED_KEY_BYTES), name = bytesToHex(box), proof = hello.subarray(MLKEM_ENCAPSULATED_KEY_BYTES)
    let boxes = this.#boxes.get(other)
    if (boxes === undefined) this.#boxes.set(other, boxes = new Map<string, Uint8Array>())
    const key = boxes.get(name) ?? await this.#keyOf(other, box)
    // The one that came last is the one that is answered
    boxes.delete(name)
    boxes.set(name, key)
    if (proof.length > 0 && equalBytes(proof, proofOf(key, other))) {
      this.#sure.set(other, key)
      this.#boxes.delete(other)
    } else if (boxes.size > MOST_BOXES) boxes.delete(boxes.keys().next().value!)
  }

  /** Both secrets, and bound to it both boxes and both seats' keys: two who don't mean the same ones have different keys. */
  async #keyOf(other: number, box: Uint8Array): Promise<Uint8Array> {
    const secret = await hpkeReceiveExportBase(this.secretKey, this.#own, box, way(this.context, other, this.place), tag('pair'), 32)
    const both = [{ place: this.place, ...this.mine[other]!, key: this.#own }, { place: other, box, secret, key: this.seats[other]! }].sort((a, b) => a.place - b.place)
    return hkdfSha256(concatBytes(...both.map(b => b.secret)), EMPTY, concatBytes(tag('chronolog-split-pair/v1'), this.context, ...both.flatMap(b => [Uint8Array.of(b.place), b.key, b.box])), 32)
  }
}
