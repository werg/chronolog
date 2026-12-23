/**
 * A member's two secrets in one log, 32 random bytes each, that all devices of a person hold and nobody else
 * (docs/AUTHORITY_MODEL.md §2.10). One is made anew when a device leaves. The other stays, so that what was done
 * once is known as done for good. The log gets the digest of each and makes one commitment of them, so it knows that the second is still the same. Whoever holds the secret can show that
 * some seat with a right is theirs without saying which, and each purpose gives them one mark.
 * They are uses of the state tree's hash with keys of their own (docs/STATE_TREE.md §8.1).
 */
import { blake3Key, blake3Keyed, blake3Sync, utf8, type Blake3Key } from '@chronolog/canonical'

type Use = 'commitment' | 'changing' | 'lasting' | 'vacant' | 'tag'
const keys = new Map<Use, Blake3Key>()

/** Made with its first use: a page's tab starts without any of this. */
function keyOf(use: Use): Blake3Key {
  let key = keys.get(use)
  if (key === undefined) keys.set(use, key = blake3Key(blake3Sync(utf8(`chronolog/state-tree/v1/${use}`))))
  return key
}

function pair(use: Use, left: Uint8Array, right: Uint8Array): Uint8Array {
  if (left.length !== 32 || right.length !== 32) throw new Error('MEMBER_SECRET: 32 bytes each')
  const block = new Uint8Array(64)
  block.set(left)
  block.set(right, 32)
  return blake3Keyed(keyOf(use), block)
}

function digest(use: Use, secret: Uint8Array): Uint8Array {
  if (secret.length !== 32) throw new Error('MEMBER_SECRET: a secret has 32 bytes')
  return blake3Keyed(keyOf(use), secret)
}

/** What the log gets of the secret that changes, and of the one that stays. */
export const memberChanging = (secret: Uint8Array): Uint8Array => digest('changing', secret)
export const memberLasting = (stays: Uint8Array): Uint8Array => digest('lasting', stays)

/** What stands in a seat for the secrets its person holds, from the digests of both. */
export const memberCommitment = (changing: Uint8Array, lasting: Uint8Array): Uint8Array => pair('commitment', changing, lasting)

/**
 * What stands in a seat where no secret counts: made from what stood there before (32 zeros: nothing)
 * and the id of the fact that writes it, so every replica has the same bytes, nobody outside can
 * try them out, and no secret is known that leads to them.
 */
export const vacantSeat = (before: Uint8Array, factId: Uint8Array): Uint8Array => pair('vacant', before, factId)

/**
 * The mark a member leaves for one purpose; `purpose` is the hash of the log and the purpose, of which 28 bytes go in. The number of their
 * seat is in it, so that somebody who got hold of another person's secret and names its digest in their own seat makes no mark of that person.
 */
export function memberTag(secret: Uint8Array, purpose: Uint8Array, seat: number): Uint8Array {
  if (purpose.length !== 32 || !Number.isInteger(seat) || seat < 0 || seat > 0xffff_ffff) throw new Error('MEMBER_SECRET: a purpose of 32 bytes and the number of a seat')
  const place = Uint8Array.from(purpose)
  new DataView(place.buffer).setUint32(28, seat, true)
  return pair('tag', secret, place)
}
