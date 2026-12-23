/**
 * A member's two secrets in one log, 32 random bytes each, that all devices of a person hold and nobody else
 * (docs/AUTHORITY_MODEL.md §12). One is made anew when a device leaves. The other stays, so that what was done
 * once is known as done for good. The log has only one commitment to both. Whoever holds the secret can show that
 * some seat with a right is theirs without saying which, and each purpose gives them one mark.
 * They are uses of the state tree's hash with keys of their own (docs/STATE_TREE.md §8.1).
 */
import { blake3 } from '@noble/hashes/blake3'

const use = (name: string): Uint8Array => blake3(new TextEncoder().encode(`chronolog/state-tree/v1/${name}`))
const KEYS = { commitment: use('commitment'), lasting: use('lasting'), vacant: use('vacant'), tag: use('tag') }

function pair(key: Uint8Array, left: Uint8Array, right: Uint8Array): Uint8Array {
  if (left.length !== 32 || right.length !== 32) throw new Error('MEMBER_SECRET: 32 bytes each')
  const block = new Uint8Array(64)
  block.set(left)
  block.set(right, 32)
  return blake3(block, { key })
}

/** What a commitment has of the secret that stays. */
export function memberLasting(stays: Uint8Array): Uint8Array {
  if (stays.length !== 32) throw new Error('MEMBER_SECRET: a secret has 32 bytes')
  return blake3(stays, { key: KEYS.lasting })
}

/** What stands in a seat for the secrets its person holds. */
export const memberCommitment = (secret: Uint8Array, stays: Uint8Array): Uint8Array => pair(KEYS.commitment, secret, memberLasting(stays))

/**
 * What stands in a seat where no secret counts: made from what stood there before (32 zeros: nothing)
 * and the id of the fact that writes it, so every replica has the same bytes, nobody outside can
 * try them out, and no secret is known that leads to them.
 */
export const vacantSeat = (before: Uint8Array, factId: Uint8Array): Uint8Array => pair(KEYS.vacant, before, factId)

/** The mark a member leaves for one purpose; `purpose` is the hash of the log and the purpose. */
export const memberTag = (secret: Uint8Array, purpose: Uint8Array): Uint8Array => pair(KEYS.tag, secret, purpose)
