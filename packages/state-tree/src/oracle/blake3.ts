/** BLAKE3's keyed hash, by a library. Digests are eight little-endian words. */
import { blake3 } from '@noble/hashes/blake3.js'

export type Digest = Int32Array

if (new Uint8Array(new Uint32Array([1]).buffer)[0] !== 1) throw new Error('STATE_TREE_BIG_ENDIAN: this host is not little-endian')

/** `keyed_hash(key, head ‖ bytes)`. */
export function hashBytes(key: Digest, bytes: Uint8Array, head?: Uint8Array): Digest {
  const hash = blake3.create({ key: digestBytes(key) })
  if (head !== undefined) hash.update(head)
  return digestOf(hash.update(bytes).digest())
}

/** `keyed_hash(key, left ‖ right)`: one step. */
export const hashPair = (key: Digest, left: Digest, right: Digest): Digest => hashBytes(key, digestBytes(right), digestBytes(left))

/** A digest's 32 bytes. */
export function digestBytes(digest: Digest): Uint8Array {
  return new Uint8Array(digest.buffer.slice(digest.byteOffset, digest.byteOffset + 32) as ArrayBuffer)
}

/** The digest `bytes` spell. */
export function digestOf(bytes: Uint8Array): Digest {
  if (bytes.length !== 32) throw new Error('STATE_TREE_DIGEST: a digest has 32 bytes')
  return new Int32Array(Uint8Array.from(bytes).buffer)
}

export function sameDigest(a: Digest, b: Digest): boolean {
  for (let i = 0; i < 8; i++) if (a[i] !== b[i]) return false
  return true
}
