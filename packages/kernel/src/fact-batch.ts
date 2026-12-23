/**
 * Batch-signed facts (docs/PQC_AT_SCALE.md): one ML-DSA-65 signature over the Merkle root of
 * an author's batch of facts, in place of one per fact. Each fact keeps its whole signed payload and
 * carries, in its `signature` field, a batch proof: the batch size, its index, its inclusion path
 * and the root's signature. It verifies alone and is re-shared alone; the root's signature is the
 * same bytes in every fact of the batch, so the verification memo checks it once.
 *
 *   leaf  = SHA-256(0x00 ‖ 'chronolog/fact/v1' ‖ payload)        (RFC 6962 tree hashing)
 *   node  = SHA-256(0x01 ‖ left ‖ right)
 *   root signature over  'chronolog/fact-batch/v1' ‖ u32be(count) ‖ root
 *   proof = kernel CBOR [1, count, index, path (32-byte siblings, leaf to root), signature]
 *
 * A batch has 2 to `MAX_FACT_BATCH` facts: one fact alone is signed as before. The fact id stays
 * SHA-256 of the payload and the `signature` field, so a fact's id names its proof too.
 */
import { createSha256, utf8 } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from './cbor-helper.js'

export const MAX_FACT_BATCH = 1024
const MLDSA65_SIGNATURE_BYTES = 3309
const FACT_DOMAIN = utf8('chronolog/fact/v1')
const FACT_BATCH_DOMAIN = utf8('chronolog/fact-batch/v1')
const HASH_BYTES = 32
/** Siblings a path holds at most (⌈log₂ MAX_FACT_BATCH⌉). */
const MAX_PATH = 10

export interface FactBatchProof {
  readonly count: number
  readonly index: number
  /** Sibling hashes from the leaf up. */
  readonly path: readonly Uint8Array[]
  /** The root's ML-DSA-65 signature. */
  readonly signature: Uint8Array
}

/** A fact's leaf: its signed payload, domain-tagged as a single fact's signed message is. */
export function factBatchLeaf(payload: Uint8Array): Uint8Array {
  return createSha256().update(Uint8Array.of(0)).update(FACT_DOMAIN).update(payload).digest()
}

function node(left: Uint8Array, right: Uint8Array): Uint8Array {
  return createSha256().update(Uint8Array.of(1)).update(left).update(right).digest()
}

/** The largest power of two below `n` (n ≥ 2). */
function split(n: number): number {
  let k = 1
  while (k * 2 < n) k *= 2
  return k
}

/** RFC 6962 `MTH`. */
export function factBatchRoot(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length === 1) return leaves[0]!
  const k = split(leaves.length)
  return node(factBatchRoot(leaves.slice(0, k)), factBatchRoot(leaves.slice(k)))
}

/** RFC 6962 `PATH(m, D[n])`, leaf to root. */
export function factBatchPath(leaves: readonly Uint8Array[], index: number): Uint8Array[] {
  if (leaves.length <= 1) return []
  const k = split(leaves.length)
  return index < k
    ? [...factBatchPath(leaves.slice(0, k), index), factBatchRoot(leaves.slice(k))]
    : [...factBatchPath(leaves.slice(k), index - k), factBatchRoot(leaves.slice(0, k))]
}

/** The root a path proves for `leaf` at `index` of `count` (RFC 9162 §2.1.3.2), or null when the path does not fit. */
export function factBatchRootFromPath(leaf: Uint8Array, index: number, count: number, path: readonly Uint8Array[]): Uint8Array | null {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(count) || index < 0 || index >= count) return null
  let fn = index
  let sn = count - 1
  let r = leaf
  for (const p of path) {
    if (sn === 0) return null
    if ((fn & 1) === 1 || fn === sn) {
      r = node(p, r)
      if ((fn & 1) === 0) while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1 }
    } else r = node(r, p)
    fn >>= 1
    sn >>= 1
  }
  return sn === 0 ? r : null
}

/** What the root's signature signs. */
export function factBatchMessage(count: number, root: Uint8Array): Uint8Array {
  const out = new Uint8Array(FACT_BATCH_DOMAIN.length + 4 + root.length)
  out.set(FACT_BATCH_DOMAIN)
  new DataView(out.buffer).setUint32(FACT_BATCH_DOMAIN.length, count)
  out.set(root, FACT_BATCH_DOMAIN.length + 4)
  return out
}

export function encodeFactBatchProof(proof: FactBatchProof): Uint8Array {
  return encodeKernelCbor([1, proof.count, proof.index, [...proof.path], proof.signature])
}

/** A batch proof in canonical form, or null for any other bytes (a plain signature included). */
export function decodeFactBatchProof(bytes: Uint8Array): FactBatchProof | null {
  if (!(bytes instanceof Uint8Array) || bytes.length === MLDSA65_SIGNATURE_BYTES || bytes.length > MLDSA65_SIGNATURE_BYTES + 32 + (HASH_BYTES + 2) * MAX_PATH) return null
  let value: unknown
  try { value = decodeKernelCbor(bytes) } catch (error) {
    throwHostFault(error)
    return null
  }
  if (!Array.isArray(value) || value.length !== 5 || value[0] !== 1) return null
  const [, count, index, path, signature] = value as [unknown, unknown, unknown, unknown, unknown]
  if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 2 || count > MAX_FACT_BATCH) return null
  if (typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0 || index >= count) return null
  if (!Array.isArray(path) || path.length > MAX_PATH || !path.every(p => p instanceof Uint8Array && p.length === HASH_BYTES)) return null
  if (!(signature instanceof Uint8Array) || signature.length !== MLDSA65_SIGNATURE_BYTES) return null
  // Kernel CBOR decodes canonical bytes only: one encoding per proof, as the fact id hashes it
  return { count, index, path: path as Uint8Array[], signature }
}
