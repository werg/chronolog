import { describe, expect, it } from 'vitest'
import { perfCounters, sha256Sync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { encodeKernelCbor } from './cbor-helper.js'
import { computeFactId, decodeSignedFact, encodeSignedFact, signFact, signFactBatch, verifySignedFact, type SignedFact, type UnsignedFact } from './codec.js'
import { decodeFactBatchProof, encodeFactBatchProof, factBatchPath, factBatchRoot, factBatchRootFromPath } from './fact-batch.js'

const seed = new Uint8Array(32).fill(7)
const otherSeed = new Uint8Array(32).fill(8)
const author = mldsa65PublicKeyFromSeedSync(seed)
const LOG = 'ab'.repeat(32)
const fact = (n: number, by = author): UnsignedFact => ({
  v: 1, author: by, authorTime: 1_000 + n, target: { kind: 'log', logId: LOG }, label: 'public',
  parts: [{ kind: 'command', topic: 'notes', command: 'put', input: { n } }], nonce: new Uint8Array(12).fill(n),
})
const verifies = () => perfCounters()['mldsa65.verify'] ?? 0
const signs = () => perfCounters()['mldsa65.sign'] ?? 0
const reencoded = (f: SignedFact) => decodeSignedFact(encodeSignedFact(f))

describe('batch-signed facts', () => {
  it('RFC 6962 paths take every leaf to the root, and only to it', () => {
    for (let n = 1; n <= 17; n++) {
      const leaves = Array.from({ length: n }, (_, i) => sha256Sync(Uint8Array.of(n, i)))
      const root = factBatchRoot(leaves)
      for (let i = 0; i < n; i++) {
        const path = factBatchPath(leaves, i)
        expect(factBatchRootFromPath(leaves[i]!, i, n, path)).toEqual(root)
        if (n > 1) {
          expect(factBatchRootFromPath(leaves[i]!, (i + 1) % n, n, path)).not.toEqual(root)
          expect(factBatchRootFromPath(leaves[i]!, i, n, path.slice(1))).not.toEqual(root)
          expect(factBatchRootFromPath(leaves[i]!, i, n, [...path, root])).toBeNull()
        }
      }
    }
  })

  it('one signature covers the batch: each fact verifies and is re-shared alone, the root is verified once', () => {
    const unsigned = Array.from({ length: 8 }, (_, i) => fact(i))
    const before = signs()
    const batch = signFactBatch(unsigned, seed)
    expect(signs() - before).toBe(1)
    // A lone write is a plain signature
    expect(signFactBatch([fact(99)], seed)[0]!.signature.length).toBe(3309)
    const ids = new Set(batch.map(computeFactId))
    expect(ids.size).toBe(8)
    const start = verifies()
    for (const f of batch) {
      // Alone, from its own bytes: what a peer that got just this fact holds
      const alone = reencoded(f)
      expect(computeFactId(alone)).toBe(computeFactId(f))
      expect(verifySignedFact(alone)).toBe(true)
    }
    expect(verifies() - start).toBe(1)
    const proof = decodeFactBatchProof(batch[5]!.signature)!
    expect(proof).toMatchObject({ count: 8, index: 5 })
    expect(proof.path).toHaveLength(3)
    // Each fact's proof is about 100 bytes more than a plain signature
    expect(batch[5]!.signature.length - 3309).toBeLessThan(120)
  })

  it('a changed payload, path, index, count or signature, another author or another batch, is refused', () => {
    const batch = signFactBatch([fact(1), fact(2), fact(3), fact(4), fact(5)], seed)
    const other = signFactBatch([fact(6), fact(7)], seed)
    const f = batch[2]!
    const proof = decodeFactBatchProof(f.signature)!
    const withProof = (p: Partial<typeof proof>): SignedFact => ({ ...f, signature: encodeFactBatchProof({ ...proof, ...p }) })
    const flipped = (b: Uint8Array) => { const c = b.slice(); c[0]! ^= 1; return c }
    expect(verifySignedFact(f)).toBe(true)
    expect(verifySignedFact({ ...f, authorTime: (f.authorTime ?? 0) + 1 })).toBe(false)
    expect(verifySignedFact(withProof({ path: [flipped(proof.path[0]!), ...proof.path.slice(1)] }))).toBe(false)
    expect(verifySignedFact(withProof({ index: 3 }))).toBe(false)
    expect(verifySignedFact(withProof({ count: 6 }))).toBe(false)
    expect(verifySignedFact(withProof({ signature: flipped(proof.signature) }))).toBe(false)
    expect(verifySignedFact({ ...f, author: mldsa65PublicKeyFromSeedSync(otherSeed) })).toBe(false)
    // Another batch's proof, same author, same index
    expect(verifySignedFact({ ...batch[1]!, signature: other[1]!.signature })).toBe(false)
    // A fact of the batch under a plain signature of another fact
    expect(verifySignedFact({ ...f, signature: signFact(fact(9), seed).signature })).toBe(false)
  })

  it('only a canonical proof of a batch of 2 to 1024 is a signature field', () => {
    const f = signFactBatch([fact(1), fact(2), fact(3)], seed)[0]!
    const proof = decodeFactBatchProof(f.signature)!
    const raw = (v: unknown): SignedFact => ({ ...f, signature: encodeKernelCbor(v) })
    expect(() => encodeSignedFact(raw([1, 3, 0, [...proof.path], proof.signature]))).not.toThrow()
    for (const bad of [
      [2, 3, 0, [...proof.path], proof.signature],
      [1, 1, 0, [], proof.signature],
      [1, 1025, 0, [...proof.path], proof.signature],
      [1, 3, 3, [...proof.path], proof.signature],
      [1, 3, 0, [...proof.path], proof.signature.subarray(1)],
      [1, 3, 0, [proof.path[0]!.subarray(1)], proof.signature],
      [1, 3, 0, Array.from({ length: 11 }, () => proof.path[0]!), proof.signature],
      [1, 3, 0, [...proof.path], proof.signature, 0],
    ]) expect(() => encodeSignedFact(raw(bad)), JSON.stringify(bad.slice(0, 3))).toThrow(/signature/u)
    // A non-minimal integer: the same proof in other bytes is not this fact's signature field
    const loose = f.signature.slice()
    const noncanonical = new Uint8Array([loose[0]!, 0x01, 0x18, 0x03, ...loose.subarray(3)])
    expect(decodeFactBatchProof(noncanonical)).toBeNull()
    expect(() => signFactBatch([fact(1), fact(2, mldsa65PublicKeyFromSeedSync(otherSeed))], seed)).toThrow(/one author/u)
  })
})
