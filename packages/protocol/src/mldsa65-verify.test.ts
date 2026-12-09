import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { describe, expect, it } from 'vitest'
import { clearMLDSA65KeyCache, verifyMLDSA65Cached } from './mldsa65-verify.js'

/** The cached verifier accepts and refuses exactly what noble's `ml_dsa65.verify` does. */
describe('ML-DSA-65 verification with per-key work cached', () => {
  const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n))
  const context = new TextEncoder().encode('chronolog test context')
  const same = (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, ctx = context) => {
    let noble: boolean | 'throws'
    let cached: boolean | 'throws'
    try { noble = ml_dsa65.verify(sig, msg, pk, { context: ctx }) } catch { noble = 'throws' }
    try { cached = verifyMLDSA65Cached(sig, msg, pk, ctx) } catch { cached = 'throws' }
    expect(cached).toBe(noble)
    return noble
  }

  it('agrees with noble on valid, altered and malformed inputs', () => {
    const keys = Array.from({ length: 6 }, () => ml_dsa65.keygen(rand(32)))
    let valid = 0, refused = 0
    for (let round = 0; round < 40; round++) {
      const { publicKey, secretKey } = keys[round % keys.length]!
      const msg = rand(1 + (round * 37) % 700)
      const sig = ml_dsa65.sign(msg, secretKey, { context })
      if (same(sig, msg, publicKey) === true) valid++
      // Another key, another message, another context
      expect(same(sig, msg, keys[(round + 1) % keys.length]!.publicKey)).toBe(false)
      const other = msg.slice(); other[round % other.length] = other[round % other.length]! ^ 1
      expect(same(sig, other, publicKey)).toBe(false)
      expect(same(sig, msg, publicKey, new Uint8Array(0))).toBe(false)
      // One bit of the signature changed: in c~, in z, in the hint
      for (const at of [round % 48, 48 + (round * 97) % 3200, sig.length - 1 - (round % 61)]) {
        const bad = sig.slice(); bad[at] = bad[at]! ^ (1 << (round % 8))
        if (same(bad, msg, publicKey) === false) refused++
      }
      // Random bytes as a signature; truncated and empty ones
      same(rand(sig.length), msg, publicKey)
      same(sig.subarray(0, sig.length - 1), msg, publicKey)
      same(new Uint8Array(0), msg, publicKey)
      // A changed key (the cache must not answer for it)
      const pk2 = publicKey.slice(); pk2[100 + round] = pk2[100 + round]! ^ 4
      same(sig, msg, pk2)
    }
    expect(valid).toBe(40)
    expect(refused).toBe(120)
    // Malformed keys and an overlong context throw on both
    same(new Uint8Array(10), new Uint8Array(1), keys[0]!.publicKey.subarray(1))
    same(ml_dsa65.sign(new Uint8Array(1), keys[0]!.secretKey), new Uint8Array(1), keys[0]!.publicKey, new Uint8Array(256))
  })

  it('a hint whose counts run past omega, or out of order, is refused as noble refuses it', () => {
    const { publicKey, secretKey } = ml_dsa65.keygen(rand(32))
    const msg = rand(64)
    const sig = ml_dsa65.sign(msg, secretKey, { context })
    const hintAt = sig.length - (55 + 6)
    for (let i = 0; i < 61; i++) {
      for (const v of [0, 1, 54, 55, 56, 255]) {
        const bad = sig.slice(); bad[hintAt + i] = v
        same(bad, msg, publicKey)
      }
    }
    clearMLDSA65KeyCache()
    expect(same(sig, msg, publicKey)).toBe(true)
  })
})
