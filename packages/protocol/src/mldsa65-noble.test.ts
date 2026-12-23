import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { shake256 } from '@noble/hashes/sha3.js'
import { describe, expect, it } from 'vitest'
import { mldsa65ForgetKeys, mldsa65KeyExpansions, mldsa65PublicKey, mldsa65Sign, mldsa65Verify, mldsa65VerifyMu } from './mldsa65.js'
import { SIGNING_CONTEXT, clearMLDSA65Memo, destroySigningPrivateKey, importSigningPrivateKey, signMLDSA65Sync, verifyMLDSA65Sync } from './primitives.js'
import { utf8 } from './bytes.js'

/**
 * The wasm implementation (RustCrypto ml-dsa, `mldsa65.ts`) against an independent one, noble
 * post-quantum 0.7.1 (test-only): equal keys, byte-equal signatures for equal randomness, and the
 * same answer on valid, altered and malformed inputs. Inputs come from a seeded generator: a failure
 * names its seed (`CHRONOLOG_MLDSA_DIFF_SEED` reruns it).
 */
const SEED = process.env.CHRONOLOG_MLDSA_DIFF_SEED ?? 'chronolog-mldsa-noble-v1'
function generator(label: string) {
  let counter = 0
  return (n: number): Uint8Array => shake256(utf8(`${SEED}/${label}/${counter++}`), { dkLen: n })
}
const context = utf8(SIGNING_CONTEXT)
function nobleVerify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, ctx = context): boolean {
  try { return ml_dsa65.verify(sig, msg, pk, { context: ctx }) } catch { return false }
}

describe(`ML-DSA-65 wasm against noble (seed ${SEED})`, () => {
  it('derives the same keys and the same signatures from the same randomness, both ways verifiable', () => {
    const rand = generator('sign')
    for (let i = 0; i < 12; i++) {
      const seed = i === 0 ? new Uint8Array(32) : rand(32)
      const noble = ml_dsa65.keygen(seed)
      expect(mldsa65PublicKey(seed)).toEqual(noble.publicKey)
      const msg = rand(i * 211), rnd = rand(32), ctx = i % 3 === 0 ? context : rand(i * 21 % 256)
      const ours = mldsa65Sign(seed, msg, ctx, rnd)
      expect(ours).toEqual(ml_dsa65.sign(msg, noble.secretKey, { context: ctx, extraEntropy: rnd }))
      expect(mldsa65Verify(noble.publicKey, msg, ours, ctx)).toBe(true)
      const theirs = ml_dsa65.sign(msg, noble.secretKey, { context: ctx })
      expect(mldsa65Verify(noble.publicKey, msg, theirs, ctx)).toBe(true)
      expect(nobleVerify(theirs, msg, noble.publicKey, ctx)).toBe(true)
    }
  })

  it('agrees on 600 altered signatures (any bit, hint bytes, hint counters, z high bits)', () => {
    const rand = generator('altered')
    let accepted = 0, refused = 0
    for (let k = 0; k < 6; k++) {
      const seed = rand(32), noble = ml_dsa65.keygen(seed)
      const msg = rand(200)
      const sig = ml_dsa65.sign(msg, noble.secretKey, { context, extraEntropy: rand(32) })
      for (let i = 0; i < 100; i++) {
        const s = sig.slice(), [a, b] = rand(2) as unknown as [number, number], at = (a << 8 | b)
        const mode = i % 4
        if (mode === 0) s[at % s.length]! ^= 1 << (i % 8)
        else if (mode === 1) s[s.length - 61 + at % 61] = b // the hint
        else if (mode === 2) s[s.length - 1 - at % 6] = b % 60 // the hint's per-row counts
        else s[48 + at % 3200]! ^= 0x80 // z, past its norm bound
        const theirs = nobleVerify(s, msg, noble.publicKey)
        expect(mldsa65Verify(noble.publicKey, msg, s, context), `key ${k} alteration ${i}`).toBe(theirs)
        if (theirs) accepted++; else refused++
      }
    }
    // An alteration both accept leaves the encoded signature meaning the same thing (a hint byte past its count)
    expect(accepted + refused).toBe(600)
    expect(refused).toBeGreaterThan(590)
  })

  it('agrees on every hint byte value class, other keys, messages and contexts, and malformed input', () => {
    const rand = generator('malformed')
    const seed = rand(32), noble = ml_dsa65.keygen(seed), other = ml_dsa65.keygen(rand(32))
    const msg = rand(64), sig = ml_dsa65.sign(msg, noble.secretKey, { context })
    const hintAt = sig.length - 61
    for (let i = 0; i < 61; i++) {
      for (const v of [0, 1, 54, 55, 56, 255]) {
        const bad = sig.slice(); bad[hintAt + i] = v
        expect(mldsa65Verify(noble.publicKey, msg, bad, context), `hint byte ${i} = ${v}`).toBe(nobleVerify(bad, msg, noble.publicKey))
      }
    }
    const changed = msg.slice(); changed[3]! ^= 1
    const changedKey = noble.publicKey.slice(); changedKey[100]! ^= 4
    for (const [pk, m, s, ctx] of [
      [other.publicKey, msg, sig, context], [noble.publicKey, changed, sig, context], [changedKey, msg, sig, context],
      [noble.publicKey, msg, sig, new Uint8Array(0)], [noble.publicKey, msg, sig, new Uint8Array(256)],
      [noble.publicKey, msg, rand(sig.length), context], [noble.publicKey, msg, sig.subarray(1), context],
      [noble.publicKey, msg, new Uint8Array(0), context], [noble.publicKey.subarray(1), msg, sig, context],
    ] as const) {
      expect(mldsa65Verify(pk, m, s, ctx)).toBe(false)
      expect(nobleVerify(s, m, pk, ctx)).toBe(false)
    }
    // Forgetting the cached keys changes no answer
    mldsa65ForgetKeys()
    expect(mldsa65Verify(noble.publicKey, msg, sig, context)).toBe(true)
  })

  it('verifies an external µ as noble does', () => {
    const rand = generator('mu')
    const noble = ml_dsa65.keygen(rand(32)), msg = rand(90)
    const tr = shake256(noble.publicKey, { dkLen: 64 })
    const mu = shake256(new Uint8Array([...tr, 0, context.length, ...context, ...msg]), { dkLen: 64 })
    const sig = ml_dsa65.sign(msg, noble.secretKey, { context })
    expect(mldsa65VerifyMu(noble.publicKey, mu, sig)).toBe(true)
    expect(ml_dsa65.internal.verify(sig, mu, noble.publicKey, { externalMu: true })).toBe(true)
    const otherMu = mu.slice(); otherMu[0]! ^= 1
    expect(mldsa65VerifyMu(noble.publicKey, otherMu, sig)).toBe(false)
    expect(mldsa65VerifyMu(noble.publicKey, mu.subarray(1), sig)).toBe(false)
  })

  it('streams messages larger than one chunk', () => {
    const rand = generator('large')
    const seed = rand(32), noble = ml_dsa65.keygen(seed)
    const msg = rand(200_000)
    const sig = signMLDSA65Sync(seed, msg)
    expect(nobleVerify(sig, msg, noble.publicKey)).toBe(true)
    clearMLDSA65Memo()
    expect(verifyMLDSA65Sync(noble.publicKey, msg, sig)).toBe(true)
    const changed = msg.slice(); changed[150_000]! ^= 1
    expect(verifyMLDSA65Sync(noble.publicKey, changed, sig)).toBe(false)
  })
})

describe('ML-DSA-65 signing keys held by the module', () => {
  it('destroying a key handle drops its expanded key from the module; signing again with the seed expands it anew', async () => {
    const seed = generator('destroy')(32)
    const handle = await importSigningPrivateKey(seed)
    handle.sign(utf8('first'))
    const held = mldsa65KeyExpansions()
    handle.sign(utf8('second'))
    expect(mldsa65KeyExpansions()).toBe(held)
    destroySigningPrivateKey(handle)
    signMLDSA65Sync(seed, utf8('third'))
    expect(mldsa65KeyExpansions()).toBe(held + 1)
  })
})
