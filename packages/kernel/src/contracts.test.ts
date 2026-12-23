import { describe, expect, it } from 'vitest'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  computeFactId,
  computeIntentId,
  signFact,
  type FactPart,
  type UnsignedFact,
} from './codec.js'

const LOG_ID = 'a'.repeat(64)

describe('semantic intent identity', () => {
  it('keeps computeIntentId invariant across hedged signatures and added/removed optional evidence parts', () => {
    const seed = new Uint8Array(32).fill(7)
    const keys = { seed, publicKey: mldsa65PublicKeyFromSeedSync(seed) }
    const basePart: FactPart = {
      kind: 'command',
      topic: 'proc/alice/1',
      command: 'run',
      input: { argv: ['echo', 'hi'] },
    }
    const unsignedBase: UnsignedFact = {
      v: 1,
      author: keys.publicKey,
      authorTime: 1_700_000_000_000,
      target: { kind: 'log', logId: LOG_ID },
      label: 'public',
      parts: [basePart],
      nonce: new Uint8Array([1, 2, 3, 4]),
    }

    const signed1 = signFact(unsignedBase, keys.seed)
    const signed2 = signFact(unsignedBase, keys.seed)
    const claimPart: FactPart = {
      kind: 'assertion',
      relation: 'claim',
      tuple: ['execution', 'b'.repeat(64), 'c'.repeat(64), 10, 'wasi-proc-v1', null, null],
    }
    const challengePart: FactPart = {
      kind: 'assertion',
      relation: 'challenge',
      tuple: ['b'.repeat(64), 'd'.repeat(64), 'c'.repeat(64), 'e'.repeat(64), 42],
    }
    const signedWithEvidence = signFact(
      { ...unsignedBase, parts: [basePart, claimPart, challengePart] },
      keys.seed,
    )

    // Hedged ML-DSA-65 signatures & added evidence change factId, never intentId
    expect(computeFactId(signed1)).not.toBe(computeFactId(signedWithEvidence))
    expect(computeIntentId(unsignedBase)).toBe(computeIntentId(signed1))
    expect(computeIntentId(signed1)).toBe(computeIntentId(signed2))
    expect(computeIntentId(signed1)).toBe(computeIntentId(signedWithEvidence))

    // Changing any semantic field changes intentId
    const modifiedInput: UnsignedFact = {
      ...unsignedBase,
      parts: [{ ...basePart, input: { argv: ['echo', 'bye'] } }],
    }
    expect(computeIntentId(modifiedInput)).not.toBe(computeIntentId(unsignedBase))
  })
})
