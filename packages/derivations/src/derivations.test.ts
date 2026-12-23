import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeDerivationHash, type DerivationRecord } from '@chronolog/kernel'
import {
  evaluateClaimFacts,
  extractClaimAssertions,
  signClaimFact,
} from './derivations.js'

function makeIdentity(tag: string): { seed: Uint8Array; pub: Uint8Array; hex: string } {
  const seed = sha256Sync(utf8(`drv-seed:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

describe('@chronolog/derivations unified SignedFact claims', () => {
  it('evaluates M-of-N SignedFact claims, replay verification, and sanctions dishonest claimers', () => {
    const idx1 = makeIdentity('idx1')
    const idx2 = makeIdentity('idx2')
    const evil = makeIdentity('evil')
    const drv: DerivationRecord = {
      format: 'chronolog-drv/v2',
      profile: 'quickjs-inline',
      fn: `cas:sha256-${bytesToHex(sha256Sync(utf8('fn:build')))}`,
      inputs: [{ name: 'source', ref: `cas:sha256-${bytesToHex(sha256Sync(utf8('source')))}` }],
      params: {},
      limits: { maxMemoryBytes: 1 << 20, maxFuel: 1_000_000 },
    }
    const derivationHash = computeDerivationHash(drv)
    const goodRoot = bytesToHex(sha256Sync(utf8('state:good')))
    const badRoot = bytesToHex(sha256Sync(utf8('state:evil')))
    const target = { kind: 'log' as const, logId: bytesToHex(sha256Sync(utf8('log:drv-test'))) }

    const c1 = signClaimFact({
      target,
      label: 'public',
      authorPublicKey: idx1.pub,
      signingSeed: idx1.seed,
      claim: { kind: 'build', derivationHash, outputRoot: goodRoot },
    })
    const c2 = signClaimFact({
      target,
      label: 'public',
      authorPublicKey: idx2.pub,
      signingSeed: idx2.seed,
      claim: { kind: 'build', derivationHash, outputRoot: goodRoot },
    })
    const cBad = signClaimFact({
      target,
      label: 'public',
      authorPublicKey: evil.pub,
      signingSeed: evil.seed,
      claim: { kind: 'build', derivationHash, outputRoot: badRoot },
    })

    expect(extractClaimAssertions(c1)).toHaveLength(1)

    const mOfN = evaluateClaimFacts(drv, [c1, c2, cBad], {
      mode: 'm-of-n',
      threshold: 2,
      trustedSigners: new Set([idx1.hex, idx2.hex, evil.hex]),
    })
    expect(mOfN.accepted).toBe(true)
    expect(mOfN.outputRoot).toBe(goodRoot)

    const spot = evaluateClaimFacts(
      drv,
      [c1, c2, cBad],
      { mode: 'spot-check', threshold: 2, trustedSigners: new Set([idx1.hex, idx2.hex, evil.hex]) },
      () => goodRoot,
    )
    expect(spot.sanctions).toHaveLength(1)
    expect(spot.sanctions[0]?.revokedSignerHex).toBe(evil.hex)
  })
})
