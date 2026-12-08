import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeDerivationHash, type DerivationRecord } from '@chronolog/kernel'
import {
  CheckpointLadder,
  evaluateClaimFacts,
  extractClaimAssertions,
  signClaimFact,
} from './derivations.js'

function makeIdentity(tag: string): { seed: Uint8Array; pub: Uint8Array; hex: string } {
  const seed = sha256Sync(utf8(`drv-seed:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

describe('@chronolog/derivations unified SignedFact claims and checkpoint ladder', () => {
  it('evaluates M-of-N SignedFact claims, replay verification, and sanctions dishonest claimers', () => {
    const idx1 = makeIdentity('idx1')
    const idx2 = makeIdentity('idx2')
    const evil = makeIdentity('evil')
    const drv: DerivationRecord = {
      v: 1,
      format: 'chronolog-drv/v1',
      kind: 'checkpoint',
      fnHash: bytesToHex(sha256Sync(utf8('fn:fold'))),
      inputs: { cut: bytesToHex(sha256Sync(utf8('cut:10'))) },
      params: {},
      limits: { maxFuel: 1_000_000 },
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
      claim: { kind: 'checkpoint', derivationHash, outputRoot: goodRoot, height: 10 },
    })
    const c2 = signClaimFact({
      target,
      label: 'public',
      authorPublicKey: idx2.pub,
      signingSeed: idx2.seed,
      claim: { kind: 'checkpoint', derivationHash, outputRoot: goodRoot, height: 10 },
    })
    const cBad = signClaimFact({
      target,
      label: 'public',
      authorPublicKey: evil.pub,
      signingSeed: evil.seed,
      claim: { kind: 'checkpoint', derivationHash, outputRoot: badRoot, height: 10 },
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

  it('maintains a logarithmic checkpoint ladder over single-signed SignedFact claims', () => {
    const idx = makeIdentity('ladder')
    const drv: DerivationRecord = {
      v: 1,
      format: 'chronolog-drv/v1',
      kind: 'checkpoint',
      fnHash: bytesToHex(sha256Sync(utf8('fn:fold'))),
      inputs: {},
      params: {},
      limits: { maxFuel: 1000 },
    }
    const derivationHash = computeDerivationHash(drv)
    const target = { kind: 'log' as const, logId: bytesToHex(sha256Sync(utf8('log:ladder-test'))) }
    const ladder = new CheckpointLadder()
    for (let h = 1; h <= 64; h++) {
      const root = bytesToHex(sha256Sync(utf8(`root:${h}`)))
      const claim = signClaimFact({
        target,
        label: 'public',
        authorPublicKey: idx.pub,
        signingSeed: idx.seed,
        claim: { kind: 'checkpoint', derivationHash, outputRoot: root, height: h },
      })
      ladder.add({ height: h, stateRoot: root, claim })
    }
    expect(ladder.list().length).toBeLessThan(15)
    expect(ladder.bestAtOrBefore(64)?.height).toBe(64)
    expect(ladder.bestAtOrBefore(40)?.height).toBeLessThanOrEqual(40)
    expect(ladder.bestAtOrBefore(40)?.height).toBeGreaterThanOrEqual(1)
  })
})
