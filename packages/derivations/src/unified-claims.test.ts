import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeDerivationHash, type DerivationRecordV2 } from '@chronolog/kernel'
import {
  evaluateClaimFacts,
  extractClaimAssertions,
  signClaimFact,
} from './derivations.js'

const LOG_ID = 'a'.repeat(64)
const TARGET = { kind: 'log' as const, logId: LOG_ID }

function makeSigner(fill: number) {
  const seed = new Uint8Array(32).fill(fill)
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

describe('Phase 3: Unified chronolog-drv/v2 & first-class SignedFact claims/challenges', () => {
  it('distinguishes stale claims (reordered history) from fraud and rejects ambiguous quorum ties', () => {
    const s1 = makeSigner(10)
    const s2 = makeSigner(11)
    const s3 = makeSigner(12)
    const s4 = makeSigner(13)

    const drvOld: DerivationRecordV2 = {
      format: 'chronolog-drv/v2',
      profile: 'riscv-linux-v1',
      fn: `cas:sha256-${'a'.repeat(64)}`,
      inputs: [{ name: 'ram', ref: `cas:sha256-${'0'.repeat(64)}` }],
      params: { step: 1 },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const drvCurrent: DerivationRecordV2 = {
      ...drvOld,
      inputs: [{ name: 'ram', ref: `cas:sha256-${'1'.repeat(64)}` }],
    }
    const oldHash = computeDerivationHash(drvOld)
    const curHash = computeDerivationHash(drvCurrent)
    const goodOut = '7'.repeat(64)
    const badOut = '8'.repeat(64)

    // s1 computed a valid claim against oldHash (stale after history reorder!)
    const staleFact = signClaimFact({
      target: TARGET,
      label: 'public',
      authorPublicKey: s1.pub,
      signingSeed: s1.seed,
      claim: { kind: 'execution', derivationHash: oldHash, outputRoot: '6'.repeat(64), height: 10 },
    })
    // s2 & s3 claim goodOut on curHash; s4 claims badOut on curHash (fraud!)
    const goodFact2 = signClaimFact({
      target: TARGET,
      label: 'public',
      authorPublicKey: s2.pub,
      signingSeed: s2.seed,
      claim: { kind: 'execution', derivationHash: curHash, outputRoot: goodOut, height: 10 },
    })
    const goodFact3 = signClaimFact({
      target: TARGET,
      label: 'public',
      authorPublicKey: s3.pub,
      signingSeed: s3.seed,
      claim: { kind: 'execution', derivationHash: curHash, outputRoot: goodOut, height: 10 },
    })
    const fraudFact4 = signClaimFact({
      target: TARGET,
      label: 'public',
      authorPublicKey: s4.pub,
      signingSeed: s4.seed,
      claim: { kind: 'execution', derivationHash: curHash, outputRoot: badOut, height: 10 },
    })

    // 1. Replay mode sanctions ONLY s4 (fraud on curHash); s1 is stale, NEVER sanctioned!
    const replayRes = evaluateClaimFacts(
      drvCurrent,
      [staleFact, goodFact2, goodFact3, fraudFact4],
      { mode: 'replay' },
      () => goodOut,
    )
    expect(replayRes.accepted).toBe(true)
    expect(replayRes.basis).toBe('replay')
    expect(replayRes.outputRoot).toBe(goodOut)
    expect(replayRes.staleClaims).toHaveLength(1)
    expect(replayRes.staleClaims[0]?.signerHex).toBe(s1.hex)
    expect(replayRes.sanctions).toHaveLength(1)
    expect(replayRes.sanctions[0]?.revokedSignerHex).toBe(s4.hex)

    // 2. M-of-N quorum with explicit quorum-trust basis
    const trusted = new Set([s1.hex, s2.hex, s3.hex, s4.hex])
    const quorumRes = evaluateClaimFacts(
      drvCurrent,
      [staleFact, goodFact2, goodFact3, fraudFact4],
      { mode: 'm-of-n', threshold: 2, trustedSigners: trusted },
    )
    expect(quorumRes.accepted).toBe(true)
    expect(quorumRes.basis).toBe('quorum-trust')
    expect(quorumRes.ambiguous).toBe(false)
    expect(quorumRes.outputRoot).toBe(goodOut)

    // 3. Ambiguous 1-vs-1 tie with threshold=1 refuses to pick by encounter order
    const tieRes = evaluateClaimFacts(
      drvCurrent,
      [goodFact2, fraudFact4],
      { mode: 'm-of-n', threshold: 1, trustedSigners: trusted },
    )
    expect(tieRes.accepted).toBe(false)
    expect(tieRes.ambiguous).toBe(true)
    expect(tieRes.basis).toBe('none')
  })

  it('drops claims whose references are not canonical sha256 refs', () => {
    const signer = makeSigner(5)
    const good = 'ab12'.repeat(16)
    const sign = (derivationHash: string, outputRoot: string, stepsRef?: string) => signClaimFact({
      target: TARGET, label: 'public', authorPublicKey: signer.pub, signingSeed: signer.seed,
      claim: { kind: 'state', derivationHash, outputRoot, ...(stepsRef === undefined ? {} : { stepsRef }) },
    })
    // Bare digests and `cas:sha256-` refs are the two canonical shapes.
    expect(extractClaimAssertions(sign(good, good))).toHaveLength(1)
    expect(extractClaimAssertions(sign(`cas:sha256-${good}`, `cas:sha256-${good}`, `cas:sha256-${good}`))).toHaveLength(1)
    for (const bad of ['', 'not-a-ref', good.slice(1), good.toUpperCase(), `cas:sha512-${good}`, `${good}00`, ` ${good}`]) {
      expect(extractClaimAssertions(sign(bad, good)), `derivationHash ${JSON.stringify(bad)}`).toHaveLength(0)
      expect(extractClaimAssertions(sign(good, bad)), `outputRoot ${JSON.stringify(bad)}`).toHaveLength(0)
    }
    expect(extractClaimAssertions(sign(good, good, 'steps'))).toHaveLength(0)
  })

  it('refuses every claim of a signer that equivocates on one derivation and reports it', () => {
    const honest1 = makeSigner(11)
    const honest2 = makeSigner(12)
    const liar = makeSigner(13)
    const drv: DerivationRecordV2 = {
      format: 'chronolog-drv/v2',
      profile: 'wasi-proc-v2',
      fn: `cas:sha256-${'a'.repeat(64)}`,
      inputs: [{ name: 'ram', ref: `cas:sha256-${'0'.repeat(64)}` }],
      params: {},
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const drvHash = computeDerivationHash(drv)
    const goodOut = '7'.repeat(64)
    const badOut = '8'.repeat(64)
    const claim = (who: ReturnType<typeof makeSigner>, outputRoot: string) => signClaimFact({
      target: TARGET, label: 'public', authorPublicKey: who.pub, signingSeed: who.seed,
      claim: { kind: 'execution', derivationHash: drvHash, outputRoot, height: 1 },
    })
    const facts = [claim(honest1, goodOut), claim(liar, goodOut), claim(liar, badOut)]
    const trusted = new Set([honest1.hex, honest2.hex, liar.hex])

    // The liar's matching vote does not reach the 2-of-N quorum.
    const quorum = evaluateClaimFacts(drv, facts, { mode: 'm-of-n', threshold: 2, trustedSigners: trusted })
    expect(quorum.accepted).toBe(false)
    expect(quorum.equivocators).toEqual([liar.hex])
    // The same quorum with an honest second signer still stands, without the liar.
    const withHonest = evaluateClaimFacts(drv, [...facts, claim(honest2, goodOut)], { mode: 'm-of-n', threshold: 2, trustedSigners: trusted })
    expect(withHonest.accepted).toBe(true)
    expect(withHonest.outputRoot).toBe(goodOut)
    expect(withHonest.trustedClaimers).toEqual([honest1.hex, honest2.hex].sort())
    // A spot check that reexecutes takes its own output and sanctions the signer who claimed another
    const spot = evaluateClaimFacts(drv, [claim(honest1, goodOut), claim(honest2, badOut)], { mode: 'spot-check', threshold: 1, trustedSigners: trusted }, () => goodOut)
    expect(spot.outputRoot).toBe(goodOut)
    expect(spot.sanctions.map(s => s.revokedSignerHex)).toEqual([honest2.hex])
    expect(withHonest.equivocators).toEqual([liar.hex])

    // Replay still proves the wrong output fraudulent, but the liar's correct claim never counts.
    const replay = evaluateClaimFacts(drv, facts, { mode: 'replay' }, () => goodOut)
    expect(replay.trustedClaimers).toEqual([honest1.hex])
    expect(replay.equivocators).toEqual([liar.hex])
    expect(replay.sanctions.map(s => s.revokedSignerHex)).toEqual([liar.hex])

    // An honest signer repeating the same claim is not an equivocator.
    const repeat = evaluateClaimFacts(drv, [claim(honest1, goodOut), claim(honest1, goodOut)], { mode: 'm-of-n', threshold: 1, trustedSigners: trusted })
    expect(repeat.equivocators).toEqual([])
    expect(repeat.accepted).toBe(true)
  })

  it('rejects a quorum threshold that is not an integer >= 1', () => {
    const drv: DerivationRecordV2 = {
      format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn: `cas:sha256-${'a'.repeat(64)}`,
      inputs: [], params: {}, limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const trustedSigners = new Set<string>()
    for (const threshold of [0, 1.5, Number.NaN]) {
      expect(() => evaluateClaimFacts(drv, [], { mode: 'm-of-n', threshold, trustedSigners })).toThrow('CLAIM_POLICY_THRESHOLD_INVALID')
      expect(() => evaluateClaimFacts(drv, [], { mode: 'spot-check', threshold, trustedSigners })).toThrow('CLAIM_POLICY_THRESHOLD_INVALID')
    }
    expect(evaluateClaimFacts(drv, [], { mode: 'm-of-n', threshold: 1, trustedSigners }).accepted).toBe(false)
  })
})
