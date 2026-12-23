import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeDerivationHash, type DerivationRecord } from '@chronolog/kernel'
import { authorId } from '../../kernel/src/entry.js'
import { entryBy } from '../../kernel/src/entry.fixture.js'
import { challengeNote, challengesIn, claimNote, claimsIn, collectDerivationRetentionPins, evaluateClaims, type Claim } from './derivations.js'

function makeSigner(fill: number) {
  const seed = new Uint8Array(32).fill(fill)
  return { seed, id: bytesToHex(authorId('ml-dsa-65', mldsa65PublicKeyFromSeedSync(seed))) }
}
const claimBy = (who: ReturnType<typeof makeSigner>, claim: Claim) => entryBy(who.seed, 1000, { notes: [claimNote(claim)] })

describe('claims and challenges as notes', () => {
  it("reads a claim that stands in the write's own entry, and one by another device", () => {
    const author = makeSigner(1)
    const executor = makeSigner(2)

    const drv: DerivationRecord = {
      format: 'chronolog-drv/v2',
      profile: 'wasi-proc-v3',
      fn: `cas:sha256-${'1'.repeat(64)}`,
      inputs: [
        { name: 'vfs', ref: `cas:sha256-${'2'.repeat(64)}` },
        { name: 'ram', salted: '3'.repeat(64), sealed: '4'.repeat(96), group: 'default', epoch: 0 },
      ],
      params: { argv: ['ls', '/'] },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 5_000_000 },
    }
    const drvHash = computeDerivationHash(drv)
    const outRoot = '9'.repeat(64)
    const claim = { kind: 'execution', derivationHash: drvHash, outputRoot: outRoot, runtime: 'wasi-proc-v3' } as const

    // The author's own claim stands in the entry of the write; another device's stands in one of its own, naming it in what it says
    const own = entryBy(author.seed, 1000, { commands: [{ topic: 'proc/alice/1', command: 'run', input: { argv: ['ls', '/'] } }], notes: [claimNote(claim)] })
    const other = entryBy(executor.seed, 1001, { notes: [claimNote({ ...claim, context: { of: own.id } })] })
    expect(claimsIn(own)).toEqual([{ ...claim, context: null, entryId: own.id, signerHex: author.id }])
    expect(claimsIn(other)).toEqual([{ ...claim, context: { of: own.id }, entryId: other.id, signerHex: executor.id }])

    // Salted private inputs are explicitly enumerated for retention
    const pins = collectDerivationRetentionPins(drv, s => (s.name === 'ram' ? `cas:sha256-${'5'.repeat(64)}` : null))
    expect(pins.publicRefs).toEqual([`cas:sha256-${'1'.repeat(64)}`, `cas:sha256-${'2'.repeat(64)}`])
    expect(pins.privateRefs).toEqual([`cas:sha256-${'5'.repeat(64)}`])
    expect(pins.unresolvedSalted).toEqual([])
  })

  it('distinguishes stale claims (reordered history) from fraud and rejects ambiguous quorum ties', () => {
    const s1 = makeSigner(10)
    const s2 = makeSigner(11)
    const s3 = makeSigner(12)
    const s4 = makeSigner(13)

    const drvOld: DerivationRecord = {
      format: 'chronolog-drv/v2',
      profile: 'riscv-linux-v1',
      fn: `cas:sha256-${'a'.repeat(64)}`,
      inputs: [{ name: 'ram', ref: `cas:sha256-${'0'.repeat(64)}` }],
      params: { step: 1 },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const drvCurrent: DerivationRecord = {
      ...drvOld,
      inputs: [{ name: 'ram', ref: `cas:sha256-${'1'.repeat(64)}` }],
    }
    const oldHash = computeDerivationHash(drvOld)
    const curHash = computeDerivationHash(drvCurrent)
    const goodOut = '7'.repeat(64)
    const badOut = '8'.repeat(64)

    // s1 computed a valid claim against oldHash (stale after history reorder!)
    const stale1 = claimBy(s1, { kind: 'execution', derivationHash: oldHash, outputRoot: '6'.repeat(64) })
    // s2 & s3 claim goodOut on curHash; s4 claims badOut on curHash (fraud!)
    const good2 = claimBy(s2, { kind: 'execution', derivationHash: curHash, outputRoot: goodOut })
    const good3 = claimBy(s3, { kind: 'execution', derivationHash: curHash, outputRoot: goodOut })
    const fraud4 = claimBy(s4, { kind: 'execution', derivationHash: curHash, outputRoot: badOut })

    // 1. Replay mode sanctions ONLY s4 (fraud on curHash); s1 is stale, NEVER sanctioned!
    const replayRes = evaluateClaims(
      drvCurrent,
      [stale1, good2, good3, fraud4],
      { mode: 'replay' },
      () => goodOut,
    )
    expect(replayRes.accepted).toBe(true)
    expect(replayRes.basis).toBe('replay')
    expect(replayRes.outputRoot).toBe(goodOut)
    expect(replayRes.staleClaims).toHaveLength(1)
    expect(replayRes.staleClaims[0]?.signerHex).toBe(s1.id)
    expect(replayRes.sanctions).toHaveLength(1)
    expect(replayRes.sanctions[0]?.revokedSignerHex).toBe(s4.id)

    // 2. M-of-N quorum with explicit quorum-trust basis
    const trusted = new Set([s1.id, s2.id, s3.id, s4.id])
    const quorumRes = evaluateClaims(
      drvCurrent,
      [stale1, good2, good3, fraud4],
      { mode: 'm-of-n', threshold: 2, trustedSigners: trusted },
    )
    expect(quorumRes.accepted).toBe(true)
    expect(quorumRes.basis).toBe('quorum-trust')
    expect(quorumRes.ambiguous).toBe(false)
    expect(quorumRes.outputRoot).toBe(goodOut)

    // 3. Ambiguous 1-vs-1 tie with threshold=1 refuses to pick by encounter order
    const tieRes = evaluateClaims(
      drvCurrent,
      [good2, fraud4],
      { mode: 'm-of-n', threshold: 1, trustedSigners: trusted },
    )
    expect(tieRes.accepted).toBe(false)
    expect(tieRes.ambiguous).toBe(true)
    expect(tieRes.basis).toBe('none')

    // 4. The dispute names the entry with the claim
    const challenge = { derivationHash: curHash, entry: fraud4.id, claimedOutputRoot: badOut, expectedOutputRoot: goodOut }
    const disputes = entryBy(s2.seed, 1001, { notes: [challengeNote(challenge)] })
    expect(challengesIn(disputes)).toEqual([{ ...challenge, entryId: disputes.id, signerHex: s2.id }])
    // One that names no entry disputes nothing
    expect(challengesIn(entryBy(s2.seed, 1001, { notes: [{ relation: 'challenge', value: { ...challenge, entry: 'f'.repeat(64) } }] }))).toEqual([])
  })

  it('drops claims whose references are not canonical sha256 refs', () => {
    const signer = makeSigner(5)
    const good = 'ab12'.repeat(16)
    const sign = (derivationHash: string, outputRoot: string) => claimBy(signer, { kind: 'execution', derivationHash, outputRoot })
    // Bare digests and `cas:sha256-` refs are the two canonical shapes.
    expect(claimsIn(sign(good, good))).toHaveLength(1)
    expect(claimsIn(sign(`cas:sha256-${good}`, `cas:sha256-${good}`))).toHaveLength(1)
    for (const bad of ['', 'not-a-ref', good.slice(1), good.toUpperCase(), `cas:sha512-${good}`, `${good}00`, ` ${good}`]) {
      expect(claimsIn(sign(bad, good)), `derivationHash ${JSON.stringify(bad)}`).toHaveLength(0)
      expect(claimsIn(sign(good, bad)), `outputRoot ${JSON.stringify(bad)}`).toHaveLength(0)
    }
  })

  it('refuses every claim of a signer that equivocates on one derivation and reports it', () => {
    const honest1 = makeSigner(11)
    const honest2 = makeSigner(12)
    const liar = makeSigner(13)
    const drv: DerivationRecord = {
      format: 'chronolog-drv/v2',
      profile: 'wasi-proc-v3',
      fn: `cas:sha256-${'a'.repeat(64)}`,
      inputs: [{ name: 'ram', ref: `cas:sha256-${'0'.repeat(64)}` }],
      params: {},
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const drvHash = computeDerivationHash(drv)
    const goodOut = '7'.repeat(64)
    const badOut = '8'.repeat(64)
    const claim = (who: ReturnType<typeof makeSigner>, outputRoot: string) => claimBy(who, { kind: 'execution', derivationHash: drvHash, outputRoot })
    const entries = [claim(honest1, goodOut), claim(liar, goodOut), claim(liar, badOut)]
    const trusted = new Set([honest1.id, honest2.id, liar.id])

    // The liar's matching vote does not reach the 2-of-N quorum.
    const quorum = evaluateClaims(drv, entries, { mode: 'm-of-n', threshold: 2, trustedSigners: trusted })
    expect(quorum.accepted).toBe(false)
    expect(quorum.equivocators).toEqual([liar.id])
    // The same quorum with an honest second signer still stands, without the liar.
    const withHonest = evaluateClaims(drv, [...entries, claim(honest2, goodOut)], { mode: 'm-of-n', threshold: 2, trustedSigners: trusted })
    expect(withHonest.accepted).toBe(true)
    expect(withHonest.outputRoot).toBe(goodOut)
    expect(withHonest.trustedClaimers).toEqual([honest1.id, honest2.id].sort())
    expect(withHonest.equivocators).toEqual([liar.id])

    // Replay still proves the wrong output fraudulent, but the liar's correct claim never counts.
    const replay = evaluateClaims(drv, entries, { mode: 'replay' }, () => goodOut)
    expect(replay.trustedClaimers).toEqual([honest1.id])
    expect(replay.equivocators).toEqual([liar.id])
    expect(replay.sanctions.map(s => s.revokedSignerHex)).toEqual([liar.id])

    // An honest signer repeating the same claim is not an equivocator.
    const repeat = evaluateClaims(drv, [claim(honest1, goodOut), claim(honest1, goodOut)], { mode: 'm-of-n', threshold: 1, trustedSigners: trusted })
    expect(repeat.equivocators).toEqual([])
    expect(repeat.accepted).toBe(true)
  })

  it('rejects a quorum threshold that is not an integer >= 1', () => {
    const drv: DerivationRecord = {
      format: 'chronolog-drv/v2', profile: 'wasi-proc-v3', fn: `cas:sha256-${'a'.repeat(64)}`,
      inputs: [], params: {}, limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const trustedSigners = new Set<string>()
    for (const threshold of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => evaluateClaims(drv, [], { mode: 'm-of-n', threshold, trustedSigners })).toThrow('CLAIM_POLICY_THRESHOLD_INVALID')
      expect(() => evaluateClaims(drv, [], { mode: 'spot-check', threshold, trustedSigners })).toThrow('CLAIM_POLICY_THRESHOLD_INVALID')
    }
    expect(evaluateClaims(drv, [], { mode: 'm-of-n', threshold: 1, trustedSigners }).accepted).toBe(false)
  })
})
