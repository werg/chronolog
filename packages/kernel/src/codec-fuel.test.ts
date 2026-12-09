import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  computeFactId,
  decodeSignedFact,
  encodeSignedFact,
  KernelCodecError,
  signFact,
  signOuterNoticeHeader,
  verifyOuterNoticeHeader,
  verifySignedFact,
  type UnsignedFact,
} from './codec.js'
import {
  DEFAULT_COST_SCHEDULE,
  SovereignFuelExhaustedError,
  SovereignFuelMeter,
  VerifierFuelCeilingError,
} from './fuel.js'
import {
  CryptoSuiteRegistry,
  SUITE_MLDSA65_HASH,
  SUITE_TREEKEM_MLKEM768_HASH,
  UnsupportedSuiteOnWorkerError,
} from './crypto-suites.js'

function makeIdentity(tag: string): { seed: Uint8Array; pub: Uint8Array } {
  const seed = sha256Sync(utf8(`seed:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub }
}

const LOG_A = bytesToHex(sha256Sync(utf8('log:A')))
const PROG_V2 = bytesToHex(sha256Sync(utf8('prog:v2')))
const VIEW_H = bytesToHex(sha256Sync(utf8('view:notify:v1')))

describe('@chronolog/kernel Phase 1 codecs, sovereign fuel, and crypto suite registry', () => {
  it('signs topic assumptions into the fact and refuses malformed ones', () => {
    const alice = makeIdentity('alice')
    const fact: UnsignedFact = {
      v: 1, author: alice.pub, authorTime: 1, target: { kind: 'log', logId: LOG_A }, label: 'public',
      parts: [{ kind: 'command', topic: 'notes', command: 'add', input: {} }],
    }
    const assumes = [{ topic: 'notes', lastOpId: PROG_V2 }, { topic: 'other', lastOpId: null }]
    const signed = signFact({ ...fact, assumes }, alice.seed)
    const roundTrip = decodeSignedFact(encodeSignedFact(signed))
    expect(roundTrip.assumes).toEqual(assumes)
    expect(verifySignedFact(roundTrip)).toBe(true)
    // Part of the fact's identity
    expect(computeFactId(signed)).not.toBe(computeFactId(signFact(fact, alice.seed)))
    for (const bad of [
      [],
      [{ topic: 'notes', lastOpId: 'xyz' }],
      [{ topic: '', lastOpId: null }],
      [{ topic: 'notes', lastOpId: null }, { topic: 'notes', lastOpId: PROG_V2 }],
      [{ topic: 'notes', lastOpId: null, extra: 1 }],
      Array.from({ length: 65 }, (_, i) => ({ topic: `t${i}`, lastOpId: null })),
    ]) {
      expect(() => signFact({ ...fact, assumes: bad as never }, alice.seed)).toThrow(KernelCodecError)
    }
  })

  it('signs, encodes, decodes, verifies facts and rejects non-log authority assertions', () => {
    const alice = makeIdentity('alice')
    const fact: UnsignedFact = {
      v: 1,
      author: alice.pub,
      authorTime: 1_700_000_000_000,
      target: { kind: 'log', logId: LOG_A },
      label: 'public',
      parts: [
        { kind: 'command', topic: 'notes', command: 'add', input: { text: 'hello' } },
        { kind: 'upgrade', topic: 'notes', newProgramHash: PROG_V2, migrationInput: { v: 2 } },
        { kind: 'assertion', relation: 'release', tuple: ['main', PROG_V2, 1] },
      ],
    }
    const signed = signFact(fact, alice.seed)
    expect(verifySignedFact(signed)).toBe(true)
    const roundTrip = decodeSignedFact(encodeSignedFact(signed))
    expect(computeFactId(roundTrip)).toBe(computeFactId(signed))
    expect(verifySignedFact(roundTrip)).toBe(true)

    // Outer notice header binds factHash, epoch and pinned viewHash
    const header = signOuterNoticeHeader(
      {
        v: 1,
        factHash: computeFactId(signed),
        group: 'default',
        epoch: 3,
        viewHash: VIEW_H,
        tags: ['tag-abc'],
        signer: alice.pub,
      },
      alice.seed,
    )
    expect(verifyOuterNoticeHeader(header)).toBe(true)
    expect(verifySignedFact({ ...signed, outerNoticeHeader: header })).toBe(true)

    // Authority assertion targeting fork family MUST be rejected (§3.2)
    const badFamilyAssertion: UnsignedFact = {
      ...fact,
      target: { kind: 'family', rootLogId: LOG_A },
    }
    expect(() => signFact(badFamilyAssertion, alice.seed)).toThrow(KernelCodecError)

    // Command-only fact targeting fork family IS allowed
    const okFamilyCmd: UnsignedFact = {
      ...fact,
      target: { kind: 'family', rootLogId: LOG_A },
      parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { text: 'mergeable' } }],
    }
    expect(verifySignedFact(signFact(okFamilyCmd, alice.seed))).toBe(true)

    // Rejects classical 32-byte Ed25519 key
    const classicalFact: UnsignedFact = {
      ...okFamilyCmd,
      author: new Uint8Array(32),
    }
    expect(() => signFact(classicalFact, alice.seed)).toThrow(/ML-DSA-65/)
  })

  it('meters deterministic UsageVector via SovereignFuelMeter jet, preserves usage on out-of-gas, and enforces verifier ceiling', () => {
    const meter = new SovereignFuelMeter({ budget: 1000, schedule: DEFAULT_COST_SCHEDULE })
    meter.charge('sqlSteps', 100) // 200
    meter.charge('pageReads', 5)  // 320 -> 520
    expect(meter.totalFuel).toBe(520)
    expect(meter.remaining).toBe(480)

    let caught: SovereignFuelExhaustedError | undefined
    try {
      meter.charge('pageWrites', 1) // +512 -> 1032 > 1000
    } catch (err) {
      if (err instanceof SovereignFuelExhaustedError) caught = err
    }
    expect(caught).toBeDefined()
    expect(caught?.totalFuel).toBe(1000)
    expect(caught?.usage.pageWrites).toBe(1)
    expect(caught?.usage.sqlSteps).toBe(100)

    expect(
      () => new SovereignFuelMeter({ budget: 5000, unmetered: true, verificationMaxFuel: 10_000 }),
    ).toThrow(VerifierFuelCeilingError)
  })

  it('enforces Cloudflare Worker static-jet loud failure vs Node dynamic fallback', () => {
    const workerReg = new CryptoSuiteRegistry('worker')
    expect(workerReg.resolve(SUITE_MLDSA65_HASH).pqLevel).toBe('2027-pq')
    expect(workerReg.resolve(SUITE_TREEKEM_MLKEM768_HASH).pqLevel).toBe('2027-pq')
    // Unknown suites fail loudly on Workers (no dynamic compilation) ...
    const unknownSuite = bytesToHex(sha256Sync(utf8('chronolog/suite/unknown')))
    expect(() => workerReg.resolve(unknownSuite)).toThrow(UnsupportedSuiteOnWorkerError)

    // ... and are a plain unknown-suite error on Node.
    const nodeReg = new CryptoSuiteRegistry('node')
    expect(nodeReg.resolve(SUITE_MLDSA65_HASH).pqLevel).toBe('2027-pq')
    expect(() => nodeReg.resolve(unknownSuite)).toThrow(/UNKNOWN_CRYPTO_SUITE/)
  })
})
