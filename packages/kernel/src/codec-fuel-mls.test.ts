import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair, mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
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
  createMlsLeafNode,
  createPqMlsCommit,
  createPqMlsGroup,
  PQ_MLS_CIPHERSUITE,
  processPqMlsCommit,
  verifyMlsCommitDeterministic,
} from './mls-pq.js'
import {
  CryptoSuiteRegistry,
  SUITE_MLDSA65_HASH,
  SUITE_MLS_PQ_HASH,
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

describe('@chronolog/kernel Phase 1 codecs, sovereign fuel, and 2027-ready PQ-MLS', () => {
  it('signs, encodes, decodes, verifies facts and rejects non-log authority assertions', () => {
    const alice = makeIdentity('alice')
    const fact: UnsignedFact = {
      v: 3,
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

  it('executes 2027-ready PQ-MLS (ML-KEM-768 + ML-DSA-65) add, remove, post-removal exclusion, and external commit', async () => {
    const alice = makeIdentity('mls-alice')
    const bob = makeIdentity('mls-bob')
    const charlie = makeIdentity('mls-charlie')
    const groupId = bytesToHex(sha256Sync(utf8('group:pq-mls')))

    const { state: aliceEpoch0, kemSeed: aliceKem } = createPqMlsGroup({
      groupId,
      creatorIdentityKey: alice.pub,
      creatorSigningSeed: alice.seed,
      creatorCredential: 'account:alice',
    })
    expect(aliceEpoch0.suite).toBe(PQ_MLS_CIPHERSUITE)

    // Add Bob (leaf 1)
    const bobKem = generateMlKemKeyPair()
    const bobLeaf = createMlsLeafNode({
      leafIndex: 1,
      identityKey: bob.pub,
      signingSeed: bob.seed,
      encryptionKey: bobKem.publicKey,
      credential: 'account:bob',
    })
    const { commit: addBobCommit, nextState: aliceEpoch1 } = await createPqMlsCommit({
      state: aliceEpoch0,
      senderLeafIndex: 0,
      senderIdentityKey: alice.pub,
      senderSigningSeed: alice.seed,
      proposals: [{ kind: 'add', leaf: bobLeaf }],
    })
    const v1 = verifyMlsCommitDeterministic(aliceEpoch0, addBobCommit)
    expect(v1.ok).toBe(true)

    const bobEpoch1 = await processPqMlsCommit({
      state: aliceEpoch0,
      commit: addBobCommit,
      myLeafIndex: 1,
      myKemSeed: bobKem.secretKey,
    })
    expect(bytesToHex(bobEpoch1.applicationSecret)).toBe(bytesToHex(aliceEpoch1.applicationSecret))

    // Remove Bob -> verify deterministic verifier enforces exclusion of Bob's key!
    const { commit: removeBobCommit, nextState: aliceEpoch2 } = await createPqMlsCommit({
      state: aliceEpoch1,
      senderLeafIndex: 0,
      senderIdentityKey: alice.pub,
      senderSigningSeed: alice.seed,
      proposals: [{ kind: 'remove', removedLeafIndex: 1 }],
    })
    const excluded = new Set([bytesToHex(bob.pub)])
    expect(verifyMlsCommitDeterministic(aliceEpoch1, removeBobCommit, { excludedIdentityKeys: excluded }).ok).toBe(true)
    // Bob cannot decrypt epoch 2
    await expect(
      processPqMlsCommit({ state: bobEpoch1, commit: removeBobCommit, myLeafIndex: 1, myKemSeed: bobKem.secretKey }),
    ).rejects.toThrow(/REMOVED_OR_MISSING_BOX/)
    // Alice decrypts epoch 2
    const aliceEpoch2Check = await processPqMlsCommit({
      state: aliceEpoch1,
      commit: removeBobCommit,
      myLeafIndex: 0,
      myKemSeed: aliceKem,
      excludedIdentityKeys: excluded,
    })
    expect(bytesToHex(aliceEpoch2Check.applicationSecret)).toBe(bytesToHex(aliceEpoch2.applicationSecret))

    // External Commit: Charlie rejoins offline via keyring proof (senderLeafIndex = null)
    const charlieKem = generateMlKemKeyPair()
    const charlieLeaf = createMlsLeafNode({
      leafIndex: 1,
      identityKey: charlie.pub,
      signingSeed: charlie.seed,
      encryptionKey: charlieKem.publicKey,
      credential: 'account:charlie',
    })
    const { commit: extCommit } = await createPqMlsCommit({
      state: aliceEpoch2,
      senderLeafIndex: null,
      senderIdentityKey: charlie.pub,
      senderSigningSeed: charlie.seed,
      externalCommitAuth: { credentialKind: 'keyring', proofHash: VIEW_H },
      proposals: [{ kind: 'add', leaf: charlieLeaf }],
    })
    expect(
      verifyMlsCommitDeterministic(aliceEpoch2, extCommit, {
        authorizeExternalCommit: c => c.externalCommitAuth?.credentialKind === 'keyring',
      }).ok,
    ).toBe(true)
    expect(
      verifyMlsCommitDeterministic(aliceEpoch2, extCommit, {
        authorizeExternalCommit: () => false,
      }).ok,
    ).toBe(false)
  })

  it('enforces Cloudflare Worker static-jet loud failure vs Node dynamic fallback', () => {
    const workerReg = new CryptoSuiteRegistry('worker')
    expect(workerReg.resolve(SUITE_MLDSA65_HASH).pqLevel).toBe('2027-pq')
    expect(workerReg.resolve(SUITE_TREEKEM_MLKEM768_HASH).pqLevel).toBe('2027-pq')
    // PQ-MLS excluded from Worker bundle -> fails loudly
    expect(() => workerReg.resolve(SUITE_MLS_PQ_HASH)).toThrow(UnsupportedSuiteOnWorkerError)

    const nodeReg = new CryptoSuiteRegistry('node')
    expect(nodeReg.resolve(SUITE_MLS_PQ_HASH).pqLevel).toBe('2027-pq')
  })
})
