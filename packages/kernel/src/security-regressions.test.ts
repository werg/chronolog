import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair, mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  DomainSettlementTracker,
  NegentropyReconciler,
  computeFactId,
  computeStatementHash,
  createMlsLeafNode,
  createPqMlsCommit,
  createPqMlsGroup,
  processPqMlsCommit,
  signFact,
  signOuterNoticeHeader,
  signStatement,
  verifyMlsCommitDeterministic,
  verifySignedFact,
  type DomainSettlementStatement,
  type SettlementContract,
  type SettlementStatementBody,
} from './index.js'

const hashHex = (n: number): string => n.toString(16).padStart(64, '0')

function makeDsa(label: string) {
  const seed = sha256Sync(utf8(`security-reg-dsa:${label}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

describe('kernel security & consensus regressions', () => {
  it('NegentropyReconciler preserves skip ranges across >256 items when diff is in the second split', () => {
    const allItems = Array.from({ length: 600 }, (_, i) => ({
      timestamp: 1000 + i,
      id: `fact-${i.toString().padStart(4, '0')}`,
    }))
    const clientItems = allItems.filter((_, i) => i !== 252)
    const server = new NegentropyReconciler(allItems)
    const client = new NegentropyReconciler(clientItems)

    let msg: ReturnType<NegentropyReconciler['initiate']> | null = client.initiate()
    const clientNeeds = new Set<string>()
    const serverNeeds = new Set<string>()
    let rounds = 0
    while (msg !== null && rounds < 20) {
      rounds += 1
      const sRes = server.reconcile(msg)
      for (const id of sRes.haveIds) clientNeeds.add(id)
      for (const id of sRes.needIds) serverNeeds.add(id)
      if (sRes.nextMessage === null) break
      const cRes = client.reconcile(sRes.nextMessage)
      for (const id of cRes.needIds) clientNeeds.add(id)
      for (const id of cRes.haveIds) serverNeeds.add(id)
      msg = cRes.nextMessage
    }
    expect([...clientNeeds]).toEqual(['fact-0252'])
    expect([...serverNeeds]).toEqual([])
  })

  it('DomainSettlementTracker ignores forged competing takeovers and preserves irreversible-effect floor across snapshot/restore', () => {
    const seq = makeDsa('seq')
    const gov = makeDsa('gov')
    const attacker = makeDsa('attacker')
    const succ = makeDsa('succ')

    const contract: SettlementContract = {
      contractId: hashHex(11),
      kind: 'committee-tendermint',
      domain: 'app',
      epoch: 1,
      order: 'arrival',
      committee: new Set([seq.hex]),
      threshold: 1,
      latePolicy: 'reject',
      authorityMode: 'linked',
      maxLinkLagMs: 60_000,
      watermarkLagMs: 0,
      faultModel: { kind: 'tendermint-bft', byzantineThreshold: 1 },
      closedEnvironment: false,
      takeoverClause: {
        governedSigners: new Set([gov.hex]),
        governedThreshold: 1,
        protectCertifiedPrefix: true,
      },
    }
    const tracker = new DomainSettlementTracker(contract)

    const b0: SettlementStatementBody = {
      v: 1,
      log: hashHex(9),
      domain: 'app',
      contract: contract.contractId,
      epoch: 1,
      height: 0,
      predecessor: null,
      from: 0,
      to: 0,
      throughMs: 100,
      delta: hashHex(1),
      time: 100,
      links: { authorityHeight: 0, authorityStatementHash: hashHex(0) },
      recoveryFence: 0,
    }
    const s0: DomainSettlementStatement = { ...b0, signatures: [signStatement(b0, seq.pub, seq.seed)] }
    expect(tracker.applyStatement(s0).status).toBe('accepted')

    const b1: SettlementStatementBody = {
      ...b0,
      height: 1,
      predecessor: computeStatementHash(s0),
      from: 1,
      to: 1,
      throughMs: 200,
      delta: hashHex(2),
      time: 200,
    }
    const s1: DomainSettlementStatement = { ...b1, signatures: [signStatement(b1, seq.pub, seq.seed)] }
    expect(tracker.applyStatement(s1).status).toBe('accepted')
    tracker.markIrreversibleEffectReleased(1)

    // Snapshot & restore must preserve maxIrreversibleEffectHeight and block takeover below it
    const restored = DomainSettlementTracker.restore(tracker.snapshot(), contract)
    const succContract: SettlementContract = { ...contract, epoch: 2, committee: new Set([succ.hex]) }

    const belowBody: SettlementStatementBody = {
      ...b0,
      epoch: 2,
      height: 1,
      predecessor: computeStatementHash(s0),
      delta: hashHex(3),
      time: 300,
      recoveryFence: 1,
      takeover: { kind: 'governed', preTakeoverEpoch: 1, anchorHeight: 0 },
    }
    const belowStmt: DomainSettlementStatement = { ...belowBody, signatures: [signStatement(belowBody, gov.pub, gov.seed)] }
    const belowRes = restored.applyStatement(belowStmt, { successorContract: succContract })
    expect(belowRes.status).toBe('rejected')
    expect(restored.halted).toBe(false)

    // Genuine authorized takeover at height 1 succeeds
    const legitBody: SettlementStatementBody = {
      ...b1,
      epoch: 2,
      height: 2,
      predecessor: computeStatementHash(s1),
      delta: hashHex(4),
      time: 350,
      recoveryFence: 1,
      takeover: { kind: 'governed', preTakeoverEpoch: 1, anchorHeight: 1 },
    }
    const legitStmt: DomainSettlementStatement = { ...legitBody, signatures: [signStatement(legitBody, gov.pub, gov.seed)] }
    expect(restored.applyStatement(legitStmt, { successorContract: succContract }).status).toBe('accepted')

    // Unauthenticated forged competing takeover at the same (1, 1) must be rejected WITHOUT halting!
    const forgedBody: SettlementStatementBody = {
      ...legitBody,
      delta: hashHex(5),
      time: 360,
    }
    const forgedStmt: DomainSettlementStatement = { ...forgedBody, signatures: [signStatement(forgedBody, attacker.pub, attacker.seed)] }
    const forgedRes = restored.applyStatement(forgedStmt, { successorContract: succContract })
    expect(forgedRes.status).toBe('rejected')
    expect(restored.halted).toBe(false)
  })

  it('PQ-MLS fails closed on unauthorized external commits and creates verifiable external commits with matching epoch secret', async () => {
    const aliceSig = makeDsa('mls-alice')
    const bobSig = makeDsa('mls-bob')
    const bobKem = generateMlKemKeyPair()

    const { state: group, kemSeed: aliceKemSeed } = createPqMlsGroup({
      groupId: 'g-ext',
      creatorIdentityKey: aliceSig.pub,
      creatorSigningSeed: aliceSig.seed,
      creatorCredential: 'account:alice',
    })
    const bobLeaf = createMlsLeafNode({
      leafIndex: 1,
      identityKey: bobSig.pub,
      encryptionKey: bobKem.publicKey,
      signingSeed: bobSig.seed,
      credential: 'account:bob',
    })
    const { commit: extCommit, nextState: bobNext } = await createPqMlsCommit({
      state: group,
      senderLeafIndex: null,
      senderIdentityKey: bobSig.pub,
      senderSigningSeed: bobSig.seed,
      externalCommitAuth: { credentialKind: 'keyring', proofHash: hashHex(12) },
      proposals: [{ kind: 'add', leaf: bobLeaf }],
    })
    // Fail closed when no external-commit policy callback is supplied!
    expect(verifyMlsCommitDeterministic(group, extCommit).ok).toBe(false)
    await expect(
      processPqMlsCommit({ state: group, commit: extCommit, myLeafIndex: 0, myKemSeed: aliceKemSeed }),
    ).rejects.toThrow('PQ_MLS_EXTERNAL_COMMIT_POLICY_REQUIRED')
    // Succeeds when explicitly authorized AND derives identical applicationSecret!
    expect(verifyMlsCommitDeterministic(group, extCommit, { authorizeExternalCommit: () => true }).ok).toBe(true)
    const aliceNext = await processPqMlsCommit({
      state: group,
      commit: extCommit,
      myLeafIndex: 0,
      myKemSeed: aliceKemSeed,
      authorizeExternalCommit: () => true,
    })
    expect(aliceNext.epoch).toBe(1)
    expect(bytesToHex(aliceNext.applicationSecret)).toBe(bytesToHex(bobNext.applicationSecret))
  })

  it('verifySignedFact rejects mismatched outerNoticeHeader.signer on public facts', () => {
    const alice = makeDsa('notice-alice')
    const bob = makeDsa('notice-bob')
    const signed = signFact(
      {
        v: 1,
        author: alice.pub,
        authorTime: 1000,
        target: { kind: 'log', logId: hashHex(7) },
        label: 'public',
        parts: [{ kind: 'command', topic: 'chat', command: 'say', input: { text: 'hello' } }],
      },
      alice.seed,
    )
    const forgedHeader = signOuterNoticeHeader(
      {
        v: 1,
        factHash: computeFactId(signed),
        group: 'public',
        epoch: 1,
        viewHash: hashHex(8),
        tags: ['ping'],
        signer: bob.pub,
      },
      bob.seed,
    )
    expect(verifySignedFact({ ...signed, outerNoticeHeader: forgedHeader })).toBe(false)
  })
})
