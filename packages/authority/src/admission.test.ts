import { describe, expect, it } from 'vitest'
import { HOST_ATTESTATION_MAX_AGE_MS, HOST_ATTESTATION_SKEW_MS } from '@chronolog/protocol'
import { createSigningIdentity } from './codec.js'
import {
  computeIncludedSetDigest,
  evaluateAdmission,
  signAdmissionCheckpoint,
  hostAttestationTimeError,
  signHostAttestationV2,
  verifyHostAttestationV2,
  type AdmissionCheckpointPayload,
  type HostAttestationPayload,
  type AdmissionEvidence,
} from './admission.js'
import type { InputSettlement, SettlementOperation } from './settlement.js'

const LOG_ID = 'a'.repeat(64)
const ROOT_A = '1'.repeat(64)
const HIST_A = '2'.repeat(64)

/** A settlement that classifies each operation from a fixed table (everything else stays open). */
function fakeSettlement(table: Readonly<Record<string, 'included' | 'excluded'>>): InputSettlement {
  return {
    classify: (op: SettlementOperation) => table[op.opId] ?? 'open',
  } as unknown as InputSettlement
}

describe('@chronolog/authority admission', () => {
  it('evaluates external evidence via state-defined evaluator and enforces pinned frontier non-rewinding', async () => {
    const signer = await createSigningIdentity()
    const opIncluded = 'b'.repeat(64)
    const opLateBackdated = 'c'.repeat(64)
    const opAfter = 'd'.repeat(64)

    const payload: AdmissionCheckpointPayload = {
      logId: LOG_ID,
      epochId: 'e'.repeat(64),
      closedThroughMs: 100n,
      includedSetDigest: computeIncludedSetDigest([opIncluded]),
      historyDigest: HIST_A,
      stateRoot: ROOT_A,
      derivation: { drvRef: `cas:sha256-${'4'.repeat(64)}`, outputRef: `cas:sha256-${'5'.repeat(64)}`, runtime: 'chronolog/replay/v1' },
      coverageRef: `cas:sha256-${'6'.repeat(64)}`,
    }
    const sig = await signAdmissionCheckpoint(payload, signer)
    const ev: AdmissionEvidence = { kind: 'checkpoint', payload, data: { signatures: [sig] } }

    const decision = await evaluateAdmission({
      logId: LOG_ID,
      ops: [
        { opId: opIncluded, author: signer.publicKey, authorTimestampMs: 50n, visibility: 'public' },
        { opId: opLateBackdated, author: signer.publicKey, authorTimestampMs: 75n, visibility: 'public' },
        { opId: opAfter, author: signer.publicKey, authorTimestampMs: 150n, visibility: 'public' },
      ],
      evidence: [ev],
      evaluator: async ({ evidence }) => ({
        closedThroughMs: 100,
        includedOpIds: [opIncluded],
        verifiedEvidenceIndices: evidence.length > 0 ? [0] : [],
        latestCheckpointIndex: evidence.length > 0 ? 0 : null,
      }),
    })

    expect(decision.closedThroughMs).toBe(100n)
    expect(decision.includedOpIds.has(opIncluded)).toBe(true)
    expect(decision.excludedOpIds.has(opLateBackdated)).toBe(true)
    expect(decision.excludedOpIds.has(opAfter)).toBe(false)
    expect(decision.verifiedEvidence).toHaveLength(1)

    // Later evidence cannot add an operation behind the locally pinned frontier.
    const pinnedDecision = await evaluateAdmission({
      logId: LOG_ID,
      ops: [
        { opId: opIncluded, author: signer.publicKey, authorTimestampMs: 50n, visibility: 'public' },
        { opId: opLateBackdated, author: signer.publicKey, authorTimestampMs: 75n, visibility: 'public' },
      ],
      evidence: [ev],
      evaluator: () => ({ closedThroughMs: 120, includedOpIds: [opLateBackdated], latestCheckpointIndex: 0 }),
      pinnedFrontier: {
        closedThroughMs: 100n,
        stateRoot: ROOT_A,
        historyDigest: HIST_A,
        includedOpIds: [opIncluded],
      },
    })
    expect(pinnedDecision.closedThroughMs).toBe(120n)
    expect(pinnedDecision.includedOpIds.has(opIncluded)).toBe(true)
    expect(pinnedDecision.includedOpIds.has(opLateBackdated)).toBe(false)
    expect(pinnedDecision.excludedOpIds.has(opLateBackdated)).toBe(true)
    expect(pinnedDecision.latestCheckpoint).toBeNull()
  })

  it('applies the pinned frontier after input settlements so a settlement cannot re-include a pinned-out op', async () => {
    const pinnedIn = 'b'.repeat(64)
    const pinnedOut = 'c'.repeat(64)
    const after = 'd'.repeat(64)
    const author = 'f'.repeat(3904)
    const ops = [
      { opId: pinnedIn, author, authorTimestampMs: 10n, visibility: 'public' as const },
      { opId: pinnedOut, author, authorTimestampMs: 20n, visibility: 'public' as const },
      { opId: after, author, authorTimestampMs: 200n, visibility: 'public' as const },
    ]
    const pinnedFrontier = { closedThroughMs: 100n, stateRoot: ROOT_A, historyDigest: HIST_A, includedOpIds: [pinnedIn] }
    // The settlement includes the pinned-out op and excludes the pinned-in one; the pin wins on both.
    const settlements = new Map([['public', fakeSettlement({ [pinnedOut]: 'included', [pinnedIn]: 'excluded', [after]: 'included' })]])
    const decision = await evaluateAdmission({
      logId: LOG_ID, ops, evidence: [], pinnedFrontier,
      evaluator: () => ({ settlements, closedThroughMs: 50, includedOpIds: [pinnedOut] }),
    })
    expect(decision.includedOpIds.has(pinnedIn)).toBe(true)
    expect(decision.excludedOpIds.has(pinnedIn)).toBe(false)
    expect(decision.includedOpIds.has(pinnedOut)).toBe(false)
    expect(decision.excludedOpIds.has(pinnedOut)).toBe(true)
    // Behind the pin nothing changes: a settled op after the closed frontier is still included.
    expect(decision.includedOpIds.has(after)).toBe(true)
    expect(decision.closedThroughMs).toBe(100n)
  })

  it('lets one overlapping settlement scope exclude an op that another includes, in any order', async () => {
    const op = { opId: 'b'.repeat(64), author: 'f'.repeat(3904), authorTimestampMs: 5n, visibility: 'public' as const }
    const accepts = fakeSettlement({ [op.opId]: 'included' })
    const rejects = fakeSettlement({ [op.opId]: 'excluded' })
    for (const order of [[accepts, rejects], [rejects, accepts]] as const) {
      const settlements = new Map(order.map((s, i) => [`scope-${i}`, s] as const))
      const decision = await evaluateAdmission({
        logId: LOG_ID, ops: [op], evidence: [],
        evaluator: () => ({ settlements, closedThroughMs: 10 }),
      })
      expect(decision.excludedOpIds.has(op.opId)).toBe(true)
      expect(decision.includedOpIds.has(op.opId)).toBe(false)
    }
  })

  it('signs and verifies host attestations bound to a log and an expiry (chronolog/host-attestation/v2)', async () => {
    const host = await createSigningIdentity()
    const att = await signHostAttestationV2({ logId: LOG_ID, publicKey: 'f'.repeat(3904), issuedAt: 500, expiresAtMs: 1_000, accountId: 'acct-1' }, host)
    expect(await verifyHostAttestationV2(att, host.publicKey, { logId: LOG_ID, atMs: 999 })).toBe(true)
    const other = await createSigningIdentity()
    expect(await verifyHostAttestationV2(att, other.publicKey, { logId: LOG_ID, atMs: 999 })).toBe(false)
    // Replay into another log or after expiry is rejected.
    expect(await verifyHostAttestationV2(att, host.publicKey, { logId: 'b'.repeat(64), atMs: 999 })).toBe(false)
    expect(await verifyHostAttestationV2(att, host.publicKey, { logId: LOG_ID, atMs: 1_000 })).toBe(false)
    // Unbound payloads cannot be signed at all.
    await expect(signHostAttestationV2({ logId: LOG_ID, publicKey: 'f'.repeat(3904), issuedAt: 1, expiresAtMs: 0 }, host)).rejects.toThrow('HOST_ATTESTATION_EXPIRY_INVALID')
    await expect(signHostAttestationV2({ logId: LOG_ID, publicKey: 'f'.repeat(3904), expiresAtMs: 5 } as unknown as HostAttestationPayload, host)).rejects.toThrow('HOST_ATTESTATION_ISSUED_INVALID')
    await expect(signHostAttestationV2({ logId: LOG_ID, publicKey: 'f'.repeat(3904), issuedAt: 5, expiresAtMs: 5 }, host)).rejects.toThrow('HOST_ATTESTATION_ISSUED_INVALID')
    await expect(signHostAttestationV2({ logId: 'nope', publicKey: 'f'.repeat(3904), issuedAt: 1, expiresAtMs: 5 }, host)).rejects.toThrow()
  })

  it('confines a public policy decision to its scope while preserving explicit local frontier authority', async () => {
    const control = { opId: 'b'.repeat(64), author: 'f'.repeat(3904), authorTimestampMs: 1n, visibility: 'public' as const }
    const privateFact = { opId: 'c'.repeat(64), author: control.author, authorTimestampMs: 2n, visibility: 'encrypted' as const }
    const request = {
      logId: LOG_ID, ops: [control, privateFact], policyOps: [control], evidence: [],
      evaluator: () => ({ closedThroughMs: 10n, includedOpIds: [control.opId, privateFact.opId], excludedOpIds: [privateFact.opId] }),
    }
    const decision = await evaluateAdmission(request)
    expect([...decision.includedOpIds]).toEqual([control.opId])
    expect(decision.excludedOpIds.has(privateFact.opId)).toBe(false)
    const pinned = await evaluateAdmission({ ...request, pinnedFrontier: { closedThroughMs: 10n, stateRoot: ROOT_A, historyDigest: HIST_A, includedOpIds: [control.opId, privateFact.opId] } })
    expect(pinned.includedOpIds.has(privateFact.opId)).toBe(true)
  })

  it('bounds an attestation to its issue window, from the operation timestamp only', () => {
    const p = { issuedAt: 1_000_000, expiresAtMs: 1_000_000 + 2 * HOST_ATTESTATION_MAX_AGE_MS }
    expect(hostAttestationTimeError(p, 1_000_000)).toBeNull()
    expect(hostAttestationTimeError(p, 1_000_000 - HOST_ATTESTATION_SKEW_MS)).toBeNull()
    expect(hostAttestationTimeError(p, 1_000_000 - HOST_ATTESTATION_SKEW_MS - 1)).toBe('attestation_not_yet_valid')
    expect(hostAttestationTimeError(p, 1_000_000 + HOST_ATTESTATION_MAX_AGE_MS)).toBeNull()
    expect(hostAttestationTimeError(p, 1_000_000 + HOST_ATTESTATION_MAX_AGE_MS + 1)).toBe('attestation_stale')
    expect(hostAttestationTimeError(p, p.expiresAtMs)).toBe('attestation_expired')
    expect(hostAttestationTimeError({ expiresAtMs: 5 }, 1)).toBe('attestation_issued_invalid')
  })
})
