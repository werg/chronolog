import { describe, expect, it } from 'vitest'
import { createLogIdentity } from '@chronolog/peer-session'
import { createAuditClaimFact, createBuildClaimFact, verifyRegistryClaimFacts } from './registry-client.js'

describe('Milestone 3: @chronolog/pack single-signed SignedFact build & audit claims', () => {
  it('verifies single-signed build claims and audit verdicts without double-signing and detects tampering/revocation', () => {
    const builder = createLogIdentity({ accountId: 'builder-1' })
    const auditor = createLogIdentity({ accountId: 'auditor-1' })
    const logId = 'a'.repeat(64)
    const drvRef = `cas:sha256-${'b'.repeat(64)}`
    const pkgRef = `cas:sha256-${'c'.repeat(64)}`

    const buildFact = createBuildClaimFact({
      logId,
      drvRef,
      outputRef: pkgRef,
      runtime: 'esm-quickjs',
      authorPublicKey: builder.publicKey,
      signingSeed: builder.signingSeed,
      authorTime: 1_700_000_000_000,
    })
    const auditFact = createAuditClaimFact({
      logId,
      pkgRef,
      drvRef,
      verdict: 'approved',
      notes: 'verified deterministic bundle',
      authorPublicKey: auditor.publicKey,
      signingSeed: auditor.signingSeed,
      authorTime: 1_700_000_001_000,
    })

    const verified = verifyRegistryClaimFacts({
      pkgRef,
      facts: [buildFact, auditFact],
      trustedBuilders: [builder.publicKeyHex],
      trustedAuditors: [auditor.publicKeyHex],
      minBuildAttestations: 1,
      requireAudit: true,
    })
    expect(verified.ok).toBe(true)
    expect(verified.revokedBy).toBeNull()
    expect(verified.buildSigners).toEqual([builder.publicKeyHex])
    expect(verified.auditSigners).toEqual([auditor.publicKeyHex])

    // Tampered signature is rejected cleanly
    const tamperedSig = new Uint8Array(buildFact.signature)
    tamperedSig[0] = (tamperedSig[0]! ^ 0xff) & 0xff
    const tamperedFact = { ...buildFact, signature: tamperedSig }
    const afterTamper = verifyRegistryClaimFacts({
      pkgRef,
      facts: [tamperedFact, auditFact],
      trustedBuilders: [builder.publicKeyHex],
      minBuildAttestations: 1,
    })
    expect(afterTamper.ok).toBe(false)
    expect(afterTamper.buildSigners).toHaveLength(0)

    // Revocation by trusted auditor fails verification
    const revokeFact = createAuditClaimFact({
      logId,
      pkgRef,
      verdict: 'revoked',
      notes: 'CVE found',
      authorPublicKey: auditor.publicKey,
      signingSeed: auditor.signingSeed,
    })
    const revoked = verifyRegistryClaimFacts({
      pkgRef,
      facts: [buildFact, auditFact, revokeFact],
      trustedBuilders: [builder.publicKeyHex],
      trustedAuditors: [auditor.publicKeyHex],
      minBuildAttestations: 1,
      requireAudit: true,
    })
    expect(revoked.ok).toBe(false)
    expect(revoked.revokedBy).toBe(auditor.publicKeyHex)
  })
})
