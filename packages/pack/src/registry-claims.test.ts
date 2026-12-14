import { describe, expect, it } from 'vitest'
import { createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session'
import { packReducers } from './packer.js'
import { RegistryClient, createAuditClaimFact, createBuildClaimFact, verifyRegistryClaimFacts } from './registry-client.js'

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
      drvRef,
      logId,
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
      drvRef,
      logId,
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
      drvRef,
      logId,
      facts: [buildFact, auditFact, revokeFact],
      trustedBuilders: [builder.publicKeyHex],
      trustedAuditors: [auditor.publicKeyHex],
      minBuildAttestations: 1,
      requireAudit: true,
    })
    expect(revoked.ok).toBe(false)
    expect(revoked.revokedBy).toBe(auditor.publicKeyHex)
  })

  describe('fails closed', () => {
    const logId = 'a'.repeat(64)
    const drvRef = `cas:sha256-${'b'.repeat(64)}`
    const pkgRef = `cas:sha256-${'c'.repeat(64)}`
    const builder = createLogIdentity({ accountId: 'builder-1' })
    const auditor = createLogIdentity({ accountId: 'auditor-1' })
    const stranger = createLogIdentity({ accountId: 'stranger' })
    const build = (who: ReturnType<typeof createLogIdentity>, over: { logId?: string; drvRef?: string; outputRef?: string } = {}) =>
      createBuildClaimFact({
        logId: over.logId ?? logId, drvRef: over.drvRef ?? drvRef, outputRef: over.outputRef ?? pkgRef, runtime: 'esm-quickjs',
        authorPublicKey: who.publicKey, signingSeed: who.signingSeed,
      })
    const audit = (who: ReturnType<typeof createLogIdentity>, verdict: 'approved' | 'revoked', over: { logId?: string; drvRef?: string } = {}) =>
      createAuditClaimFact({
        logId: over.logId ?? logId, pkgRef, ...(over.drvRef === undefined ? {} : { drvRef: over.drvRef }), verdict,
        authorPublicKey: who.publicKey, signingSeed: who.signingSeed,
      })
    const base = { pkgRef, drvRef, logId }

    it('does not verify zero claims and refuses to run without explicit trust', () => {
      const trusted = { ...base, trustedBuilders: [builder.publicKeyHex] }
      expect(verifyRegistryClaimFacts({ ...trusted, facts: [] }).ok).toBe(false)
      expect(() => verifyRegistryClaimFacts({ ...base, facts: [build(builder)] } as never)).toThrow('REGISTRY_TRUSTED_BUILDERS_REQUIRED')
      expect(() => verifyRegistryClaimFacts({ ...base, facts: [build(builder)], trustedBuilders: [] })).toThrow('REGISTRY_TRUSTED_BUILDERS_REQUIRED')
      for (const minBuildAttestations of [0, -1, 1.5, Number.NaN]) {
        expect(() => verifyRegistryClaimFacts({ ...trusted, facts: [build(builder)], minBuildAttestations })).toThrow('REGISTRY_MIN_BUILD_ATTESTATIONS_INVALID')
      }
      expect(verifyRegistryClaimFacts({ ...trusted, facts: [build(builder)] }).ok).toBe(true)
    })

    it('ignores revocations and approvals from keys nobody trusts', () => {
      const verified = verifyRegistryClaimFacts({
        ...base, facts: [build(builder), audit(stranger, 'revoked')],
        trustedBuilders: [builder.publicKeyHex], trustedAuditors: [auditor.publicKeyHex],
      })
      expect(verified.ok).toBe(true)
      expect(verified.revokedBy).toBeNull()
      // Without any configured auditor an arbitrary key cannot veto either.
      expect(verifyRegistryClaimFacts({ ...base, facts: [build(builder), audit(stranger, 'revoked')], trustedBuilders: [builder.publicKeyHex] }).ok).toBe(true)
      // An untrusted approval never satisfies requireAudit.
      expect(verifyRegistryClaimFacts({
        ...base, facts: [build(builder), audit(stranger, 'approved')], trustedBuilders: [builder.publicKeyHex], trustedAuditors: [auditor.publicKeyHex], requireAudit: true,
      }).ok).toBe(false)
      // A trusted builder or auditor revocation does count.
      expect(verifyRegistryClaimFacts({ ...base, facts: [build(builder), audit(builder, 'revoked')], trustedBuilders: [builder.publicKeyHex] }).revokedBy).toBe(builder.publicKeyHex)
      expect(verifyRegistryClaimFacts({ ...base, facts: [build(builder), audit(auditor, 'revoked')], trustedBuilders: [builder.publicKeyHex], trustedAuditors: [auditor.publicKeyHex] }).ok).toBe(false)
    })

    it('counts only claims for this derivation and this log', () => {
      const trustedBuilders = [builder.publicKeyHex]
      const otherDrv = `cas:sha256-${'d'.repeat(64)}`
      const otherLog = 'e'.repeat(64)
      expect(verifyRegistryClaimFacts({ ...base, facts: [build(builder, { drvRef: otherDrv })], trustedBuilders }).ok).toBe(false)
      expect(verifyRegistryClaimFacts({ ...base, facts: [build(builder, { logId: otherLog })], trustedBuilders }).ok).toBe(false)
      // Verdicts for another log or another derivation do not revoke this build.
      const scoped = verifyRegistryClaimFacts({
        ...base, facts: [build(builder), audit(auditor, 'revoked', { logId: otherLog }), audit(auditor, 'revoked', { drvRef: otherDrv })],
        trustedBuilders, trustedAuditors: [auditor.publicKeyHex],
      })
      expect(scoped.ok).toBe(true)
      expect(scoped.revokedBy).toBeNull()
      // The same verdict for this derivation does.
      expect(verifyRegistryClaimFacts({ ...base, facts: [build(builder), audit(auditor, 'revoked', { drvRef })], trustedBuilders, trustedAuditors: [auditor.publicKeyHex] }).ok).toBe(false)
    })

    it('drops a builder that signed two different outputs for one derivation', () => {
      const other = `cas:sha256-${'9'.repeat(64)}`
      const second = createLogIdentity({ accountId: 'builder-2' })
      const verified = verifyRegistryClaimFacts({
        ...base, facts: [build(builder), build(builder, { outputRef: other }), build(second)],
        trustedBuilders: [builder.publicKeyHex, second.publicKeyHex], minBuildAttestations: 2,
      })
      expect(verified.equivocators).toEqual([builder.publicKeyHex])
      expect(verified.buildSigners).toEqual([second.publicKeyHex])
      expect(verified.ok).toBe(false)
    })
  })
})

describe('registry packages on application logs', () => {
  it('publishes a packed reducer once and installs its verified public DAG into a second log', async () => {
    const host = new LogService()
    const identity = createLogIdentity()
    const open = async (topic: string) => {
      const genesis = await createLog(host, {
        creator: identity, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: [topic] }],
      })
      const app = await LogApplicationSession.open({ host, genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      return app
    }
    const registry = await open('packages')
    const target = await open('counter')
    try {
      const client = await RegistryClient.bind(registry)
      const bundle = await packReducers({
        entries: { counter: { source: 'export default { reduce(s, tx) { return { ok: true, state: (s ?? 0) + tx.payload } } }' } },
        verify: false,
      })
      const release = { name: 'counter', version: '1.0.0', pkgRef: bundle.imports.counter!, casNodes: bundle.casNodes }
      expect((await (await client.publish(release)).materialized()).outcome).toBe('accepted')
      expect((await (await client.publish(release)).materialized()).rejectionCode).toBe('version_already_exists')
      expect(await client.versions('counter')).toMatchObject([{ version: '1.0.0', pkgRef: release.pkgRef }])
      await expect(client.installInto(target, { name: 'counter', requireAudit: true })).rejects.toThrow('REGISTRY_AUDIT_REQUIRED')
      await client.attestAudit({ pkgRef: release.pkgRef, verdict: 'approved' })
      await expect(client.installInto(target, { name: 'counter', requireAudit: true, trustedAuditors: [] })).rejects.toThrow('REGISTRY_AUDIT_REQUIRED')
      await registry.sync()
      const reader = await LogApplicationSession.open({ host, genesis: registry.genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      try {
        await reader.sync()
        await new RegistryClient(reader).installInto(target, { name: 'counter', requireAudit: true, trustedAuditors: [identity.publicKeyHex] })
      } finally {
        await reader.close()
      }
      expect((await (await target.write('counter', 'add', 7)).materialized()).outcome).toBe('accepted')
      expect(target.topic('counter')).toBe(7)
    } finally {
      await registry.close()
      await target.close()
    }
  })
})
