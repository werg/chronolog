import { expect, it } from 'vitest'
import fc from 'fast-check'
import { evidenceDigest } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { runEphemeralHostedSession, type RunEphemeralHostedSessionOptions } from '../../peer-session/src/hosted-runner.js'

it('round-trips newly verified observations and key exposures through hosted deltas without reviving revoked authority', async () => {
  const [owner, sourceOwner, newcomer] = await Promise.all([0, 1, 2].map(() =>
    openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
  const created = await createLogGenesis({ privateLog: true,
    creator: { publicKey: owner!.identity.publicKey, wrapKey: owner!.wrapKey.publicKey, reader: true, writer: true, administrator: true } })
  const sourceCreated = await createLogGenesis({ privateLog: false,
    creator: { publicKey: sourceOwner!.identity.publicKey, wrapKey: sourceOwner!.wrapKey.publicKey, reader: true, writer: true, administrator: true } })
  const target = await createApplicationSession({ device: owner!, genesis: created.genesisBytes,
    casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
  const source = await createApplicationSession({ device: sourceOwner!, genesis: sourceCreated.genesisBytes, casNodes: sourceCreated.casNodes })
  try {
    await target.observations.trustDevices({ source: source.logId, policy: { topic: '$devices', writer: true } })
    const grant = await source.observations.authorizeDevice({ target: target.logId,
      publicKey: newcomer!.identity.publicKey, wrapKey: newcomer!.wrapKey.publicKey })
    const initial = await target.exportFacts({ includePrivateCas: false })
    const input: RunEphemeralHostedSessionOptions = {
      genesisBytes: created.genesisBytes, signer: owner!.identity, wrapKey: owner!.wrapKey,
      epochKeys: new Map([[0, created.epoch0Key!]]), publicOps: initial.publicOps,
      encryptedEnvelopes: initial.encryptedEnvelopes, publicCasNodes: initial.casNodes,
      evidence: initial.evidence, maxSnapshotBytes: 0,
    }
    const admitted = await runEphemeralHostedSession(input, async session => {
      // Rehashed false claims still require independent replay and produce no evidence.
      const forged = { ...grant.packet, certificate: { ...grant.packet.certificate, result: { present: true as const, value: false } } }
      await expect(session.observations.receive(forged)).rejects.toThrow()
      await session.observations.admitDevice({ ...grant, publicKey: newcomer!.identity.publicKey, wrapKey: newcomer!.wrapKey.publicKey })
      return session.isWriter(newcomer!.identity.publicKey)
    })
    expect(admitted.value).toBe(true)
    expect(admitted.delta.newEvidence.filter(item => item.kind === 'observation')).toHaveLength(1)
    expect(admitted.delta.newEvidence.some(item => item.kind === 'key-exposure')).toBe(true)
    const initialEvidence = new Set(await Promise.all(initial.evidence.map(evidenceDigest)))
    const addedEvidence = await Promise.all(admitted.delta.newEvidence.map(evidenceDigest))
    expect(addedEvidence.every(id => !initialEvidence.has(id))).toBe(true)
    expect(new Set(addedEvidence).size).toBe(addedEvidence.length)
    expect(admitted.delta.newPublicCasNodes.length).toBeGreaterThan(0)
    expect(admitted.delta.newSealedPrivateCas).toHaveLength(0)
    expect(admitted.delta.newEnvelopes).toHaveLength(0)

    // A cold invocation receives only the original inputs and the returned delta,
    // including the CAS closure required to independently verify the new evidence.
    const granted: RunEphemeralHostedSessionOptions = {
      ...input, publicOps: [...input.publicOps, ...admitted.delta.newPublicOps],
      publicCasNodes: [...input.publicCasNodes, ...admitted.delta.newPublicCasNodes],
      evidence: [...initial.evidence, ...admitted.delta.newEvidence],
    }
    const omitted = await runEphemeralHostedSession({ ...granted, evidence: initial.evidence },
      async session => session.isWriter(newcomer!.identity.publicKey))
    expect(omitted.value, 'signed operations and CAS alone do not substitute for verified evidence').toBe(false)
    const reopened = await runEphemeralHostedSession(granted, async session => session.isWriter(newcomer!.identity.publicKey))
    expect(reopened.value).toBe(true)
    expect(reopened.delta.newPublicOps).toHaveLength(0)
    expect(reopened.delta.newEvidence).toHaveLength(0)

    await source.observations.revokeDevice(grant.generation)
    const revokedPacket = await source.observations.share('grant-' + grant.generation, target.logId)
    const revoked = await runEphemeralHostedSession(granted, async session => {
      await session.observations.receive(revokedPacket)
      return session.isWriter(newcomer!.identity.publicKey)
    })
    expect(revoked.value).toBe(false)
    expect(revoked.delta.newPublicOps).toHaveLength(0)
    expect(revoked.delta.newEvidence.filter(item => item.kind === 'observation')).toHaveLength(1)
    const allEvidence = [...granted.evidence!, ...revoked.delta.newEvidence]
    const publicCasNodes = [...granted.publicCasNodes, ...revoked.delta.newPublicCasNodes]
    await target.mergeFacts({ publicOps: admitted.delta.newPublicOps, encryptedEnvelopes: [],
      casNodes: publicCasNodes.map(node => ({ ...node, partition: 'public' })),
      retentions: [], evidence: allEvidence })
    expect(target.isWriter(newcomer!.identity.publicKey)).toBe(false)

    // Reordered and duplicated old evidence cannot restore the retired grant.
    await fc.assert(fc.asyncProperty(fc.shuffledSubarray(allEvidence, {
      minLength: allEvidence.length, maxLength: allEvidence.length,
    }), async evidence => {
      const cold = await runEphemeralHostedSession({ ...granted, publicCasNodes,
        evidence: [...evidence, ...admitted.delta.newEvidence] }, async session => session.isWriter(newcomer!.identity.publicKey))
      expect(cold.value).toBe(target.isWriter(newcomer!.identity.publicKey))
      expect(cold.delta.newPublicOps).toHaveLength(0)
      expect(cold.delta.newEvidence).toHaveLength(0)
    }), { numRuns: 3, seed: 3199 })
  } finally {
    await Promise.all([target.close(), source.close(), newcomer!.close()])
  }
})
