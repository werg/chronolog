import { describe, expect, it } from 'vitest'
import { signSettlementStatement, settlementSigningMessage, type ConsensusContract } from '@chronolog/authority/settlement'
import { assertValidReducersConfig, type JsonValue } from '@chronolog/protocol'
import { TopicKernel } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'

describe('shared settlement verifier resource policy', () => {
  it('verifies a real signed 256-member successor through the common session and honors exact-code fuel grants', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey }, privateLog: false,
      executionEnvironment: 'on-log', consensus: { members: [device.identity.publicKey], threshold: 1 }, fuel: 'trusted',
      limits: { maxFuel: 1, maxMemoryBytes: 64 * 1024 * 1024 } })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    try {
      const current = session.admission.consensus()!.contract
      // Distinct structurally valid public encodings suffice for the unselected members. One actual
      // private key signs both phases; threshold1 tests message capacity, not Byzantine tolerance.
      const prefix = Number.parseInt(device.identity.publicKey.slice(0, 4), 16)
      const members = [device.identity.publicKey, ...Array.from({ length: 255 }, (_, index) =>
        (prefix ^ (index + 1)).toString(16).padStart(4, '0') + device.identity.publicKey.slice(4))]
      expect(new Set(members).size).toBe(256)
      const next: ConsensusContract = { ...current, epoch: 1, config: { members, threshold: 1 } }
      const prepared = await session.admission.prepareSettlement({ throughMs: 1, next })
      if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
      const message = settlementSigningMessage(prepared.statement, 'readiness')
      expect(new TextEncoder().encode(message).length).toBeGreaterThan(65_536)
      expect(new TextEncoder().encode(message).length).toBeLessThan(2 * 1024 * 1024)
      const commit = await signSettlementStatement(prepared.statement, device.identity.privateKey)
      const readiness = await signSettlementStatement(prepared.statement, device.identity.privateKey, 'readiness')
      await session.admission.submitEvidence([{ kind: 'settlement', payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [commit] }, readiness: { signatures: [readiness] } } }])
      expect(session.admission.consensus()!.contract.epoch).toBe(1)
      const held = await session.settledReadView()
      expect(held.kind).toBe('settled'); if (held.kind === 'settled') held.capture.release()

      const config = assertValidReducersConfig(created.genesis.initialTopics.$reducers)
      expect(config.verifierFuel).toEqual({ mode: 'unmetered' })
      expect(config.unmetered).toContain(current.verifier.module)
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), scope: created.logId })
      await cas.putManyVerified(created.casNodes)
      const withoutPermission = { ...created.genesis, initialTopics: { ...created.genesis.initialTopics,
        $reducers: { ...config, unmetered: config.unmetered!.filter(ref => ref !== current.verifier.module) } as unknown as JsonValue } }
      const limited = new TopicKernel({ genesis: withoutPermission, cas })
      const receiver = new TopicKernel({ genesis: created.genesis, cas, verificationMaxFuel: 1 })
      try {
        expect(await limited.verifySettlementReadiness(next, prepared.statement, { signatures: [readiness] }, null, [])).toBe(false)
        await expect(receiver.verifySettlementReadiness(next, prepared.statement, { signatures: [readiness] }, null, []))
          .rejects.toThrow('OBSERVATION_KERNEL_UNBOUNDED_FUEL')
      } finally { limited.dispose(); receiver.dispose() }
    } finally { await session.close(); await device.close() }
  }, 30_000)
})
