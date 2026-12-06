import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/protocol'
import { consensusContractId, settlementStatementId, signSettlementStatement, type ConsensusContract, type SettlementStatement } from '@chronolog/authority/settlement'
import { signConsensusTransport, verifyConsensusTransport, verifySettlementSignature, type ConsensusTransport } from '../../peer-session/src/consensus-config.js'
import { ref, testSigningKeys } from '../../../test/interpretation-fixtures.js'

describe('authenticated session consensus traffic', () => {
  it('binds real ML-DSA traffic to the on-log contract, epoch, sender, recipient, durable slot and bytes', async () => {
    const keys = await testSigningKeys(3), signers = keys.map(key => bytesToHex(key.publicKey())), members = [...signers].sort()
    const contract: ConsensusContract = { format: 'chronolog-consensus-contract/v1', epoch: 0, partition: 'log',
      verifier: { module: 'cas:sha256-' + ref(2), export: 'verify' },
      config: { members, threshold: 2, driver: { profile: 'raft-cft', faults: 1, engine: ref(3) } } }
    const message: ConsensusTransport = { format: 'chronolog-consensus-transport/v1', contract: consensusContractId(contract), epoch: 0,
      sender: signers[0]!, recipient: signers[1]!, slot: 'native/1', kind: 'raft', body: '010203' }
    const signed = await signConsensusTransport(message, keys[0]!)
    expect(verifyConsensusTransport(signed, contract, signers[1]!)).toBe(true)
    await fc.assert(fc.asyncProperty(fc.constantFrom('contract', 'epoch', 'sender', 'recipient', 'slot', 'kind', 'body'), async field => {
      const changes = { contract: ref(4), epoch: 1, sender: signers[2], recipient: signers[2], slot: 'native/2', kind: 'bft', body: '010204' }
      expect(verifyConsensusTransport({ ...signed, message: { ...message, [field]: changes[field] } }, contract, signers[1]!)).toBe(false)
    }), { numRuns: 28 })
    expect(verifyConsensusTransport(signed, contract, signers[2]!)).toBe(false)
    await expect(signConsensusTransport(message, keys[2]!)).rejects.toThrow('CONSENSUS_TRANSPORT_SIGNER')
    expect(verifyConsensusTransport({ ...signed, signature: signed.signature.slice(2) }, contract, signers[1]!)).toBe(false)
    const statement: SettlementStatement = { format: 'chronolog-input-settlement/v1', logId: ref(5), contract: message.contract, epoch: 0, height: 1,
      predecessor: null, throughMs: 1, delta: 'cas:sha256-' + ref(6), next: null, context: {} }
    const signature = await signSettlementStatement(statement, keys[0]!)
    expect(verifySettlementSignature(statement, signature, contract)).toBe(true)
    expect(verifySettlementSignature(statement, signature, contract, 'readiness')).toBe(false)
    expect(verifySettlementSignature({ ...statement, predecessor: ref(7) }, signature, contract)).toBe(false)
    expect(settlementStatementId({ ...statement, predecessor: ref(7) })).not.toBe(settlementStatementId(statement))
  })
})
