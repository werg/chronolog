import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, protocolInterpretationValue, assertProtocolInterpretationValue, signProtocolMessage, verifyProtocolMessage, type ProtocolMessage } from '@chronolog/protocol'
import { ref, testSigningKeys } from '../../../test/interpretation-fixtures.js'

describe('Layer 3 — authenticated protocol messages and exact consensus values', () => {
  it('binds real ML-DSA traffic to configuration, epoch, sender, recipient, durable sequence and bytes', async () => {
    const keys = await testSigningKeys(3), members = keys.map(key => bytesToHex(key.publicKey()))
    const message: ProtocolMessage = { format: 'chronolog-protocol-message/v1', configuration: ref(1), epoch: ref(2), sender: members[0]!, recipient: members[1]!, sequence: 1, body: '010203' }
    const signed = await signProtocolMessage(message, keys[0]!), context = { configuration: message.configuration, epoch: message.epoch, recipient: message.recipient, members }
    expect(verifyProtocolMessage(signed, context)).toBe(true)
    await fc.assert(fc.asyncProperty(fc.constantFrom('configuration', 'epoch', 'sender', 'recipient', 'sequence', 'body'), async field => {
      const changes: Record<string, unknown> = { configuration: ref(4), epoch: ref(5), sender: members[2], recipient: members[2], sequence: 2, body: '010204' }
      expect(verifyProtocolMessage({ ...signed, message: { ...message, [field]: changes[field] } }, context)).toBe(false)
    }), { numRuns: 24 })
    expect(verifyProtocolMessage(signed, { ...context, recipient: members[2]! })).toBe(false)
    expect(verifyProtocolMessage(signed, { ...context, members: members.slice(1) })).toBe(false)
    await expect(signProtocolMessage(message, keys[2]!)).rejects.toThrow('PROTOCOL_MESSAGE_SIGNER')
    expect(verifyProtocolMessage({ ...signed, signature: signed.signature.slice(2) }, context)).toBe(false)
  })
  it('makes a predecessor part of the value identity and refuses extra fields or substituted commitments', () => {
    fc.assert(fc.property(fc.integer({ min: 1, max: 100_000 }), number => {
      const original = protocolInterpretationValue(ref(number), ref(number + 1), null)
      const successor = protocolInterpretationValue(original.proposal, original.revision, ref(number + 2))
      expect(successor.id).not.toBe(original.id)
      expect(() => assertProtocolInterpretationValue(original)).not.toThrow()
      expect(() => assertProtocolInterpretationValue({ ...successor, id: original.id })).toThrow('PROTOCOL_VALUE_INVALID')
      expect(() => assertProtocolInterpretationValue({ ...original, verified: true } as typeof original)).toThrow('PROTOCOL_VALUE_INVALID')
    }), { numRuns: 40 })
  })
})
