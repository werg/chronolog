import { expect, it } from 'vitest'
import fc from 'fast-check'
import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, utf8, type CborMapKey, type CborValue } from '@chronolog/canonical'
import {
  canonicalEventPayload, decodeOperationCore, decodeTrustedOperationCore, destroySigningPrivateKey,
  encodeOperationCore, generateSigningKeyPair, MAX_EVENT_BYTES, MAX_OP_ATTESTATION_BYTES,
  signOperationCore, verifySignedOperation, type JsonValue, type OperationCore,
} from '@chronolog/protocol'
import { checkedApplicationInputSchema, parseApplicationInput, signHostAttestationV2, type ApplicationInputSchema } from '@chronolog/authority'

const textFragment = fc.array(fc.constantFrom('a', 'é', '界', '🙂', '"', '\\', '\n', '\u0000'), { minLength: 1, maxLength: 32 }).map(parts => parts.join(''))

it('generated PQ inputs share the exact 64 KiB UTF-8 limit, including JSON escaping and aggregate key bytes', () => {
  expect(MAX_EVENT_BYTES).toBe(65_536)
  fc.assert(fc.property(fc.integer({ min: 1, max: 8 }), textFragment, (recipientCount, text) => {
    const recipients = Array.from({ length: recipientCount }, (_, index) => index.toString(16).repeat(3904))
    for (const explicitBound of [false, true]) {
      const schema: ApplicationInputSchema = checkedApplicationInputSchema({
        type: 'object', properties: {
          recipients: { type: 'array', items: { type: 'string', minLength: 3904, maxLength: 3904 }, maxItems: 16 },
          sealedBox: { type: 'string', ...(explicitBound ? { maxLength: 65_536 } : {}) },
          text: { type: 'string' },
        }, required: ['recipients', 'sealedBox', 'text'], additionalProperties: false,
      })
      // Independent byte oracle: JSON key ordering cannot change its UTF-8 byte length.
      // The ASCII suffix lets every generated escaped/multibyte prefix hit an exact boundary.
      const empty = { recipients, sealedBox: '', text }
      const overhead = utf8(JSON.stringify(empty)).byteLength
      for (const size of [65_535, 65_536, 65_537]) {
        const input = { ...empty, sealedBox: 'x'.repeat(size - overhead) }
        expect(utf8(JSON.stringify(input))).toHaveLength(size)
        if (size <= 65_536) {
          expect(utf8(canonicalEventPayload(input))).toHaveLength(size)
          const parsed = parseApplicationInput(schema, input)
          expect(parsed).toEqual(input)
          expect(Object.isFrozen(parsed)).toBe(true)
          expect(Object.isFrozen((parsed as { recipients: readonly string[] }).recipients)).toBe(true)
        } else {
          expect(() => canonicalEventPayload(input)).toThrow('JSON payload is too large')
          expect(() => parseApplicationInput(schema, input)).toThrow('JSON payload is too large')
        }
      }
    }
  }), { numRuns: 16, seed: 64001 })
})

it('the increased byte allowance preserves schema, nesting and value-count fences', () => {
  expect(checkedApplicationInputSchema({ type: 'string', maxLength: 65_536 })).toEqual({ type: 'string', maxLength: 65_536 })
  for (const field of ['minLength', 'maxLength'] as const) {
    expect(() => checkedApplicationInputSchema({ type: 'string', [field]: 65_537 })).toThrow('APPLICATION_SCHEMA_INVALID')
  }
  expect(() => canonicalEventPayload(Array.from({ length: 4096 }, () => null))).toThrow('JSON payload is too complex')
  let deep: JsonValue = null
  for (let depth = 0; depth < 33; depth++) deep = [deep]
  expect(() => canonicalEventPayload(deep)).toThrow('JSON payload is too complex')
})

it('generated signed PQ attestations enforce the exact 16 KiB CBOR payload bound on authoring and both decode paths', async () => {
  expect(MAX_OP_ATTESTATION_BYTES).toBe(16_384)
  const author = await generateSigningKeyPair(), host = await generateSigningKeyPair()
  const core: OperationCore = {
    version: 1, logId: new Uint8Array(32).fill(1), author: author.publicKeyBytes,
    operationId: 'pq-bounds', authorTimestampMs: 100n, nonce: new Uint8Array(16).fill(2),
    visibility: 'public', updates: [{ topic: 'notes', input: { action: 'add' } }],
  }
  try {
    await fc.assert(fc.asyncProperty(textFragment, async prefix => {
      for (const size of [16_383, 16_384, 16_385]) {
        let payload = {
          logId: bytesToHex(core.logId), publicKey: bytesToHex(author.publicKeyBytes),
          issuerKey: bytesToHex(host.publicKeyBytes), issuedAt: 1, expiresAtMs: 1000, padding: prefix,
        }
        // Encode the raw wire map independently of the operation/JSON codec's size guard.
        const wirePayload = () => new Map<string, CborValue>(Object.entries(payload).map(([key, value]) => [key, typeof value === 'number' ? BigInt(value) : value]))
        payload = { ...payload, padding: prefix + 'x'.repeat(size - encodeCanonicalCbor(wirePayload()).byteLength) }
        const excess = encodeCanonicalCbor(wirePayload()).byteLength - size
        payload = { ...payload, padding: payload.padding.slice(0, payload.padding.length - excess) }
        expect(encodeCanonicalCbor(wirePayload())).toHaveLength(size)
        const attestation = await signHostAttestationV2(payload, { publicKey: bytesToHex(host.publicKeyBytes), privateKey: host.privateKey })
        const attested = { ...core, attestation }
        if (size <= 16_384) {
          const signed = await signOperationCore(attested, author.privateKey)
          expect((await verifySignedOperation(signed)).core).toEqual(attested)
          expect(decodeTrustedOperationCore(signed.coreBytes)).toEqual(attested)
        } else {
          expect(() => encodeOperationCore(attested)).toThrow('Operation attestation exceeds size limit')
          // A peer or persisted record can bypass the authoring encoder. Both readers must
          // enforce the same bound even when the surrounding CBOR is canonical.
          const raw = assertCanonicalCbor(encodeOperationCore(core), DEFAULT_DECODE_LIMITS) as Map<CborMapKey, CborValue>
          raw.set(12n, [wirePayload(), hexToBytes(attestation.signature)])
          const bytes = encodeCanonicalCbor(raw)
          expect(() => decodeOperationCore(bytes)).toThrow('Operation attestation exceeds size limit')
          expect(() => decodeTrustedOperationCore(bytes)).toThrow('Operation attestation exceeds size limit')
        }
      }
    }), { numRuns: 8, seed: 16001 })
  } finally {
    destroySigningPrivateKey(author.privateKey)
    destroySigningPrivateKey(host.privateKey)
  }
})
