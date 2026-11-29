import { describe, expect, it } from 'vitest'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { decodeFactPack, FACT_PACK_TAG, PackedFacts, type PackedEnvelope } from './fact-packs.js'

const author = 'aa'.repeat(32)
const parent = 'bb'.repeat(32)
const child = 'cc'.repeat(32)
const packHash = 'dd'.repeat(32)
const record = (op: number, logId: string, key = 'shared-name', signer = author): PackedEnvelope => ({
  opId: op.toString(16).padStart(64, '0'), digest: (op + 10).toString(16).padStart(64, '0'),
  logId: hexToBytes(logId), author: hexToBytes(signer), authorTimestampMs: BigInt(op),
  group: 'default', epoch: 0, operationId: key, raw: new Uint8Array([op]),
})

describe('fact-pack index metadata', () => {
  it('preserves the signed target and keeps own retry namespaces separate after decoding', () => {
    const other = 'ee'.repeat(32)
    const facts = PackedFacts.decode(PackedFacts.empty().with([packHash], [[
      record(1, parent), record(2, child), record(3, child, 'shared-name', other),
    ]]).encode())
    expect(bytesToHex(facts.logIdAt(facts.recordsOf(record(1, parent).opId)[0]!))).toBe(parent)
    expect(facts.ownOpId(parent, author, 'shared-name')).toBe(record(1, parent).opId)
    expect(facts.ownOpId(child, author, 'shared-name')).toBe(record(2, child).opId)
    expect(facts.ownOpId(child, other, 'shared-name')).toBe(record(3, child).opId)
    expect(facts.ownOpId(parent, author, 'shared-name')).toBe(record(1, parent).opId)
    expect(facts.ownOpId(parent, other, 'shared-name')).toBeUndefined()
  })

  it('round-trips UTF-8 operation names and rejects an invalid target index or offset', () => {
    const encoded = PackedFacts.empty().with([packHash], [[record(1, parent, 'é'), record(2, child, '雪')]]).encode()
    const facts = PackedFacts.decode(encoded)
    expect(facts.operationIdAt(0)).toBe('é')
    expect(facts.operationIdAt(1)).toBe('雪')
    const fields = decodeCanonicalCbor(encoded, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(fields) || !(fields[5] instanceof Uint8Array) || !(fields[7] instanceof Uint8Array)) throw new Error('expected index')
    const records = fields[5].slice()
    records[84] = 255; records[85] = 255
    expect(() => PackedFacts.decode(encodeCanonicalCbor([...fields.slice(0, 5), records, ...fields.slice(6)]))).toThrow('FACT_PACKS_INVALID')
    const ends = fields[7].slice()
    new DataView(ends.buffer).setUint32(0, 0, false)
    expect(() => PackedFacts.decode(encodeCanonicalCbor([...fields.slice(0, 7), ends]))).toThrow('FACT_PACKS_INVALID')
    expect(() => PackedFacts.decode(encodeCanonicalCbor([1n, ...fields.slice(1)]))).toThrow('FACT_PACKS_INVALID')
  })

  it('rejects a repeated envelope digest instead of replacing its first body', () => {
    const digest = hexToBytes(record(1, parent).digest)
    expect(() => decodeFactPack(encodeCanonicalCbor([FACT_PACK_TAG, [[digest, new Uint8Array([1])], [digest, new Uint8Array([2])]]]))).toThrow('FACT_PACK_INVALID')
  })
})
