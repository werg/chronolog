import { describe, expect, it } from 'vitest'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { decodeFactPack, FACT_PACK_TAG, PackedFacts, type PackedEnvelope } from './fact-packs.js'

const author = 'aa'.repeat(1952)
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
    const other = 'ee'.repeat(1952)
    const facts = PackedFacts.decode(PackedFacts.empty().with([packHash], [[
      record(1, parent), record(2, child), record(3, child, 'shared-name', other),
    ]]).encode())
    expect(bytesToHex(facts.logIdAt(facts.recordsOf(record(1, parent).opId)[0]!))).toBe(parent)
    expect(facts.ownOpId(parent, author, 'encrypted/default', 'shared-name')).toBe(record(1, parent).opId)
    expect(facts.ownOpId(child, author, 'encrypted/default', 'shared-name')).toBe(record(2, child).opId)
    expect(facts.ownOpId(child, other, 'encrypted/default', 'shared-name')).toBe(record(3, child).opId)
    expect(facts.ownOpId(parent, author, 'encrypted/default', 'shared-name')).toBe(record(1, parent).opId)
    expect(facts.ownOpId(parent, other, 'encrypted/default', 'shared-name')).toBeUndefined()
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

  it('unions partial indexes monotonically and rejects conflicting metadata for the same digest', () => {
    const first = record(1, parent), second = record(2, child)
    const left = PackedFacts.empty().with([packHash], [[first]])
    const right = PackedFacts.empty().with(['ee'.repeat(32)], [[first, second]])
    const merged = left.merge(right)
    expect(merged.size).toBe(2)
    expect(merged.merge(left)).toBe(merged)
    expect(merged.merge(right)).toBe(merged)
    expect(merged.with(['ff'.repeat(32)], [[first, first]])).toBe(merged)
    for (const changed of [
      { logId: hexToBytes(child) }, { author: hexToBytes('cc'.repeat(1952)) }, { operationId: 'other' },
      { authorTimestampMs: 9n }, { group: child }, { epoch: 1 }, { opId: second.opId },
    ]) {
      expect(() => left.with([packHash], [[{ ...first, ...changed }]])).toThrow('FACT_PACK_METADATA_MISMATCH')
      const conflict = PackedFacts.empty().with([packHash], [[{ ...first, ...changed }]])
      expect(() => left.merge(conflict)).toThrow('FACT_PACK_METADATA_MISMATCH')
    }
  })

  it('rejects a repeated digest under another operation in a decoded index', () => {
    const encoded = PackedFacts.empty().with([packHash], [[record(1, parent), record(2, child)]]).encode()
    const fields = decodeCanonicalCbor(encoded, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(fields) || !(fields[5] instanceof Uint8Array)) throw new Error('expected index')
    const records = fields[5].slice()
    records.set(records.subarray(32, 64), 86 + 32)
    expect(() => PackedFacts.decode(encodeCanonicalCbor([...fields.slice(0, 5), records, ...fields.slice(6)]))).toThrow('FACT_PACKS_INVALID')
    expect(() => PackedFacts.decode(encodeCanonicalCbor([2n, ...fields.slice(1)]))).toThrow('FACT_PACKS_INVALID')
  })
})
