import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, hashDomainSync, perfCounters, resetPerfCounters, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { encodeCanonicalJsonCbor, type JsonValue } from '@chronolog/protocol'
import { jsonDigest, normalizeShared, type JsonDigest } from './json-tree.js'

/** Independent uncached definition, including the pre-existing direct-call float representation. */
function referenceDigest(value: JsonValue): JsonDigest & { raw: Uint8Array } {
  const primitive = (v: JsonValue): CborValue => {
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
    if (typeof v === 'number') return Number.isSafeInteger(v) ? BigInt(v) : new Map<CborMapKey, CborValue>([['$f', JSON.stringify(v)]])
    throw new TypeError('JSON_DIGEST_NOT_PRIMITIVE')
  }
  let childBytes = 0, links = 0
  const child = (v: JsonValue): CborValue => {
    if (v === null || typeof v !== 'object') return primitive(v)
    const digest = referenceDigest(v)
    childBytes += digest.bytes; links++
    return digest.raw
  }
  const shallow: CborValue = value === null || typeof value !== 'object' ? primitive(value)
    : Array.isArray(value) ? value.map(child)
      : new Map(Object.keys(value).map(k => [k, child((value as Readonly<Record<string, JsonValue>>)[k]!)]))
  const encoded = encodeCanonicalCbor(shallow), raw = hashDomainSync('topic', encoded)
  return { hash: bytesToHex(raw), bytes: encoded.length - 34 * links + childBytes, raw }
}

function summary(value: JsonValue): JsonDigest {
  const { hash, bytes } = referenceDigest(value)
  return { hash, bytes }
}

describe('JSON container digest value memo', () => {
  it('preserves exact canonical roots and sizes across copies, insertion order, Unicode and numeric representations', () => {
    const values: JsonValue[] = [
      null, true, false, -0, 7, 1.25, Number.MIN_VALUE, Number.MAX_VALUE, Number.MAX_SAFE_INTEGER + 1, '🌳',
      [], {}, [null, -0, true, '🦑', 1.25],
      { z: { '🌳': [1, 2.5, null], a: { nested: false } }, a: ['scalar', {}, []] },
      Object.fromEntries([['__proto__', { safe: true }], ['10', 10], ['2', 2], ['\u0000', 'nul'], ['é', 'text']]),
    ]
    for (const value of values) {
      const expected = summary(value)
      expect(jsonDigest(value)).toEqual(expected)
      expect(jsonDigest(structuredClone(value))).toEqual(expected)
      expect(expected.bytes).toBe(encodeCanonicalJsonCbor(value).length)
      if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
        expect(jsonDigest(Object.fromEntries(Object.entries(value).reverse()))).toEqual(expected)
      }
    }
    expect(jsonDigest({ n: -0 })).toEqual(jsonDigest({ n: 0 }))
  })

  it('separates primitive values, container references, float wrappers, arrays and object keys', () => {
    const emptyHash = jsonDigest({}).hash
    const values: JsonValue[] = [
      { value: null }, { value: false }, { value: 0 }, { value: '0' },
      { value: 1.5 }, { value: { $f: '1.5' } }, [1.5], { 0: 1.5 },
      { value: [null] }, { value: {} }, { value: emptyHash },
      { value: ['ref', emptyHash, 1] }, { value: ['integer', 0] },
      { 'a:b': 'c' }, { a: 'b:c' }, { '"],[': '\u0000' },
    ]
    const hashes = values.map(value => {
      const expected = summary(value)
      expect(jsonDigest(value)).toEqual(expected)
      expect(jsonDigest(structuredClone(value))).toEqual(expected)
      return expected.hash
    })
    expect(new Set(hashes).size).toBe(values.length)
  })

  it('avoids real encoding and hashing work for reconstructed state while changed paths still change the root', () => {
    const state = { admission: { members: Object.fromEntries(Array.from({ length: 24 }, (_, n) => [`member-${n}`, {
      account: `digest-reconstruction-${n}`, roles: ['reader', 'writer'], admitted: n,
    }])) } }
    const expected = summary(state)
    resetPerfCounters()
    expect(jsonDigest(state)).toEqual(expected)
    const initialEncodes = perfCounters()['cbor.encode']!
    expect(initialEncodes).toBeGreaterThan(24)
    resetPerfCounters()
    for (let n = 0; n < 32; n++) expect(jsonDigest(structuredClone(state))).toEqual(expected)
    expect(perfCounters()['cbor.encode'] ?? 0).toBe(0)
    expect(perfCounters().sha256Sync ?? 0).toBe(0)

    const changed = structuredClone(state)
    changed.admission.members['member-12']!.account = 'new-digest-account'
    const changedExpected = summary(changed)
    resetPerfCounters()
    expect(jsonDigest(changed)).toEqual(changedExpected)
    expect(changedExpected.hash).not.toBe(expected.hash)
    expect(perfCounters()['cbor.encode']).toBeGreaterThan(0)
    expect(perfCounters()['cbor.encode']).toBeLessThan(initialEncodes / 2)
    expect(perfCounters().sha256Sync).toBe(perfCounters()['cbor.encode'])
  })

  it('keeps shared hash bytes private and exposes only immutable digest summaries', () => {
    const value = { immutable: { data: [42, 'memo-mutation'] } }
    const expected = summary(value), digest = jsonDigest(value)
    expect(Object.keys(digest).sort()).toEqual(['bytes', 'hash'])
    expect(Object.isFrozen(digest)).toBe(true)
    expect(() => Object.assign(digest, { hash: '0'.repeat(64) })).toThrow(TypeError)
    expect(() => Object.defineProperty(digest, 'raw', { value: new Uint8Array(32) })).toThrow(TypeError)
    expect(jsonDigest(structuredClone(value))).toEqual(expected)
    expect(jsonDigest([structuredClone(value)])).toEqual(summary([value]))
  })

  it('retains invalid-text, sparse-array, unsupported-value and nonfinite normalization checks after warming valid shapes', () => {
    jsonDigest({ value: '\uFFFD' })
    jsonDigest({ '\uFFFD': 'value' })
    jsonDigest([null])
    jsonDigest({ value: null })
    for (const value of [{ value: '\uD800' }, { '\uDC00': 'value' }]) {
      expect(() => jsonDigest(value)).toThrow('unpaired UTF-16 surrogate')
      expect(() => jsonDigest(structuredClone(value))).toThrow('unpaired UTF-16 surrogate')
    }
    expect(() => jsonDigest(new Array<JsonValue>(1))).toThrow('Value is not supported')
    expect(() => jsonDigest({ value: undefined } as unknown as JsonValue)).toThrow('JSON_DIGEST_NOT_PRIMITIVE')
    for (const number of [NaN, Infinity, -Infinity]) {
      // jsonDigest's input contract is normalized JSON; preserve its raw helper behavior too.
      expect(jsonDigest({ value: number })).toEqual(summary({ value: number }))
      expect(() => normalizeShared({ value: number })).toThrow('Non-finite number is prohibited')
    }
  })

  it('bounds retained entry count without discarding identity memoization for still-live values', () => {
    const original = { bounded: 'entry-probe' }, expected = jsonDigest(original)
    for (let n = 0; n < 4096; n++) jsonDigest({ bounded: `entry-fill-${n}` })
    resetPerfCounters()
    expect(jsonDigest(original)).toBe(expected)
    expect(perfCounters()['cbor.encode'] ?? 0).toBe(0)
    expect(jsonDigest({ ...original })).toEqual(expected)
    expect(perfCounters()['cbor.encode']).toBe(1)
  })

  it('bounds retained key bytes and skips oversized entries', () => {
    const original = { bounded: 'byte-probe' }, expected = jsonDigest(original)
    const payload = 'x'.repeat(16_000)
    for (let n = 0; n < 132; n++) jsonDigest({ bounded: `byte-fill-${n}:${payload}` })
    resetPerfCounters()
    expect(jsonDigest({ ...original })).toEqual(expected)
    expect(perfCounters()['cbor.encode']).toBe(1)
    const large = { bounded: 'x'.repeat(32 * 1024) }, largeExpected = summary(large)
    resetPerfCounters()
    expect(jsonDigest(large)).toEqual(largeExpected)
    expect(jsonDigest({ ...large })).toEqual(largeExpected)
    expect(perfCounters()['cbor.encode']).toBe(2)
  })
})
