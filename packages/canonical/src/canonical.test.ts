import { describe, expect, it } from 'vitest'

import {
  DEFAULT_DECODE_LIMITS, assertCanonicalCbor, bytesToHex, decodeCanonicalCbor, encodeCanonicalCbor,
} from './index.js'

describe('canonical primitives', () => {
  it('has stable deterministic CBOR golden bytes', () => {
    const value = new Map([[2n, 'b'], [1n, 'a']])
    expect(bytesToHex(encodeCanonicalCbor(value))).toBe('a2016161026162')
    expect(decodeCanonicalCbor(encodeCanonicalCbor(value), DEFAULT_DECODE_LIMITS)).toEqual(new Map([[1n, 'a'], [2n, 'b']]))
  })

  it('round-trips canonical positive and negative bignums beyond uint64', () => {
    const positive = 12_345_678_901_234_567_890_123_456_789_012_345_678n
    const negative = -positive
    expect(bytesToHex(encodeCanonicalCbor(positive))).toBe('c2500949b0f6f0023313c4499050de38f34e')
    expect(decodeCanonicalCbor(encodeCanonicalCbor(positive), DEFAULT_DECODE_LIMITS)).toBe(positive)
    expect(decodeCanonicalCbor(encodeCanonicalCbor(negative), DEFAULT_DECODE_LIMITS)).toBe(negative)
  })

  it.each([
    // Tags remain forbidden except for minimally encoded RFC 8949 bignums.
    Uint8Array.of(0xc1, 0x00),
    Uint8Array.of(0xc2, 0x41, 0x01),
    Uint8Array.of(0xc2, 0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
  ])('rejects unsupported or noncanonical CBOR tags %#', (bytes) => {
    expect(() => assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)).toThrow()
  })

  it.each([
    Uint8Array.of(0x18, 0x17),
    Uint8Array.of(0x9f, 0xff),
    Uint8Array.of(0xa2, 0x01, 0x00, 0x01, 0x00),
    Uint8Array.of(0x00, 0x00),
    Uint8Array.of(0xf9, 0x00, 0x00),
    // A longer head than the number needs, at each width; a map's keys out of order; text that is no UTF-8 or an unpaired surrogate
    Uint8Array.of(0x19, 0x00, 0xff),
    Uint8Array.of(0x1a, 0x00, 0x00, 0xff, 0xff),
    Uint8Array.of(0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff),
    Uint8Array.of(0x78, 0x01, 0x61),
    Uint8Array.of(0xa2, 0x02, 0x00, 0x01, 0x00),
    Uint8Array.of(0xa2, 0x61, 0x62, 0x00, 0x61, 0x61, 0x00),
    Uint8Array.of(0x61, 0xff),
    Uint8Array.of(0x63, 0xed, 0xa0, 0x80),
    Uint8Array.of(0xd8, 0x02, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
  ])('rejects malformed or noncanonical CBOR %#', (bytes) => {
    expect(() => assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)).toThrow()
  })

  it('enforces each decoder allocation limit while consuming', () => {
    const tiny = { ...DEFAULT_DECODE_LIMITS, maxArrayItems: 1, maxMapItems: 1, maxTextBytes: 1, maxBlobBytes: 1 }
    expect(() => decodeCanonicalCbor(encodeCanonicalCbor([1n, 2n]), tiny)).toThrow(/array/i)
    expect(() => decodeCanonicalCbor(encodeCanonicalCbor(new Map([[1n, 1n], [2n, 2n]])), tiny)).toThrow(/map/i)
    expect(() => decodeCanonicalCbor(encodeCanonicalCbor('ab'), tiny)).toThrow(/text/i)
    expect(() => decodeCanonicalCbor(encodeCanonicalCbor(Uint8Array.of(1, 2)), tiny)).toThrow(/blob/i)
  })
})
