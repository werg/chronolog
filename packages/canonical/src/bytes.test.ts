import { describe, expect, it } from 'vitest'
import { base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, hexToBytes, utf8 } from './bytes.js'
import { decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor } from './cbor.js'
import { CanonicalError } from './errors.js'
it('encodes every byte and offset view identically to the original hex codec without changing accepted hex input', () => {
  const oracle = (bytes: Uint8Array): string => [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('')
  const allocation = Uint8Array.from({ length: 131_075 }, (_, index) => index % 256)
  for (const bytes of [new Uint8Array(), allocation.subarray(1, 257), allocation.subarray(17, 65_553), allocation]) {
    const encoded = bytesToHex(bytes)
    expect(encoded).toBe(oracle(bytes)); expect(hexToBytes(encoded)).toEqual(bytes); expect(hexToBytes(encoded.toUpperCase())).toEqual(bytes)
  }
  // The shared scratch buffer never leaks a longer earlier input into a shorter later one
  for (const length of [40_000, 3, 1_953, 1, 0, 32]) {
    const bytes = allocation.subarray(length % 7, length % 7 + length)
    expect(bytesToHex(bytes)).toBe(oracle(bytes))
  }
  for (const invalid of ['0', '000', '0g', ' 00', '00\n', 'é0', 'ＦＦ', '-1']) expect(() => hexToBytes(invalid)).toThrow('Hex text is malformed')
})

describe('utf8 and CBOR string heads', () => {
  it('encode ASCII and non-ASCII text exactly like TextEncoder, still rejecting lone surrogates', () => {
    const enc = new TextEncoder()
    for (const s of ['', 'a', 'f'.repeat(64), 'x'.repeat(256), 'x'.repeat(257), 'café', 'a\u{1f600}b', '\u007f']) {
      expect(utf8(s)).toEqual(enc.encode(s))
    }
    expect(() => utf8('a\ud800')).toThrow(CanonicalError)
    expect(() => utf8('\udfff' + 'a'.repeat(300))).toThrow(CanonicalError)
  })

  it('decodeUtf8 reads back every text without an unpaired surrogate, U+FEFF at the start included', () => {
    for (const s of ['\ufeff', '\ufeffa', '\ufeff\ufeff', 'a\ufeff', '\ufffe', '\uffff', '\0', '\u{1f600}', '\ufeff' + 'x'.repeat(300)]) {
      expect(decodeUtf8(utf8(s))).toBe(s)
      expect(decodeCanonicalCbor(encodeCanonicalCbor(new Map([[s, s]])), DEFAULT_DECODE_LIMITS)).toEqual(new Map([[s, s]]))
    }
    for (const bytes of [[0xef, 0xbb, 0xbf], [0xef, 0xbb, 0xbf, 0x61]]) expect(utf8(decodeUtf8(Uint8Array.from(bytes)))).toEqual(Uint8Array.from(bytes))
  })

  it('give text, byte strings, arrays and maps their shortest canonical heads at every boundary', () => {
    for (const n of [0, 23, 24, 255, 256, 65_535, 65_536]) {
      const text = encodeCanonicalCbor('a'.repeat(n))
      const bytes = encodeCanonicalCbor(new Uint8Array(n))
      const array = encodeCanonicalCbor(new Array<null>(n).fill(null))
      const head = n < 24 ? 1 : n <= 0xff ? 2 : n <= 0xffff ? 3 : 5
      for (const [major, out] of [[3, text], [2, bytes], [4, array]] as const) {
        expect(out.length).toBe(head + n)
        expect(out[0]! >> 5).toBe(major)
        expect(decodeCanonicalCbor(out, DEFAULT_DECODE_LIMITS)).toEqual(major === 3 ? 'a'.repeat(n) : major === 2 ? new Uint8Array(n) : new Array<null>(n).fill(null))
      }
    }
    const map = new Map<string, null>(Array.from({ length: 300 }, (_, i) => [`k${i}`, null]))
    expect(decodeCanonicalCbor(encodeCanonicalCbor(map), DEFAULT_DECODE_LIMITS)).toEqual(map)
  })
})

it('encodes base64 exactly as RFC 4648 and decodes base64 and base64url, rejecting malformed text', () => {
  const oracle = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes))
  const allocation = Uint8Array.from({ length: 70_001 }, (_, index) => (index * 7) % 256)
  for (const length of [0, 1, 2, 3, 4, 5, 255, 256, 257, 6144, 70_001]) {
    const bytes = allocation.subarray(0, length)
    const encoded = bytesToBase64(bytes)
    if (length <= 6144) expect(encoded).toBe(oracle(bytes))
    expect(base64ToBytes(encoded)).toEqual(bytes)
    expect(base64ToBytes(encoded.replace(/=+$/u, ''))).toEqual(bytes)
    expect(base64ToBytes(encoded.replaceAll('+', '-').replaceAll('/', '_'))).toEqual(bytes)
  }
  for (const invalid of ['A', 'AB=', 'A===', 'AB C', 'AB\n', 'é0==', 'AB=A', 'AR==']) expect(() => base64ToBytes(invalid)).toThrow('Base64 text is malformed')
})
