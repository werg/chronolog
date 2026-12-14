import { describe, expect, it } from 'vitest'
import * as direct from '@chronolog/canonical'
import {
  assertCanonicalCbor,
  bytesToHex,
  CanonicalError,
  compareBytes,
  concatBytes,
  decodeCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  hexToBytes,
  sha256Sync,
  utf8,
  type CborValue,
} from '@chronolog/peer-session/canonical'

describe('@chronolog/peer-session/canonical', () => {
  it('re-exports the canonical encoding and byte helpers, and refuses non-canonical CBOR', () => {
    const value: CborValue = new Map<string, CborValue>([['b', 2n], ['a', utf8('x')]])
    const bytes = encodeCanonicalCbor(value)
    expect(decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)).toEqual(direct.decodeCanonicalCbor(bytes, direct.DEFAULT_DECODE_LIMITS))
    expect(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)).toEqual(value)
    expect(bytesToHex(sha256Sync(bytes))).toBe(bytesToHex(direct.sha256Sync(bytes)))
    expect(hexToBytes(bytesToHex(bytes))).toEqual(bytes)
    expect(equalBytes(concatBytes(utf8('a'), utf8('b')), utf8('ab'))).toBe(true)
    expect(compareBytes(utf8('a'), utf8('b'))).toBeLessThan(0)
    // An unsorted map (`b` before `a`) is not canonical
    const unsorted = concatBytes(new Uint8Array([0xa2, 0x61, 0x62, 0x02, 0x61, 0x61, 0x01]))
    expect(() => assertCanonicalCbor(unsorted, DEFAULT_DECODE_LIMITS)).toThrow(CanonicalError)
    expect(CanonicalError).toBe(direct.CanonicalError)
  })
})
